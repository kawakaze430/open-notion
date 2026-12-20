"""R07-F70: Kafka Adaptive Tail-Based Sampling Engine (Issue #3).

Policy-driven stateful tail-sampler retaining 100% of error traces and VIP tenant
traces while sampling baseline traffic down to target volume inside a bounded LRU ring.
"""

from __future__ import annotations

import json
import time
import uuid
import hashlib
from collections import OrderedDict
from datetime import UTC, datetime
from typing import Any

from django.http import HttpResponse

from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from posthog.open_notion_core.auth_guard import (
    AuthGuardError,
    append_usage_ledger,
    authenticate_request,
    check_circuit_breaker,
    check_idempotency,
    enforce_rate_limit,
    error_response,
    no_store_response,
    save_idempotency,
    sha256_hex,
    sse_event_response,
)
from posthog.open_notion_core.batch1_repository import Batch1Repository, VersionConflictError
from posthog.open_notion_core.feature_models.f70_models import OpenNotionF70KafkaTailSamplingEngine

FEATURE_ID = "R07-F70"
FEATURE_KEY = "f70_kafka_tail_sampling_engine"
EVENT_TYPE = "com.strataiq.r07.kafka_adaptive_tail_based_sampling_engine.v1"


def evaluate_tail_sampling(
    policy_name: str,
    traces: list[dict[str, Any]],
    *,
    baseline_sample_rate: float = 0.05,
    lru_ring_capacity: int = 1000,
    latency_p99_threshold_ms: float = 1500.0,
) -> dict[str, Any]:
    """Run deterministic tail-based sampling with 100% error/VIP retention and bounded LRU ring."""
    clean_policy = policy_name.strip()
    if not clean_policy:
        raise ValueError("policy_name must be non-empty.")
    if not isinstance(traces, list) or not traces:
        raise ValueError("traces must be a non-empty list.")
    if not (0.0 <= baseline_sample_rate <= 1.0):
        raise ValueError("baseline_sample_rate must be between 0.0 and 1.0.")
    if lru_ring_capacity < 1:
        raise ValueError("lru_ring_capacity must be >= 1.")

    lru_ring: OrderedDict[str, str] = OrderedDict()
    evicted_count = 0
    retained_ids: list[str] = []
    error_total = 0
    error_retained = 0
    vip_total = 0
    vip_retained = 0

    for idx, tr in enumerate(traces):
        if not isinstance(tr, dict):
            raise ValueError("Each trace must be a JSON object.")
        trace_id = str(tr.get("trace_id") or f"trace-{idx}")
        has_error = bool(tr.get("has_error", False))
        is_vip = bool(tr.get("is_vip", False))
        duration_ms = float(tr.get("duration_ms", 120.0))

        # Bounded LRU ring eviction prevents memory spikes
        if trace_id in lru_ring:
            lru_ring.move_to_end(trace_id)
        else:
            if len(lru_ring) >= lru_ring_capacity:
                lru_ring.popitem(last=False)
                evicted_count += 1
            lru_ring[trace_id] = "active"

        if has_error:
            error_total += 1
        if is_vip:
            vip_total += 1

        # Deterministic hash-based baseline sampling
        bucket = int(hashlib.sha256(trace_id.encode("utf-8")).hexdigest()[:8], 16) / 0xFFFFFFFF
        keep = has_error or is_vip or duration_ms >= latency_p99_threshold_ms or bucket < baseline_sample_rate
        if keep:
            retained_ids.append(trace_id)
            if has_error:
                error_retained += 1
            if is_vip:
                vip_retained += 1

    total = len(traces)
    retained_count = len(retained_ids)
    retained_volume_pct = round((retained_count / total) * 100.0, 2)
    bill_reduction_pct = round(100.0 - retained_volume_pct, 2)
    error_retention_pct = round((error_retained / error_total) * 100.0, 2) if error_total > 0 else 100.0
    vip_retention_pct = round((vip_retained / vip_total) * 100.0, 2) if vip_total > 0 else 100.0
    dropped_traces = total - retained_count
    savings_micros = dropped_traces * 15

    return {
        "feature_id": FEATURE_ID,
        "policy_name": clean_policy,
        "policy_driven_retention": True,
        "total_traces": total,
        "retained_traces_count": retained_count,
        "dropped_traces_count": dropped_traces,
        "retained_volume_pct": retained_volume_pct,
        "bill_reduction_pct": bill_reduction_pct,
        "error_retention_pct": error_retention_pct,
        "vip_retention_pct": vip_retention_pct,
        "lru_ring_capacity": lru_ring_capacity,
        "lru_ring_active": len(lru_ring),
        "lru_evicted_count": evicted_count,
        "retained_trace_ids": retained_ids[:50],
        "cost_usd_micros": savings_micros,
        "risk_score": round(min(1.0, evicted_count / max(lru_ring_capacity, 1)), 4),
    }


def _cloud_event(tenant_id: str, actor_id: str, resource_id: str, action: str, checksum: str) -> dict[str, Any]:
    return {
        "specversion": "1.0",
        "id": str(uuid.uuid4()),
        "source": f"open-notion://tenant/{tenant_id}/{FEATURE_KEY}",
        "type": EVENT_TYPE,
        "subject": resource_id,
        "time": datetime.now(UTC).isoformat(),
        "datacontenttype": "application/json",
        "data": {"action": action, "actor_id": actor_id, "checksum_sha256": checksum},
    }


class KafkaTailSamplingEngineView(APIView):
    """DRF endpoint for R07-F70 Kafka Adaptive Tail-Based Sampling Engine."""

    authentication_classes: list[Any] = []
    permission_classes: list[Any] = []

    def get(self, request: Request, record_id: str | None = None) -> Response | HttpResponse:
        try:
            auth = authenticate_request(request, required_permission="open_notion:read")
            enforce_rate_limit(auth.tenant_id, FEATURE_KEY)
            cb_state = check_circuit_breaker(auth.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)
        if cb_state == "open":
            return no_store_response({"error": "circuit_breaker_open", "feature_id": FEATURE_ID}, status=503)

        repo = Batch1Repository(OpenNotionF70KafkaTailSamplingEngine)
        if record_id:
            rec = repo.get_for_tenant(auth.tenant_id, record_id)
            if rec is None:
                return no_store_response({"error": "not_found", "feature_id": FEATURE_ID}, status=404)
            return no_store_response({"item": rec}, status=200)

        items, next_cursor = repo.list_for_tenant_cursor(auth.tenant_id)
        if request.query_params.get("stream") == "true" or "text/event-stream" in request.headers.get("Accept", ""):
            return sse_event_response(
                FEATURE_KEY, {"feature_id": FEATURE_ID, "items": items, "next_cursor": next_cursor}
            )
        return no_store_response({"items": items, "next_cursor": next_cursor}, status=200)

    def post(self, request: Request) -> Response:
        try:
            auth = authenticate_request(request, required_permission="open_notion:write")
            enforce_rate_limit(auth.tenant_id, FEATURE_KEY)
            cb_state = check_circuit_breaker(auth.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)
        if cb_state == "open":
            return no_store_response({"error": "circuit_breaker_open", "feature_id": FEATURE_ID}, status=503)

        payload = request.data if isinstance(request.data, dict) else None
        if payload is None:
            return no_store_response({"error": "invalid_payload", "detail": "JSON object required."}, status=400)

        idem_key = request.headers.get("Idempotency-Key") or request.META.get("HTTP_IDEMPOTENCY_KEY")
        try:
            cached = check_idempotency(auth.tenant_id, FEATURE_KEY, idem_key, payload)
        except AuthGuardError as exc:
            return error_response(exc)
        if cached is not None:
            return no_store_response(cached[1], status=cached[0])

        started_ns = time.perf_counter_ns()
        try:
            raw_traces = payload.get("traces")
            traces_arg: list[dict[str, Any]] = list(raw_traces) if isinstance(raw_traces, list) else []
            result = evaluate_tail_sampling(
                policy_name=str(payload.get("policy_name") or ""),
                traces=traces_arg,
                baseline_sample_rate=float(payload.get("baseline_sample_rate", 0.05)),
                lru_ring_capacity=int(payload.get("lru_ring_capacity", 1000)),
                latency_p99_threshold_ms=float(payload.get("latency_p99_threshold_ms", 1500.0)),
            )
            checksum = sha256_hex(json.dumps(result, sort_keys=True, separators=(",", ":")))
        except (TypeError, ValueError) as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 3)
        repo = Batch1Repository(OpenNotionF70KafkaTailSamplingEngine)
        rec = repo.create_record(
            tenant_id=auth.tenant_id,
            idempotency_key=idem_key or "",
            status="sampled",
            payload_json=result,
            audit_checksum=checksum,
            latency_ms=latency_ms,
            extra_fields={
                "actor_id": auth.actor_id,
                "domain_ref": result["policy_name"][:128],
                "risk_score": result["risk_score"],
                "cost_usd_micros": result["cost_usd_micros"],
            },
        )
        append_usage_ledger(
            tenant_id=auth.tenant_id,
            feature_id=FEATURE_ID,
            actor_id=auth.actor_id,
            resource_id=rec["id"],
            units_consumed=max(1, len(traces_arg)),
            cost_usd_micros=80,
        )
        body = {
            "item": rec,
            "event": _cloud_event(auth.tenant_id, auth.actor_id, rec["id"], "created", checksum),
        }
        save_idempotency(auth.tenant_id, FEATURE_KEY, idem_key, payload, 201, body)
        return no_store_response(body, status=201)

    def patch(self, request: Request, record_id: str | None = None) -> Response:
        try:
            auth = authenticate_request(request, required_permission="open_notion:write")
            enforce_rate_limit(auth.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)
        payload = request.data if isinstance(request.data, dict) else None
        if payload is None:
            return no_store_response({"error": "invalid_payload"}, status=400)
        target_id = record_id or str(payload.get("id") or "")
        expected_version = payload.get("expected_version")
        if not target_id or not isinstance(expected_version, int):
            return no_store_response({"error": "validation_error"}, status=400)
        repo = Batch1Repository(OpenNotionF70KafkaTailSamplingEngine)
        existing = repo.get_for_tenant(auth.tenant_id, target_id)
        if existing is None:
            return no_store_response({"error": "not_found"}, status=404)
        merged = dict(existing["payload_json"])
        merged.update({k: v for k, v in payload.items() if k not in ("id", "expected_version", "status")})
        checksum = sha256_hex(json.dumps(merged, sort_keys=True, separators=(",", ":")))
        try:
            updated = repo.update_record(
                tenant_id=auth.tenant_id,
                record_id=target_id,
                expected_version=expected_version,
                status=str(payload.get("status") or existing["status"]),
                payload_json=merged,
                audit_checksum=checksum,
                latency_ms=existing["latency_ms"],
                extra_fields={"actor_id": auth.actor_id},
            )
        except VersionConflictError as exc:
            return no_store_response(
                {
                    "error": "version_conflict",
                    "expected_version": exc.expected_version,
                    "actual_version": exc.actual_version,
                },
                status=409,
            )
        except KeyError:
            return no_store_response({"error": "not_found"}, status=404)
        return no_store_response(
            {"item": updated, "event": _cloud_event(auth.tenant_id, auth.actor_id, target_id, "updated", checksum)},
            status=200,
        )

    def delete(self, request: Request, record_id: str | None = None) -> Response:
        try:
            auth = authenticate_request(request, required_permission="open_notion:write")
            enforce_rate_limit(auth.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)
        target_id = record_id or str(request.query_params.get("id") or "")
        if not target_id:
            return no_store_response({"error": "validation_error"}, status=400)
        repo = Batch1Repository(OpenNotionF70KafkaTailSamplingEngine)
        if not repo.soft_delete(auth.tenant_id, target_id):
            return no_store_response({"error": "not_found"}, status=404)
        return no_store_response({"deleted": True, "id": target_id, "ledger_refunded": False}, status=200)
