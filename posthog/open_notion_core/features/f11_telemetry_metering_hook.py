"""Feature R07-F11 — R07 Telemetry, Error & Usage Metering Hook.

4-Layer Production Implementation:
- Layer 1: Live Django ORM persistence via Batch1Repository(OpenNotionF11TelemetrySloState).
- Layer 2: Head + tail adaptive sampling preserving 100% of error traces, high-latency
  outliers, and cost anomalies using deterministic SHA-256 head sampling for baseline traces,
  CloudEvents 1.0, SSE, and circuit-breaker fallback.
- Layer 3: Centralized fail-closed auth_guard, per-tenant rate limiter, Idempotency-Key
  deduplication, optimistic locking (409), immutable usage ledger, Cache-Control: no-store.
"""

from __future__ import annotations

import json
import time
import hashlib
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
)
from posthog.open_notion_core.batch1_repository import Batch1Repository, VersionConflictError
from posthog.open_notion_core.feature_models.f11_models import OpenNotionF11TelemetrySloState

EVENT_TYPE = "com.strataiq.r07.r07_telemetry_error_usage_metering_hook.v1"


def sample_telemetry_window(
    *,
    tenant_id: str,
    service_name: str,
    traces: list[dict[str, Any]],
    baseline_sample_bps: int = 1000,
    high_latency_ms: float = 500.0,
    cost_anomaly_micros: int = 50_000,
    fallback_used: bool = False,
) -> tuple[dict[str, Any], str]:
    """Head + tail adaptive sampler preserving 100% of errors, high-latency, and cost anomalies."""
    if not traces:
        raise ValueError("traces must be a non-empty list.")
    kept: list[dict[str, Any]] = []
    dropped = 0
    error_kept = 0
    for idx, tr in enumerate(traces):
        tid = str(tr.get("trace_id") or f"tr-{idx}")
        is_error = bool(tr.get("is_error", False))
        dur = float(tr.get("duration_ms", 0.0))
        cost = int(tr.get("cost_usd_micros", 0))
        reason = ""
        if is_error:
            reason = "tail_error"
            error_kept += 1
        elif dur >= high_latency_ms:
            reason = "tail_high_latency"
        elif cost >= cost_anomaly_micros:
            reason = "tail_cost_anomaly"
        else:
            bucket = int.from_bytes(hashlib.sha256(f"{tenant_id}:{tid}".encode()).digest()[:4], "big") % 10_000
            if bucket < max(0, min(10_000, baseline_sample_bps)):
                reason = "head_baseline"
        if reason:
            kept.append({"trace_id": tid, "reason": reason, "duration_ms": dur, "cost_usd_micros": cost})
        else:
            dropped += 1

    core: dict[str, Any] = {
        "feature_id": "R07-F11",
        "service_name": service_name,
        "total_traces": len(traces),
        "kept_count": len(kept),
        "dropped_count": dropped,
        "error_traces_preserved": error_kept,
        "kept_traces": kept,
        "fallback_used": fallback_used,
    }
    canonical = json.dumps(core, sort_keys=True, separators=(",", ":"))
    checksum = sha256_hex(f"{tenant_id}|R07-F11|{canonical}")
    core["cloudevent"] = {
        "specversion": "1.0",
        "type": EVENT_TYPE,
        "source": f"/open-notion/{tenant_id}/r07-f11",
        "subject": service_name,
        "datacontenttype": "application/json",
        "data": {
            "total_traces": len(traces),
            "kept_count": len(kept),
            "error_traces_preserved": error_kept,
            "audit_checksum": checksum,
        },
    }
    return core, checksum


def build_sse_stream(record: dict[str, Any]) -> str:
    progress = json.dumps({"record_id": record["id"], "status": "sampling_telemetry", "version": record["version"]})
    done = json.dumps(
        {
            "record_id": record["id"],
            "status": record["status"],
            "audit_checksum": record["audit_checksum"],
            "latency_ms": record["latency_ms"],
        }
    )
    return f"event: progress\ndata: {progress}\n\nevent: completed\ndata: {done}\n\n"


class R07TelemetryErrorUsageMeteringHookView(APIView):
    """Dedicated validated DRF CRUD + SSE API for R07-F11."""

    authentication_classes: list[Any] = []
    permission_classes: list[Any] = []

    def _repo(self) -> Batch1Repository[OpenNotionF11TelemetrySloState]:
        return Batch1Repository(OpenNotionF11TelemetrySloState)

    def get(self, request: Request, record_id: str | None = None) -> Response | HttpResponse:
        try:
            principal = authenticate_request(request, required_permission="r07:read")
        except AuthGuardError as exc:
            return error_response(exc)

        repo = self._repo()
        if record_id is not None:
            record = repo.get_for_tenant(principal.tenant_id, record_id)
            if record is None:
                return no_store_response({"error": "not_found", "detail": "Telemetry window not found."}, status=404)
            if request.query_params.get("stream") == "1":
                resp = HttpResponse(build_sse_stream(record), content_type="text/event-stream", status=200)
                resp["Cache-Control"] = "no-store"
                return resp
            return no_store_response({"feature_id": "R07-F11", "record": record}, status=200)

        items = repo.list_for_tenant(principal.tenant_id)
        if request.query_params.get("stream") == "1":
            body = "".join(build_sse_stream(item) for item in items[:5]) or "event: empty\ndata: {}\n\n"
            resp = HttpResponse(body, content_type="text/event-stream", status=200)
            resp["Cache-Control"] = "no-store"
            return resp
        return no_store_response({"feature_id": "R07-F11", "count": len(items), "results": items}, status=200)

    def post(self, request: Request, record_id: str | None = None) -> Response:
        started = time.perf_counter()
        try:
            principal = authenticate_request(request, required_permission="r07:write")
            enforce_rate_limit(principal.tenant_id, "r07-f11")
            body = request.data if isinstance(request.data, dict) else {}
            idem_key = request.headers.get("Idempotency-Key")
            cached = check_idempotency(principal.tenant_id, "r07-f11:create", idem_key, body)
            if cached is not None:
                return no_store_response(cached[1], status=cached[0])
        except AuthGuardError as exc:
            return error_response(exc)

        service_name = str(body.get("service_name") or "").strip()
        traces = body.get("traces")
        if not service_name or not isinstance(traces, list) or not traces:
            return no_store_response(
                {"error": "validation_error", "detail": "service_name and non-empty traces list are required."},
                status=400,
            )

        fallback_used = False
        try:
            check_circuit_breaker(principal.tenant_id, "r07-f11-telemetry")
        except AuthGuardError:
            fallback_used = True

        payload_json, checksum = sample_telemetry_window(
            tenant_id=principal.tenant_id,
            service_name=service_name,
            traces=traces,
            baseline_sample_bps=int(body.get("baseline_sample_bps", 1000)),
            high_latency_ms=float(body.get("high_latency_ms", 500.0)),
            cost_anomaly_micros=int(body.get("cost_anomaly_micros", 50_000)),
            fallback_used=fallback_used,
        )
        latency_ms = (time.perf_counter() - started) * 1000.0
        status_val = "degraded_fallback" if fallback_used else "completed"
        record = self._repo().create_record(
            tenant_id=principal.tenant_id,
            idempotency_key=idem_key,
            status=status_val,
            payload_json=payload_json,
            audit_checksum=checksum,
            latency_ms=latency_ms,
        )
        append_usage_ledger(
            tenant_id=principal.tenant_id,
            feature_id="R07-F11",
            actor_id=principal.actor_id,
            resource_id=record["id"],
            units_consumed=len(traces),
            cost_usd_micros=len(traces) * 5,
        )
        response_payload = {"feature_id": "R07-F11", "record": record}
        save_idempotency(principal.tenant_id, "r07-f11:create", idem_key, body, 201, response_payload)
        return no_store_response(response_payload, status=201)

    def patch(self, request: Request, record_id: str | None = None) -> Response:
        started = time.perf_counter()
        try:
            principal = authenticate_request(request, required_permission="r07:write")
        except AuthGuardError as exc:
            return error_response(exc)

        if not record_id:
            return no_store_response({"error": "validation_error", "detail": "record_id is required."}, status=400)
        body = request.data if isinstance(request.data, dict) else {}
        expected_version = body.get("expected_version")
        if not isinstance(expected_version, int) or expected_version < 1:
            return no_store_response(
                {"error": "validation_error", "detail": "expected_version (positive int) is required."},
                status=400,
            )
        existing = self._repo().get_for_tenant(principal.tenant_id, record_id)
        if existing is None:
            return no_store_response({"error": "not_found", "detail": "Telemetry window not found."}, status=404)

        new_status = str(body.get("status") or existing["status"]).strip()
        new_payload = dict(existing["payload_json"])
        if isinstance(body.get("slo_note"), str):
            new_payload["slo_note"] = body["slo_note"].strip()
        new_checksum = sha256_hex(
            f"{principal.tenant_id}|R07-F11|{json.dumps(new_payload, sort_keys=True, separators=(',', ':'))}"
        )
        try:
            updated = self._repo().update_record(
                tenant_id=principal.tenant_id,
                record_id=record_id,
                expected_version=expected_version,
                status=new_status,
                payload_json=new_payload,
                audit_checksum=new_checksum,
                latency_ms=(time.perf_counter() - started) * 1000.0,
            )
        except VersionConflictError as exc:
            return no_store_response(
                {
                    "error": "version_conflict",
                    "detail": str(exc),
                    "expected_version": exc.expected_version,
                    "actual_version": exc.actual_version,
                },
                status=409,
            )
        except KeyError:
            return no_store_response({"error": "not_found", "detail": "Telemetry window not found."}, status=404)
        return no_store_response({"feature_id": "R07-F11", "record": updated}, status=200)

    def delete(self, request: Request, record_id: str | None = None) -> Response:
        try:
            principal = authenticate_request(request, required_permission="r07:write")
        except AuthGuardError as exc:
            return error_response(exc)

        if not record_id:
            return no_store_response({"error": "validation_error", "detail": "record_id is required."}, status=400)
        deleted = self._repo().soft_delete(principal.tenant_id, record_id)
        if not deleted:
            return no_store_response({"error": "not_found", "detail": "Telemetry window not found."}, status=404)
        return no_store_response(
            {"feature_id": "R07-F11", "deleted": True, "record_id": record_id, "ledger_refunded": False},
            status=200,
        )
