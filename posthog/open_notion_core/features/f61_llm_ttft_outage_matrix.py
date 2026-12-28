"""R07-F61: Multi-Provider LLM TTFT & Outage Matrix (Issue #3).

Aggregates rolling P50/P99 time-to-first-token (TTFT) telemetry and error rates
across LLM providers/models with Bayesian prior smoothing for low-volume models,
outage/degradation detection, <5s failover SLA signaling, and normalized R38
routing weights.
"""

from __future__ import annotations

import json
import math
import time
import uuid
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
from posthog.open_notion_core.feature_models.f61_models import OpenNotionF61LlmTtftOutageMatrix

FEATURE_ID = "R07-F61"
FEATURE_KEY = "f61_llm_ttft_outage_matrix"
EVENT_TYPE = "com.strataiq.r07.multi_provider_llm_ttft_outage_matrix.v1"
OUTAGE_P99_THRESHOLD_MS = 4000.0
FAILOVER_SLA_MS = 5000.0


def _percentile(sorted_values: list[float], pct: float) -> float:
    """Compute linear-interpolated percentile from a sorted list of floats."""
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return sorted_values[0]
    rank = (pct / 100.0) * (len(sorted_values) - 1)
    low = math.floor(rank)
    high = math.ceil(rank)
    if low == high:
        return sorted_values[low]
    weight = rank - low
    return sorted_values[low] + weight * (sorted_values[high] - sorted_values[low])


def _require_real_number(value: Any, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field_name} must be a finite number.")
    num = float(value)
    if not math.isfinite(num):
        raise ValueError(f"{field_name} must be a finite number.")
    return num


def compute_provider_ttft_matrix(
    provider_samples: list[dict[str, Any]],
    *,
    prior_ttft_ms: float = 450.0,
    prior_weight: int = 10,
    outage_error_threshold: float = 0.05,
    failover_signal_ms: float = 1200.0,
) -> dict[str, Any]:
    """Compute P50/P99, Bayesian-smoothed TTFT, outage flags, and R38 routing weights."""
    if not isinstance(provider_samples, list) or not provider_samples:
        raise ValueError("provider_samples must be a non-empty list.")
    if isinstance(prior_ttft_ms, bool) or not math.isfinite(prior_ttft_ms) or prior_ttft_ms <= 0:
        raise ValueError("prior_ttft_ms must be > 0.")
    if isinstance(prior_weight, bool) or not isinstance(prior_weight, int) or prior_weight < 1:
        raise ValueError("prior_weight must be an integer >= 1.")
    if (
        isinstance(outage_error_threshold, bool)
        or not math.isfinite(outage_error_threshold)
        or not (0.0 <= outage_error_threshold <= 1.0)
    ):
        raise ValueError("outage_error_threshold must be between 0.0 and 1.0.")
    if isinstance(failover_signal_ms, bool) or not math.isfinite(failover_signal_ms) or failover_signal_ms < 0:
        raise ValueError("failover_signal_ms must be >= 0.")

    matrix: list[dict[str, Any]] = []
    seen_routes: set[str] = set()
    healthy_scores: dict[str, float] = {}
    fallback_scores: dict[str, float] = {}

    for idx, entry in enumerate(provider_samples):
        if not isinstance(entry, dict):
            raise ValueError(f"provider_samples[{idx}] must be an object.")
        raw_provider = entry.get("provider")
        raw_model = entry.get("model")
        if not isinstance(raw_provider, str) or not raw_provider.strip():
            raise ValueError(f"provider_samples[{idx}].provider must be a non-empty string.")
        if not isinstance(raw_model, str) or not raw_model.strip():
            raise ValueError(f"provider_samples[{idx}].model must be a non-empty string.")
        provider = raw_provider.strip()
        model = raw_model.strip()
        route_key = f"{provider}:{model}"
        if route_key in seen_routes:
            raise ValueError(f"Duplicate provider/model entry: {route_key}.")
        seen_routes.add(route_key)

        raw_samples = entry.get("ttft_ms_samples")
        if not isinstance(raw_samples, list):
            raise ValueError(f"provider_samples[{idx}].ttft_ms_samples must be a list of floats.")
        samples: list[float] = []
        for s_idx, raw_sample in enumerate(raw_samples):
            val = _require_real_number(raw_sample, f"provider_samples[{idx}].ttft_ms_samples[{s_idx}]")
            if val < 0:
                raise ValueError(f"provider_samples[{idx}].ttft_ms_samples[{s_idx}] must be >= 0.")
            samples.append(val)

        if "error_rate" not in entry:
            raise ValueError(f"provider_samples[{idx}].error_rate is required.")
        error_rate = _require_real_number(entry["error_rate"], f"provider_samples[{idx}].error_rate")
        if not (0.0 <= error_rate <= 1.0):
            raise ValueError(f"provider_samples[{idx}].error_rate must be between 0.0 and 1.0.")

        sorted_samples = sorted(samples)
        sample_count = len(sorted_samples)
        p50_ms = _percentile(sorted_samples, 50.0) if sample_count > 0 else float(prior_ttft_ms)
        p99_ms = _percentile(sorted_samples, 99.0) if sample_count > 0 else float(prior_ttft_ms)
        bayesian_ttft_ms = (sum(sorted_samples) + prior_weight * prior_ttft_ms) / (sample_count + prior_weight)
        bayesian_prior_applied = sample_count < prior_weight
        degraded = error_rate >= outage_error_threshold or p99_ms > OUTAGE_P99_THRESHOLD_MS

        reliability = max(1.0 - error_rate, 0.01)
        raw_score = reliability / max(bayesian_ttft_ms, 1.0)
        fallback_scores[route_key] = raw_score
        healthy_scores[route_key] = 0.0 if degraded else raw_score

        matrix.append(
            {
                "route_key": route_key,
                "provider": provider,
                "model": model,
                "sample_count": sample_count,
                "p50_ttft_ms": round(p50_ms, 2),
                "p99_ttft_ms": round(p99_ms, 2),
                "bayesian_ttft_ms": round(bayesian_ttft_ms, 2),
                "bayesian_prior_applied": bayesian_prior_applied,
                "error_rate": round(error_rate, 5),
                "degraded": degraded,
            }
        )

    weight_basis = healthy_scores if sum(healthy_scores.values()) > 0.0 else fallback_scores
    total_basis = sum(weight_basis.values())
    raw_weights: dict[str, float] = {k: round(v / total_basis, 6) for k, v in weight_basis.items()}
    residual = round(1.0 - sum(raw_weights.values()), 6)
    if residual != 0.0:
        anchor_key = max(raw_weights, key=lambda k: raw_weights[k])
        raw_weights[anchor_key] = round(raw_weights[anchor_key] + residual, 6)

    for row in matrix:
        row["r38_routing_weight"] = raw_weights[row["route_key"]]

    outage_count = sum(1 for row in matrix if row["degraded"])
    max_error_rate = max(float(row["error_rate"]) for row in matrix)
    outage_ratio = outage_count / len(matrix)
    error_ratio = (max_error_rate / max(outage_error_threshold, 1e-6)) * 0.5
    risk_score = min(1.0, round(max(outage_ratio, error_ratio), 4))
    primary_route = max(raw_weights, key=lambda k: raw_weights[k])

    if outage_count == len(matrix):
        status = "outage_detected"
    elif outage_count > 0:
        status = "degraded"
    else:
        status = "healthy"

    return {
        "feature_id": FEATURE_ID,
        "status": status,
        "provider_count": len(matrix),
        "outage_count": outage_count,
        "degraded_providers": [row["route_key"] for row in matrix if row["degraded"]],
        "prior_ttft_ms": round(float(prior_ttft_ms), 2),
        "prior_weight": prior_weight,
        "outage_error_threshold": round(float(outage_error_threshold), 5),
        "outage_p99_threshold_ms": OUTAGE_P99_THRESHOLD_MS,
        "failover_signal_ms": round(float(failover_signal_ms), 2),
        "sla_under_5s_failover": failover_signal_ms < FAILOVER_SLA_MS,
        "primary_route": primary_route,
        "r38_routing_weights": raw_weights,
        "matrix": matrix,
        "risk_score": risk_score,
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


class LlmTtftOutageMatrixView(APIView):
    """DRF endpoint for R07-F61 Multi-Provider LLM TTFT & Outage Matrix."""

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

        repo = Batch1Repository(OpenNotionF61LlmTtftOutageMatrix)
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
            raw_provider_samples = payload.get("provider_samples")
            if not isinstance(raw_provider_samples, list):
                raise ValueError("provider_samples must be a non-empty list.")
            result = compute_provider_ttft_matrix(
                provider_samples=raw_provider_samples,
                prior_ttft_ms=float(payload.get("prior_ttft_ms", 450.0)),
                prior_weight=int(payload.get("prior_weight", 10)),
                outage_error_threshold=float(payload.get("outage_error_threshold", 0.05)),
                failover_signal_ms=float(payload.get("failover_signal_ms", 1200.0)),
            )
            checksum = sha256_hex(json.dumps(result, sort_keys=True, separators=(",", ":")))
        except (TypeError, ValueError) as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 3)
        repo = Batch1Repository(OpenNotionF61LlmTtftOutageMatrix)
        rec = repo.create_record(
            tenant_id=auth.tenant_id,
            idempotency_key=idem_key or "",
            status=result["status"],
            payload_json=result,
            audit_checksum=checksum,
            latency_ms=latency_ms,
            extra_fields={
                "actor_id": auth.actor_id,
                "domain_ref": result["primary_route"],
                "risk_score": result["risk_score"],
            },
        )
        append_usage_ledger(
            tenant_id=auth.tenant_id,
            feature_id=FEATURE_ID,
            actor_id=auth.actor_id,
            resource_id=rec["id"],
            units_consumed=1,
            cost_usd_micros=75,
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
            cb_state = check_circuit_breaker(auth.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

        if cb_state == "open":
            return no_store_response({"error": "circuit_breaker_open", "feature_id": FEATURE_ID}, status=503)

        payload = request.data if isinstance(request.data, dict) else None
        if payload is None:
            return no_store_response({"error": "invalid_payload"}, status=400)
        target_id = record_id or str(payload.get("id") or "")
        expected_version = payload.get("expected_version")
        if not target_id or not isinstance(expected_version, int) or isinstance(expected_version, bool):
            return no_store_response(
                {"error": "validation_error", "detail": "id and integer expected_version are required."}, status=400
            )

        repo = Batch1Repository(OpenNotionF61LlmTtftOutageMatrix)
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
                extra_fields={"actor_id": auth.actor_id, "domain_ref": str(merged.get("primary_route") or "")},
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
            return no_store_response({"error": "validation_error", "detail": "record id required."}, status=400)
        repo = Batch1Repository(OpenNotionF61LlmTtftOutageMatrix)
        if not repo.soft_delete(auth.tenant_id, target_id):
            return no_store_response({"error": "not_found"}, status=404)
        return no_store_response({"deleted": True, "id": target_id, "ledger_refunded": False}, status=200)
