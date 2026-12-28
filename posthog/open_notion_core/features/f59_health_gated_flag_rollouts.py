"""R07-F59: Health-Gated Progressive Flag Rollouts (Issue #3).

Telemetry-driven 1% -> 10% -> 25% -> 50% -> 100% flag progression gated on
ClickHouse error-rate & CWV LCP budgets, min-sample traffic guard, and
R22 admin approval guard for high-blast-radius stages (>= 50%).
"""

from __future__ import annotations

import json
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
from posthog.open_notion_core.feature_models.f59_models import OpenNotionF59HealthGatedFlagRollout

FEATURE_ID = "R07-F59"
FEATURE_KEY = "f59_health_gated_flag_rollouts"
EVENT_TYPE = "com.strataiq.r07.health_gated_progressive_flag_rollouts.v1"
DEFAULT_STAGES = [1, 10, 25, 50, 100]
APPROVAL_THRESHOLD_PCT = 50


def evaluate_progressive_rollout(
    flag_key: str,
    *,
    current_pct: int = 1,
    stages: list[int] | None = None,
    sample_size: int = 1000,
    min_sample_size: int = 500,
    error_rate: float = 0.002,
    max_error_rate: float = 0.02,
    cwv_lcp_ms: float = 1800.0,
    max_cwv_lcp_ms: float = 2500.0,
    approval_granted: bool = False,
) -> dict[str, Any]:
    """Compute next telemetry-gated flag rollout stage with min-sample and R22 approval guards."""
    clean_flag = flag_key.strip()
    if not clean_flag:
        raise ValueError("flag_key must be a non-empty string.")
    ordered_stages = sorted({int(s) for s in (stages or DEFAULT_STAGES) if 0 < int(s) <= 100})
    if not ordered_stages:
        raise ValueError("stages must contain at least one integer percentage in 1..100.")
    if current_pct < 0 or current_pct > 100:
        raise ValueError("current_pct must be between 0 and 100.")
    if sample_size < 0 or min_sample_size < 1:
        raise ValueError("sample_size must be >= 0 and min_sample_size must be >= 1.")
    if not (0.0 <= error_rate <= 1.0) or not (0.0 <= max_error_rate <= 1.0):
        raise ValueError("error_rate and max_error_rate must be between 0.0 and 1.0.")
    if cwv_lcp_ms < 0 or max_cwv_lcp_ms <= 0:
        raise ValueError("cwv_lcp_ms must be >= 0 and max_cwv_lcp_ms must be > 0.")

    next_candidates = [s for s in ordered_stages if s > current_pct]
    proposed_next_pct = next_candidates[0] if next_candidates else current_pct
    error_breached = error_rate > max_error_rate
    cwv_breached = cwv_lcp_ms > max_cwv_lcp_ms
    low_traffic = sample_size < min_sample_size
    requires_r22_approval = proposed_next_pct >= APPROVAL_THRESHOLD_PCT and current_pct < APPROVAL_THRESHOLD_PCT

    if error_breached or cwv_breached:
        decision = "rollback_to_zero"
        target_pct = 0
        reason = "Health gate breached (error_rate or CWV LCP exceeded threshold)."
    elif low_traffic:
        decision = "hold_low_traffic"
        target_pct = current_pct
        reason = f"Min-sample guard active: {sample_size} < {min_sample_size} required exposures."
    elif proposed_next_pct == current_pct:
        decision = "completed"
        target_pct = current_pct
        reason = "Flag already at final rollout stage."
    elif requires_r22_approval and not approval_granted:
        decision = "awaiting_r22_approval"
        target_pct = current_pct
        reason = f"Stage {proposed_next_pct}% requires R22 admin approval guard."
    else:
        decision = "advance_stage"
        target_pct = proposed_next_pct
        reason = f"Health gates green; advancing from {current_pct}% to {proposed_next_pct}%."

    err_ratio = error_rate / max(max_error_rate, 1e-6)
    cwv_ratio = cwv_lcp_ms / max(max_cwv_lcp_ms, 1e-6)
    risk_score = min(1.0, round(max(err_ratio, cwv_ratio), 4))

    return {
        "feature_id": FEATURE_ID,
        "flag_key": clean_flag,
        "current_pct": current_pct,
        "target_pct": target_pct,
        "stages": ordered_stages,
        "sample_size": sample_size,
        "min_sample_size": min_sample_size,
        "min_sample_guard_triggered": low_traffic,
        "error_rate": round(error_rate, 5),
        "max_error_rate": round(max_error_rate, 5),
        "cwv_lcp_ms": round(cwv_lcp_ms, 2),
        "max_cwv_lcp_ms": round(max_cwv_lcp_ms, 2),
        "requires_r22_approval": requires_r22_approval,
        "approval_granted": bool(approval_granted),
        "decision": decision,
        "reason": reason,
        "manual_clicks_required": 0 if decision in ("advance_stage", "rollback_to_zero", "completed") else 1,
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


class HealthGatedFlagRolloutsView(APIView):
    """DRF endpoint for R07-F59 Health-Gated Progressive Flag Rollouts."""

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

        repo = Batch1Repository(OpenNotionF59HealthGatedFlagRollout)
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

        requested_approval = bool(payload.get("approval_granted", False))
        if requested_approval and not (
            "admin" in auth.roles or "open_notion:admin" in auth.permissions or "*" in auth.permissions
        ):
            return no_store_response(
                {
                    "error": "r22_approval_forbidden",
                    "detail": "Admin role or open_notion:admin permission required to grant R22 rollout approval.",
                },
                status=403,
            )

        started_ns = time.perf_counter_ns()
        try:
            raw_stages = payload.get("stages")
            stages_arg = [int(s) for s in raw_stages] if isinstance(raw_stages, list) else None
            result = evaluate_progressive_rollout(
                flag_key=str(payload.get("flag_key") or ""),
                current_pct=int(payload.get("current_pct", 1)),
                stages=stages_arg,
                sample_size=int(payload.get("sample_size", 1000)),
                min_sample_size=int(payload.get("min_sample_size", 500)),
                error_rate=float(payload.get("error_rate", 0.002)),
                max_error_rate=float(payload.get("max_error_rate", 0.02)),
                cwv_lcp_ms=float(payload.get("cwv_lcp_ms", 1800.0)),
                max_cwv_lcp_ms=float(payload.get("max_cwv_lcp_ms", 2500.0)),
                approval_granted=requested_approval,
            )
            checksum = sha256_hex(json.dumps(result, sort_keys=True, separators=(",", ":")))
        except (TypeError, ValueError) as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 3)
        repo = Batch1Repository(OpenNotionF59HealthGatedFlagRollout)
        rec = repo.create_record(
            tenant_id=auth.tenant_id,
            idempotency_key=idem_key or "",
            status=result["decision"],
            payload_json=result,
            audit_checksum=checksum,
            latency_ms=latency_ms,
            extra_fields={
                "actor_id": auth.actor_id,
                "domain_ref": result["flag_key"],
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
        if not target_id or not isinstance(expected_version, int):
            return no_store_response(
                {"error": "validation_error", "detail": "id and integer expected_version are required."}, status=400
            )

        repo = Batch1Repository(OpenNotionF59HealthGatedFlagRollout)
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
                extra_fields={"actor_id": auth.actor_id, "domain_ref": str(merged.get("flag_key") or "")},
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
        repo = Batch1Repository(OpenNotionF59HealthGatedFlagRollout)
        if not repo.soft_delete(auth.tenant_id, target_id):
            return no_store_response({"error": "not_found"}, status=404)
        return no_store_response({"deleted": True, "id": target_id, "ledger_refunded": False}, status=200)
