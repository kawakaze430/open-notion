"""R07-F58 Flag Blast-Radius Auto-Rollback Kill-Switch API and domain logic."""

from __future__ import annotations

import hmac
import json
import math
import time
import uuid
import hashlib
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
    get_validated_signing_secret,
    no_store_response,
    save_idempotency,
    sha256_hex,
    sse_event_response,
)
from posthog.open_notion_core.batch1_repository import Batch1Repository, VersionConflictError
from posthog.open_notion_core.feature_models.f58_models import OpenNotionF58FlagBlastRadiusKillswitch

FEATURE_ID = "R07-F58"
FEATURE_KEY = "f58_flag_blast_radius_killswitch"
EVENT_TYPE = "com.strataiq.r07.flag_blast_radius_auto_rollback_killswitch.v1"
SLA_THRESHOLD_MS = 15_000.0


def _as_finite_float(value: Any, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field_name} must be a finite number")
    result = float(value)
    if not math.isfinite(result):
        raise ValueError(f"{field_name} must be a finite number")
    return result


def evaluate_flag_blast_radius(
    flag_key: str,
    error_rate_windows: list[float],
    *,
    baseline_error_rate: float = 0.01,
    max_error_multiplier: float = 2.0,
    ewma_alpha: float = 0.4,
    hysteresis_windows: int = 3,
    detection_to_kill_ms: float = 4500.0,
) -> dict[str, Any]:
    """Evaluate EWMA error-rate breach with multi-window hysteresis for flag auto-rollback."""
    if not isinstance(flag_key, str) or not flag_key.strip():
        raise ValueError("flag_key must be a non-empty string")
    cleaned_flag_key = flag_key.strip()

    if not isinstance(error_rate_windows, list) or not error_rate_windows:
        raise ValueError("error_rate_windows must be a non-empty list of floats in [0.0, 1.0]")

    rates: list[float] = []
    for idx, raw_rate in enumerate(error_rate_windows):
        rate = _as_finite_float(raw_rate, f"error_rate_windows[{idx}]")
        if rate < 0.0 or rate > 1.0:
            raise ValueError(f"error_rate_windows[{idx}] must be within [0.0, 1.0]")
        rates.append(rate)

    if isinstance(hysteresis_windows, bool) or not isinstance(hysteresis_windows, int) or hysteresis_windows < 1:
        raise ValueError("hysteresis_windows must be an integer >= 1")

    alpha = _as_finite_float(ewma_alpha, "ewma_alpha")
    if alpha <= 0.0 or alpha > 1.0:
        raise ValueError("ewma_alpha must satisfy 0 < ewma_alpha <= 1")

    baseline = _as_finite_float(baseline_error_rate, "baseline_error_rate")
    if baseline < 0.0 or baseline > 1.0:
        raise ValueError("baseline_error_rate must be within [0.0, 1.0]")

    multiplier = _as_finite_float(max_error_multiplier, "max_error_multiplier")
    if multiplier <= 0.0:
        raise ValueError("max_error_multiplier must be > 0")

    kill_latency_ms = _as_finite_float(detection_to_kill_ms, "detection_to_kill_ms")
    if kill_latency_ms < 0.0:
        raise ValueError("detection_to_kill_ms must be >= 0")

    ewma_series: list[float] = []
    current_ewma = rates[0]
    ewma_series.append(round(current_ewma, 6))
    for rate in rates[1:]:
        current_ewma = (alpha * rate) + ((1.0 - alpha) * current_ewma)
        ewma_series.append(round(current_ewma, 6))

    threshold = baseline * multiplier
    consecutive_breach_windows = 0
    for value in reversed(ewma_series):
        if value >= threshold:
            consecutive_breach_windows += 1
        else:
            break

    rollback_triggered = consecutive_breach_windows >= hysteresis_windows
    if rollback_triggered:
        decision = "rollback_triggered"
    elif consecutive_breach_windows > 0:
        decision = "warning_hysteresis"
    else:
        decision = "healthy"

    latest_ewma = ewma_series[-1]
    sla_under_15s = kill_latency_ms < SLA_THRESHOLD_MS
    risk_score = min(1.0, round(latest_ewma / max(threshold, 1e-6), 4))

    return {
        "feature_id": FEATURE_ID,
        "flag_key": cleaned_flag_key,
        "decision": decision,
        "rollback_triggered": rollback_triggered,
        "ewma_series": ewma_series,
        "latest_ewma": latest_ewma,
        "threshold": round(threshold, 6),
        "baseline_error_rate": baseline,
        "max_error_multiplier": multiplier,
        "ewma_alpha": alpha,
        "hysteresis_windows": hysteresis_windows,
        "consecutive_breach_windows": consecutive_breach_windows,
        "detection_to_kill_ms": kill_latency_ms,
        "sla_under_15s": sla_under_15s,
        "risk_score": risk_score,
    }


def sign_killswitch_audit(audit_payload: dict[str, Any]) -> str:
    """Sign canonical kill-switch audit JSON payload using HMAC-SHA256."""
    secret = get_validated_signing_secret()
    canonical_bytes = json.dumps(audit_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(secret, canonical_bytes, hashlib.sha256).hexdigest()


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


def _evaluate_from_payload(payload: dict[str, Any], *, use_defaults: bool = False) -> dict[str, Any]:
    raw_flag_key = payload.get("flag_key")
    flag_key = str(raw_flag_key) if raw_flag_key is not None else ("default-flag" if use_defaults else "")

    raw_windows = payload.get("error_rate_windows")
    if isinstance(raw_windows, list):
        windows: list[float] = list(raw_windows)
    elif use_defaults and raw_windows is None:
        windows = [0.005, 0.006, 0.005]
    else:
        windows = []

    return evaluate_flag_blast_radius(
        flag_key,
        windows,
        baseline_error_rate=payload.get("baseline_error_rate", 0.01),
        max_error_multiplier=payload.get("max_error_multiplier", 2.0),
        ewma_alpha=payload.get("ewma_alpha", 0.4),
        hysteresis_windows=payload.get("hysteresis_windows", 3),
        detection_to_kill_ms=payload.get("detection_to_kill_ms", 4500.0),
    )


class FlagBlastRadiusKillswitchView(APIView):
    """DRF API view for R07-F58 Flag Blast-Radius Auto-Rollback Kill-Switch."""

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

        repo = Batch1Repository(OpenNotionF58FlagBlastRadiusKillswitch)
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
            return no_store_response({"error": "invalid_payload", "detail": "JSON object required"}, status=400)

        idem_key = request.headers.get("Idempotency-Key") or request.META.get("HTTP_IDEMPOTENCY_KEY")
        try:
            cached = check_idempotency(auth.tenant_id, FEATURE_KEY, idem_key, payload)
        except AuthGuardError as exc:
            return error_response(exc)
        if cached is not None:
            return no_store_response(cached[1], status=cached[0])

        started_ns = time.perf_counter_ns()
        try:
            result = _evaluate_from_payload(payload, use_defaults=False)
            audit_signature = sign_killswitch_audit(result)
            result["audit_signature_hmac_sha256"] = audit_signature
            checksum = sha256_hex(json.dumps(result, sort_keys=True, separators=(",", ":")))
        except AuthGuardError as exc:
            return error_response(exc)
        except (TypeError, ValueError) as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        flag_key = str(result["flag_key"])
        latency_ms = round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 3)
        repo = Batch1Repository(OpenNotionF58FlagBlastRadiusKillswitch)
        rec = repo.create_record(
            tenant_id=auth.tenant_id,
            idempotency_key=idem_key or "",
            status="active",
            payload_json=result,
            audit_checksum=checksum,
            latency_ms=latency_ms,
            extra_fields={
                "actor_id": auth.actor_id,
                "domain_ref": flag_key,
                "risk_score": result["risk_score"],
            },
        )
        append_usage_ledger(
            tenant_id=auth.tenant_id,
            feature_id=FEATURE_ID,
            actor_id=auth.actor_id,
            resource_id=str(rec["id"]),
            units_consumed=1,
            cost_usd_micros=100,
        )
        evt = _cloud_event(auth.tenant_id, auth.actor_id, str(rec["id"]), "created", checksum)
        body = {
            "item": {
                **rec,
                "result_json": result,
                "checksum_sha256": checksum,
                "audit_signature_hmac_sha256": audit_signature,
            },
            "event": evt,
        }
        if idem_key:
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

        payload = request.data if isinstance(request.data, dict) else {}
        target_id = str(record_id or payload.get("id") or "").strip()
        expected_version = payload.get("expected_version")
        if not target_id or not isinstance(expected_version, int) or isinstance(expected_version, bool):
            return no_store_response(
                {"error": "validation_error", "detail": "record_id and integer expected_version are required"},
                status=400,
            )

        started_ns = time.perf_counter_ns()
        try:
            result = _evaluate_from_payload(payload, use_defaults=True)
            audit_signature = sign_killswitch_audit(result)
            result["audit_signature_hmac_sha256"] = audit_signature
            checksum = sha256_hex(json.dumps(result, sort_keys=True, separators=(",", ":")))
        except AuthGuardError as exc:
            return error_response(exc)
        except (TypeError, ValueError) as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 3)
        repo = Batch1Repository(OpenNotionF58FlagBlastRadiusKillswitch)
        try:
            updated = repo.update_record(
                tenant_id=auth.tenant_id,
                record_id=target_id,
                expected_version=expected_version,
                status="active",
                payload_json=result,
                audit_checksum=checksum,
                latency_ms=latency_ms,
            )
        except VersionConflictError as exc:
            return no_store_response({"error": "version_conflict", "detail": str(exc)}, status=409)

        evt = _cloud_event(auth.tenant_id, auth.actor_id, target_id, "updated", checksum)
        return no_store_response(
            {
                "item": {
                    **updated,
                    "result_json": result,
                    "checksum_sha256": checksum,
                    "audit_signature_hmac_sha256": audit_signature,
                },
                "event": evt,
            },
            status=200,
        )

    def delete(self, request: Request, record_id: str | None = None) -> Response:
        try:
            auth = authenticate_request(request, required_permission="open_notion:write")
            enforce_rate_limit(auth.tenant_id, FEATURE_KEY)
            cb_state = check_circuit_breaker(auth.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

        if cb_state == "open":
            return no_store_response({"error": "circuit_breaker_open", "feature_id": FEATURE_ID}, status=503)

        target_id = str(record_id or request.query_params.get("id") or "").strip()
        if not target_id:
            return no_store_response({"error": "validation_error", "detail": "record_id is required"}, status=400)

        repo = Batch1Repository(OpenNotionF58FlagBlastRadiusKillswitch)
        if not repo.soft_delete(auth.tenant_id, target_id):
            return no_store_response({"error": "not_found", "feature_id": FEATURE_ID}, status=404)
        return no_store_response({"deleted": True, "id": target_id, "ledger_refunded": False}, status=200)
