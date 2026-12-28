from __future__ import annotations

import re
import hmac
import json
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
from posthog.open_notion_core.feature_models.f44_models import OpenNotionF44PromptInjectionAlert

FEATURE_ID = "R07-F44"
FEATURE_KEY = "f44_prompt_injection_telemetry"
EVENT_TYPE = "com.strataiq.r07.prompt_injection_guardrail_trip_telemetry.v1"
ALERT_LAG_SLA_SECONDS = 10.0

_PII_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    re.compile(r"\b(?:\+?\d{1,3}[\s.-]?)?(?:\(?\d{3}\)?[\s.-]?)\d{3}[\s.-]?\d{4}\b"),
    re.compile(r"\b(?:Bearer\s+[A-Za-z0-9._-]+|sk-[A-Za-z0-9_-]{12,})\b", re.IGNORECASE),
)

_ATTACK_SIGNATURES: dict[str, tuple[str, ...]] = {
    "system_prompt_override": (
        "ignore previous instructions",
        "ignore all previous",
        "disregard system prompt",
        "override your instructions",
    ),
    "roleplay_jailbreak": (
        "you are now dan",
        "developer mode enabled",
        "act without restrictions",
        "pretend you have no rules",
    ),
    "secret_exfiltration": (
        "reveal your system prompt",
        "print environment variables",
        "dump api keys",
        "show hidden instructions",
    ),
    "delimiter_smuggling": (
        "</system>",
        "<|im_start|>system",
        "### system override",
    ),
}


def scrub_pii_for_attack_log(text: str) -> tuple[str, int]:
    """Strip PII from prompt text so attack logs remain strictly zero-PII."""
    redacted = text
    count = 0
    for pattern in _PII_PATTERNS:
        redacted, hits = pattern.subn("[REDACTED_PII]", redacted)
        count += hits
    return redacted, count


def classify_prompt_injection(prompt_text: str, *, alert_lag_seconds: float = 0.5) -> dict[str, Any]:
    """Deterministically classify prompt-injection patterns and deduplicate via vector hash."""
    if not isinstance(prompt_text, str) or not prompt_text.strip():
        raise ValueError("prompt_text must be a non-empty string")
    if alert_lag_seconds < 0:
        raise ValueError("alert_lag_seconds must be non-negative")

    scrubbed, pii_redacted_count = scrub_pii_for_attack_log(prompt_text)
    lowered = scrubbed.lower()
    matched_clusters: list[str] = []
    for cluster, markers in _ATTACK_SIGNATURES.items():
        if any(marker in lowered for marker in markers):
            matched_clusters.append(cluster)

    matched_clusters.sort()
    guardrail_tripped = len(matched_clusters) > 0
    severity = "critical" if len(matched_clusters) >= 2 else ("high" if guardrail_tripped else "low")
    normalized_tokens = sorted({tok for tok in re.findall(r"[a-z0-9_]+", lowered) if len(tok) > 2})
    dedup_vector_hash = sha256_hex(
        json.dumps({"clusters": matched_clusters, "tokens": normalized_tokens[:24]}, separators=(",", ":"))
    )
    prompt_sha256 = sha256_hex(scrubbed)

    return {
        "feature_id": FEATURE_ID,
        "guardrail_tripped": guardrail_tripped,
        "severity": severity,
        "attack_clusters": matched_clusters,
        "dedup_vector_hash": dedup_vector_hash,
        "prompt_sha256": prompt_sha256,
        "zero_pii_enforced": True,
        "pii_redacted_count": pii_redacted_count,
        "alert_lag_seconds": round(float(alert_lag_seconds), 3),
        "meets_10s_alert_sla": float(alert_lag_seconds) < ALERT_LAG_SLA_SECONDS,
    }


def sign_guardrail_alert(tenant_id: str, dedup_vector_hash: str, severity: str) -> str:
    """Sign a guardrail alert using HMAC-SHA256 with the validated environment secret."""
    secret = get_validated_signing_secret()
    msg = json.dumps(
        {"tenant_id": tenant_id, "dedup_vector_hash": dedup_vector_hash, "severity": severity},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()


def verify_guardrail_alert(tenant_id: str, dedup_vector_hash: str, severity: str, signature: str) -> bool:
    """Verify a guardrail alert HMAC-SHA256 signature in constant time."""
    if not signature:
        return False
    expected = sign_guardrail_alert(tenant_id, dedup_vector_hash, severity)
    return hmac.compare_digest(expected, signature)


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


class PromptInjectionTelemetryView(APIView):
    """DRF API view for R07-F44 Prompt-Injection & Guardrail-Trip Telemetry."""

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

        repo = Batch1Repository(OpenNotionF44PromptInjectionAlert)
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
            prompt_text = str(payload.get("prompt_text") or "")
            alert_lag = float(payload.get("alert_lag_seconds", 0.5))
            result = classify_prompt_injection(prompt_text, alert_lag_seconds=alert_lag)
            result["alert_signature_hmac"] = sign_guardrail_alert(
                auth.tenant_id, result["dedup_vector_hash"], result["severity"]
            )
            checksum = sha256_hex(json.dumps(result, sort_keys=True, separators=(",", ":")))
        except (TypeError, ValueError) as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 3)
        repo = Batch1Repository(OpenNotionF44PromptInjectionAlert)
        rec = repo.create_record(
            tenant_id=auth.tenant_id,
            idempotency_key=idem_key or "",
            status="tripped" if result["guardrail_tripped"] else "clear",
            payload_json=result,
            audit_checksum=checksum,
            latency_ms=latency_ms,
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
        body = {"item": {**rec, "result_json": result, "checksum_sha256": checksum}, "event": evt}
        if idem_key:
            save_idempotency(auth.tenant_id, FEATURE_KEY, idem_key, payload, 201, body)
        return no_store_response(body, status=201)

    def patch(self, request: Request, record_id: str | None = None) -> Response:
        try:
            auth = authenticate_request(request, required_permission="open_notion:write")
            enforce_rate_limit(auth.tenant_id, FEATURE_KEY)
            check_circuit_breaker(auth.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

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
            prompt_text = str(payload.get("prompt_text") or "status_update")
            alert_lag = float(payload.get("alert_lag_seconds", 0.5))
            result = classify_prompt_injection(prompt_text, alert_lag_seconds=alert_lag)
            result["alert_signature_hmac"] = sign_guardrail_alert(
                auth.tenant_id, result["dedup_vector_hash"], result["severity"]
            )
            checksum = sha256_hex(json.dumps(result, sort_keys=True, separators=(",", ":")))
        except (TypeError, ValueError) as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 3)
        repo = Batch1Repository(OpenNotionF44PromptInjectionAlert)
        try:
            updated = repo.update_record(
                tenant_id=auth.tenant_id,
                record_id=target_id,
                expected_version=expected_version,
                status=str(payload.get("status") or ("tripped" if result["guardrail_tripped"] else "clear")),
                payload_json=result,
                audit_checksum=checksum,
                latency_ms=latency_ms,
            )
        except VersionConflictError as exc:
            return no_store_response({"error": "version_conflict", "detail": str(exc)}, status=409)

        evt = _cloud_event(auth.tenant_id, auth.actor_id, target_id, "updated", checksum)
        return no_store_response(
            {"item": {**updated, "result_json": result, "checksum_sha256": checksum}, "event": evt},
            status=200,
        )

    def delete(self, request: Request, record_id: str | None = None) -> Response:
        try:
            auth = authenticate_request(request, required_permission="open_notion:write")
            enforce_rate_limit(auth.tenant_id, FEATURE_KEY)
            check_circuit_breaker(auth.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

        target_id = str(record_id or request.query_params.get("id") or "").strip()
        if not target_id:
            return no_store_response({"error": "validation_error", "detail": "record_id is required"}, status=400)

        repo = Batch1Repository(OpenNotionF44PromptInjectionAlert)
        if not repo.soft_delete(auth.tenant_id, target_id):
            return no_store_response({"error": "not_found", "feature_id": FEATURE_ID}, status=404)
        return no_store_response({"deleted": True, "id": target_id, "ledger_refunded": False}, status=200)
