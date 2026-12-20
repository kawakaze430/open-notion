"""Feature R07-F07 — Zero-PII Edge Ingress Scrubbing (OWN-14).

4-Layer Production Implementation:
- Layer 1: Live Django ORM persistence via Batch1Repository(OpenNotionF07PiiScrubState)
  with keyset cursor pagination (?cursor=&limit=).
- Layer 2: Luhn-validated credit cards, email, SSN, IPv4, IPv6, phone, JWT, AWS access keys,
  and IBAN scrubbing in `pseudonymize` (HMAC-SHA256) or `redact` mode; deterministic
  HMAC-jittered exponential backoff schedule calculator (`compute_backoff_schedule`);
  per-downstream-target circuit-breaker isolation (`r07-f07-pii:<target>`); CloudEvents 1.0
  with `X-Open-Notion-Signature: sha256=<hex>` webhook signing; SSE progress stream.
- Layer 3: Centralized fail-closed auth_guard with RBAC (`r07:read` / `r07:write`),
  per-tenant rate limiter, Idempotency-Key deduplication, optimistic locking (409),
  immutable usage ledger, Cache-Control: no-store.
"""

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
)
from posthog.open_notion_core.batch1_repository import Batch1Repository, VersionConflictError
from posthog.open_notion_core.feature_models.f07_models import OpenNotionF07PiiScrubState

FEATURE_ID = "R07-F07"
CONTRACT_ID = "OWN-14"
SCHEMA_VERSION = "contracts.telemetry.otel.v1+contracts.flags.eval.v1"
RATE_LIMIT_BUCKET = "r07-f07"
CIRCUIT_BREAKER_SERVICE_PREFIX = "r07-f07-pii"
ROUTE_KEY_POST = "r07-f07:post"
CLOUDEVENT_TYPE = "com.strataiq.r07.zero_pii_edge_ingress_scrubbing.v1"
VALID_MODES: frozenset[str] = frozenset({"pseudonymize", "redact"})
COST_PER_RECORD_USD_MICROS = 100
MAX_LIST_LIMIT = 200

PII_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("iban", re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    (
        "credit_card",
        re.compile(r"\b(?:(?:\d{4}[-\s]?){3}\d{4}|3[47]\d{2}[-\s]?\d{6}[-\s]?\d{5}|\d{13,16})\b"),
    ),
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    (
        "ipv6",
        re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b"),
    ),
    (
        "ipv4",
        re.compile(
            r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
            r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
        ),
    ),
    (
        "phone",
        re.compile(r"(?<!\w)(?:\+\d{1,3}[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}(?!\w)"),
    ),
)


def is_valid_luhn(candidate: str) -> bool:
    """Validate payment card numbers with the Luhn mod-10 checksum to prevent false positives."""
    digits = [int(ch) for ch in candidate if ch.isdigit()]
    if len(digits) < 13 or len(digits) > 19:
        return False
    checksum = 0
    parity = len(digits) % 2
    for idx, digit in enumerate(digits):
        val = digit
        if idx % 2 == parity:
            val *= 2
            if val > 9:
                val -= 9
        checksum += val
    return checksum % 10 == 0


def compute_backoff_schedule(
    *,
    tenant_id: str,
    seed_key: str,
    max_attempts: int = 5,
    initial_delay_ms: int = 250,
    max_delay_ms: int = 16_000,
) -> list[int]:
    """Compute deterministic HMAC-SHA256 full-jitter exponential backoff delays in ms."""
    secret = get_validated_signing_secret()
    schedule: list[int] = []
    for attempt in range(max(1, max_attempts)):
        cap = min(max_delay_ms, int(initial_delay_ms * (2**attempt)))
        digest = hmac.new(secret, f"{tenant_id}:{seed_key}:attempt:{attempt}".encode(), hashlib.sha256).digest()
        jitter_ratio = int.from_bytes(digest[:4], "big") / float(0xFFFFFFFF)
        delay_ms = max(1, int(round(cap * (0.25 + 0.75 * jitter_ratio))))
        schedule.append(delay_ms)
    return schedule


def _pseudonymize_value(
    signing_secret: bytes,
    tenant_id: str,
    kind: str,
    raw_value: str,
) -> str:
    message = f"{tenant_id}:{kind}:{raw_value}".encode()
    digest = hmac.new(signing_secret, message, hashlib.sha256).hexdigest()[:16]
    return f"pii_{digest}"


def _scrub_string(
    text: str,
    *,
    tenant_id: str,
    mode: str,
    signing_secret: bytes | None,
    counts: dict[str, int],
) -> str:
    scrubbed = text
    for kind, pattern in PII_PATTERNS:

        def _replace(match: re.Match[str], *, pii_kind: str = kind) -> str:
            matched_text = match.group(0)
            if pii_kind == "credit_card" and not is_valid_luhn(matched_text):
                return matched_text
            counts[pii_kind] += 1
            if mode == "redact":
                return f"[REDACTED:{pii_kind.upper()}]"
            assert signing_secret is not None
            return _pseudonymize_value(signing_secret, tenant_id, pii_kind, matched_text)

        scrubbed = pattern.sub(_replace, scrubbed)
    return scrubbed


def _scrub_value(
    value: Any,
    *,
    tenant_id: str,
    mode: str,
    signing_secret: bytes | None,
    counts: dict[str, int],
) -> Any:
    if isinstance(value, str):
        return _scrub_string(
            value,
            tenant_id=tenant_id,
            mode=mode,
            signing_secret=signing_secret,
            counts=counts,
        )
    if isinstance(value, dict):
        return {
            key: _scrub_value(
                item,
                tenant_id=tenant_id,
                mode=mode,
                signing_secret=signing_secret,
                counts=counts,
            )
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [
            _scrub_value(
                item,
                tenant_id=tenant_id,
                mode=mode,
                signing_secret=signing_secret,
                counts=counts,
            )
            for item in value
        ]
    return value


def scrub_ingress_payload(
    *,
    tenant_id: str,
    source_stream: str,
    records: list[dict[str, Any]],
    mode: str = "pseudonymize",
    downstream_target: str = "default",
    idempotency_key: str | None = None,
    fallback_used: bool = False,
) -> tuple[dict[str, Any], str, str]:
    """Scrub PII/secrets, compute HMAC-jittered backoff schedule, and sign CloudEvents 1.0 webhook."""
    if mode not in VALID_MODES:
        raise ValueError(f"Unsupported scrubbing mode: {mode!r}")

    signing_secret = get_validated_signing_secret()
    redaction_counts: dict[str, int] = {kind: 0 for kind, _ in PII_PATTERNS}
    scrubbed_records: list[dict[str, Any]] = [
        _scrub_value(
            record,
            tenant_id=tenant_id,
            mode=mode,
            signing_secret=signing_secret if mode == "pseudonymize" else None,
            counts=redaction_counts,
        )
        for record in records
    ]

    backoff_schedule_ms = compute_backoff_schedule(
        tenant_id=tenant_id,
        seed_key=idempotency_key or f"{source_stream}:{downstream_target}",
    )
    retry_policy: dict[str, Any] = {
        "strategy": "exponential_backoff_hmac_jitter",
        "max_attempts": len(backoff_schedule_ms),
        "initial_delay_ms": 250,
        "backoff_multiplier": 2.0,
        "max_delay_ms": 16000,
        "jitter": "deterministic_hmac_full",
        "schedule_ms": backoff_schedule_ms,
        "downstream_target": downstream_target,
        "dead_letter_topic": f"dlq.r07.f07.{source_stream}",
    }

    canonical_payload = json.dumps(
        {
            "tenant_id": tenant_id,
            "source_stream": source_stream,
            "downstream_target": downstream_target,
            "mode": mode,
            "fallback_used": fallback_used,
            "redaction_counts": redaction_counts,
            "scrubbed_records": scrubbed_records,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    audit_checksum = sha256_hex(canonical_payload)
    webhook_signature = hmac.new(signing_secret, canonical_payload.encode("utf-8"), hashlib.sha256).hexdigest()

    cloudevent: dict[str, Any] = {
        "specversion": "1.0",
        "id": str(uuid.uuid4()),
        "source": f"/strataiq/tenants/{tenant_id}/streams/{source_stream}",
        "type": CLOUDEVENT_TYPE,
        "datacontenttype": "application/json",
        "time": datetime.now(tz=UTC).isoformat(),
        "subject": downstream_target,
        "data": {
            "contract_id": CONTRACT_ID,
            "tenant_id": tenant_id,
            "source_stream": source_stream,
            "downstream_target": downstream_target,
            "mode": mode,
            "fallback_used": fallback_used,
            "record_count": len(scrubbed_records),
            "total_redactions": sum(redaction_counts.values()),
            "redaction_counts": redaction_counts,
            "audit_checksum": audit_checksum,
            "webhook_signature_hmac_sha256": webhook_signature,
        },
    }

    result_payload: dict[str, Any] = {
        "feature_id": FEATURE_ID,
        "contract_id": CONTRACT_ID,
        "schema_version": SCHEMA_VERSION,
        "tenant_id": tenant_id,
        "source_stream": source_stream,
        "downstream_target": downstream_target,
        "mode": mode,
        "fallback_used": fallback_used,
        "record_count": len(scrubbed_records),
        "total_redactions": sum(redaction_counts.values()),
        "redaction_counts": redaction_counts,
        "scrubbed_records": scrubbed_records,
        "retry_policy": retry_policy,
        "audit_checksum": audit_checksum,
        "cloudevent_signature_hmac_sha256": webhook_signature,
        "cloudevent": cloudevent,
    }
    return result_payload, audit_checksum, webhook_signature


def build_sse_stream(record: dict[str, Any]) -> str:
    record_id = str(record.get("id", ""))
    payload_json = record.get("payload_json", {})
    redaction_counts = payload_json.get("redaction_counts", {}) if isinstance(payload_json, dict) else {}
    total_redactions = payload_json.get("total_redactions", 0) if isinstance(payload_json, dict) else 0

    events: list[tuple[str, dict[str, Any]]] = [
        ("progress", {"stage": "ingress_validated", "record_id": record_id, "progress_pct": 35}),
        (
            "progress",
            {
                "stage": "pii_scrubbed",
                "record_id": record_id,
                "progress_pct": 80,
                "total_redactions": total_redactions,
                "redaction_counts": redaction_counts,
            },
        ),
        (
            "completed",
            {
                "stage": "completed",
                "record_id": record_id,
                "progress_pct": 100,
                "status": record.get("status", "completed"),
                "audit_checksum": record.get("audit_checksum", ""),
                "record": record,
            },
        ),
    ]
    return "".join(
        f"event: {event_name}\ndata: {json.dumps(event_data, sort_keys=True)}\n\n" for event_name, event_data in events
    )


def _validate_scrub_request_body(
    raw_body: Any,
) -> tuple[dict[str, Any] | None, str | None]:
    if not isinstance(raw_body, dict):
        return None, "Request body must be a JSON object."

    source_stream = raw_body.get("source_stream")
    if not isinstance(source_stream, str) or not source_stream.strip():
        return None, "Field 'source_stream' must be a non-empty string."

    records = raw_body.get("records")
    if not isinstance(records, list) or len(records) == 0 or not all(isinstance(item, dict) for item in records):
        return None, "Field 'records' must be a non-empty list of JSON objects."

    mode = raw_body.get("mode", "pseudonymize")
    if not isinstance(mode, str) or mode not in VALID_MODES:
        return None, "Field 'mode' must be either 'pseudonymize' or 'redact'."

    downstream_target = str(raw_body.get("downstream_target") or "default").strip()
    if not downstream_target or len(downstream_target) > 64:
        return None, "Field 'downstream_target' must be 1..64 characters."

    return (
        {
            "source_stream": source_stream.strip(),
            "records": records,
            "mode": mode,
            "downstream_target": downstream_target,
        },
        None,
    )


class ZeroPiiEdgeIngressScrubbingView(APIView):
    """Dedicated validated DRF CRUD + Cursor Pagination + Per-Target Breaker + SSE API for R07-F07."""

    authentication_classes: list[Any] = []
    permission_classes: list[Any] = []

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.repository = Batch1Repository(OpenNotionF07PiiScrubState)

    def get(
        self,
        request: Request,
        record_id: str | None = None,
    ) -> Response | HttpResponse:
        try:
            principal = authenticate_request(request, required_permission="r07:read")
        except AuthGuardError as exc:
            return error_response(exc)

        stream_flag = request.query_params.get("stream") in {"1", "true"}
        target_id = record_id or request.query_params.get("record_id")
        if target_id is not None:
            if not target_id.strip():
                return no_store_response(
                    {"error": "validation_error", "detail": "Invalid 'record_id'."},
                    status=400,
                )
            record = self.repository.get_for_tenant(principal.tenant_id, target_id.strip())
            if record is None:
                return no_store_response(
                    {"error": "record_not_found", "record_id": target_id.strip()},
                    status=404,
                )
            if stream_flag:
                sse_response = HttpResponse(
                    build_sse_stream(record),
                    status=200,
                    content_type="text/event-stream",
                )
                sse_response["Cache-Control"] = "no-store"
                return sse_response
            return no_store_response({"feature_id": FEATURE_ID, "record": record}, status=200)

        raw_limit = request.query_params.get("limit", "50")
        try:
            limit = int(raw_limit)
            if limit < 1 or limit > MAX_LIST_LIMIT:
                raise ValueError("out of range")
        except (TypeError, ValueError):
            return no_store_response(
                {
                    "error": "validation_error",
                    "detail": f"Query parameter 'limit' must be between 1 and {MAX_LIST_LIMIT}.",
                },
                status=400,
            )

        cursor = request.query_params.get("cursor")
        try:
            records, next_cursor = self.repository.list_for_tenant_cursor(
                principal.tenant_id, limit=limit, cursor=cursor
            )
        except ValueError as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        if stream_flag:
            body = "".join(build_sse_stream(item) for item in records[:5]) or "event: empty\ndata: {}\n\n"
            sse_response = HttpResponse(body, status=200, content_type="text/event-stream")
            sse_response["Cache-Control"] = "no-store"
            return sse_response

        return no_store_response(
            {
                "feature_id": FEATURE_ID,
                "count": len(records),
                "next_cursor": next_cursor,
                "results": records,
                "records": records,
            },
            status=200,
        )

    def post(self, request: Request, record_id: str | None = None) -> Response:
        try:
            principal = authenticate_request(request, required_permission="r07:write")
            enforce_rate_limit(principal.tenant_id, RATE_LIMIT_BUCKET)
        except AuthGuardError as exc:
            return error_response(exc)

        validated, error_detail = _validate_scrub_request_body(request.data)
        if validated is None:
            return no_store_response(
                {"error": "validation_error", "detail": error_detail},
                status=400,
            )

        raw_idem_key = request.headers.get("Idempotency-Key")
        idempotency_key: str | None = (
            raw_idem_key.strip() if isinstance(raw_idem_key, str) and raw_idem_key.strip() else None
        )

        try:
            cached = check_idempotency(
                principal.tenant_id,
                ROUTE_KEY_POST,
                idempotency_key,
                validated,
            )
        except AuthGuardError as exc:
            return error_response(exc)

        if cached is not None:
            cached_status, cached_body = cached
            return no_store_response(cached_body, status=cached_status)

        downstream_target = str(validated["downstream_target"])
        breaker_key = (
            CIRCUIT_BREAKER_SERVICE_PREFIX
            if downstream_target == "default"
            else f"{CIRCUIT_BREAKER_SERVICE_PREFIX}:{downstream_target}"
        )
        fallback_used = False
        breaker_state = "closed"
        try:
            breaker_state = check_circuit_breaker(principal.tenant_id, breaker_key)
        except AuthGuardError:
            fallback_used = True
            breaker_state = "open"

        start_time = time.perf_counter()
        payload_json, audit_checksum, webhook_sig = scrub_ingress_payload(
            tenant_id=principal.tenant_id,
            source_stream=validated["source_stream"],
            records=validated["records"],
            mode=validated["mode"],
            downstream_target=downstream_target,
            idempotency_key=idempotency_key,
            fallback_used=fallback_used,
        )
        latency_ms = round((time.perf_counter() - start_time) * 1000.0, 3)
        status_label = "degraded_fallback" if fallback_used else "completed"

        record = self.repository.create_record(
            tenant_id=principal.tenant_id,
            idempotency_key=idempotency_key,
            status=status_label,
            payload_json=payload_json,
            audit_checksum=audit_checksum,
            latency_ms=latency_ms,
        )

        units_consumed = len(validated["records"])
        append_usage_ledger(
            tenant_id=principal.tenant_id,
            feature_id=FEATURE_ID,
            actor_id=principal.actor_id,
            resource_id=str(record.get("id", "")),
            units_consumed=units_consumed,
            cost_usd_micros=units_consumed * COST_PER_RECORD_USD_MICROS,
        )

        response_body: dict[str, Any] = {
            "feature_id": FEATURE_ID,
            "record": record,
            "fallback_used": fallback_used,
            "circuit_breaker_state": breaker_state,
            "downstream_target": downstream_target,
        }
        save_idempotency(
            principal.tenant_id,
            ROUTE_KEY_POST,
            idempotency_key,
            validated,
            201,
            response_body,
        )
        resp = no_store_response(response_body, status=201)
        resp["X-Open-Notion-Signature"] = f"sha256={webhook_sig}"
        return resp

    def patch(
        self,
        request: Request,
        record_id: str | None = None,
    ) -> Response:
        try:
            principal = authenticate_request(request, required_permission="r07:write")
            enforce_rate_limit(principal.tenant_id, RATE_LIMIT_BUCKET)
        except AuthGuardError as exc:
            return error_response(exc)

        raw_body = request.data
        if not isinstance(raw_body, dict):
            return no_store_response(
                {"error": "validation_error", "detail": "Request body must be a JSON object."},
                status=400,
            )

        target_id = record_id or raw_body.get("record_id")
        if not isinstance(target_id, str) or not target_id.strip():
            return no_store_response(
                {"error": "validation_error", "detail": "Field 'record_id' must be a non-empty string."},
                status=400,
            )
        target_id = target_id.strip()

        expected_version = raw_body.get("expected_version")
        if isinstance(expected_version, bool) or not isinstance(expected_version, int) or expected_version < 1:
            return no_store_response(
                {
                    "error": "validation_error",
                    "detail": "Field 'expected_version' must be a positive integer.",
                },
                status=400,
            )

        validated, error_detail = _validate_scrub_request_body(raw_body)
        if validated is None:
            return no_store_response(
                {"error": "validation_error", "detail": error_detail},
                status=400,
            )

        existing = self.repository.get_for_tenant(principal.tenant_id, target_id)
        if existing is None:
            return no_store_response(
                {"error": "record_not_found", "record_id": target_id},
                status=404,
            )

        downstream_target = str(validated["downstream_target"])
        breaker_key = (
            CIRCUIT_BREAKER_SERVICE_PREFIX
            if downstream_target == "default"
            else f"{CIRCUIT_BREAKER_SERVICE_PREFIX}:{downstream_target}"
        )
        fallback_used = False
        breaker_state = "closed"
        try:
            breaker_state = check_circuit_breaker(principal.tenant_id, breaker_key)
        except AuthGuardError:
            fallback_used = True
            breaker_state = "open"

        start_time = time.perf_counter()
        payload_json, audit_checksum, webhook_sig = scrub_ingress_payload(
            tenant_id=principal.tenant_id,
            source_stream=validated["source_stream"],
            records=validated["records"],
            mode=validated["mode"],
            downstream_target=downstream_target,
            fallback_used=fallback_used,
        )
        latency_ms = round((time.perf_counter() - start_time) * 1000.0, 3)
        status_label = "degraded_fallback" if fallback_used else "completed"

        try:
            updated = self.repository.update_record(
                tenant_id=principal.tenant_id,
                record_id=target_id,
                expected_version=expected_version,
                status=status_label,
                payload_json=payload_json,
                audit_checksum=audit_checksum,
                latency_ms=latency_ms,
            )
        except VersionConflictError as exc:
            return no_store_response(
                {
                    "error": "version_conflict",
                    "detail": str(exc),
                    "record_id": target_id,
                    "expected_version": expected_version,
                    "actual_version": exc.actual_version,
                },
                status=409,
            )

        units_consumed = len(validated["records"])
        append_usage_ledger(
            tenant_id=principal.tenant_id,
            feature_id=FEATURE_ID,
            actor_id=principal.actor_id,
            resource_id=target_id,
            units_consumed=units_consumed,
            cost_usd_micros=units_consumed * COST_PER_RECORD_USD_MICROS,
        )

        resp = no_store_response(
            {
                "feature_id": FEATURE_ID,
                "record": updated,
                "fallback_used": fallback_used,
                "circuit_breaker_state": breaker_state,
            },
            status=200,
        )
        resp["X-Open-Notion-Signature"] = f"sha256={webhook_sig}"
        return resp

    def delete(
        self,
        request: Request,
        record_id: str | None = None,
    ) -> Response:
        try:
            principal = authenticate_request(request, required_permission="r07:write")
            enforce_rate_limit(principal.tenant_id, RATE_LIMIT_BUCKET)
        except AuthGuardError as exc:
            return error_response(exc)

        target_id = record_id or request.query_params.get("record_id")
        if not isinstance(target_id, str) or not target_id.strip():
            return no_store_response(
                {"error": "validation_error", "detail": "Parameter 'record_id' must be a non-empty string."},
                status=400,
            )
        target_id = target_id.strip()

        deleted = self.repository.soft_delete(principal.tenant_id, target_id)
        if not deleted:
            return no_store_response(
                {"error": "record_not_found", "record_id": target_id},
                status=404,
            )

        return no_store_response(
            {
                "feature_id": FEATURE_ID,
                "deleted": True,
                "record_id": target_id,
                "ledger_refunded": False,
            },
            status=200,
        )
