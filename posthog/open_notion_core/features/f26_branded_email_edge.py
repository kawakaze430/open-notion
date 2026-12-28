"""R07-F26: R25 Branded Email Edge & Inbound Reply Pipe (OWN-18).

Implements DKIM HMAC-SHA256 header signing/verification, MTA-STS policy evaluation,
inbound reply-pipe token minting, SLA latency tracking, and tenant-scoped DRF
endpoints with idempotency, optimistic locking, immutable usage ledger writes,
CloudEvents 1.0 envelopes, and SSE streaming.
"""

from __future__ import annotations

import re
import hmac
import json
import time
import uuid
import base64
import hashlib
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

from django.http import StreamingHttpResponse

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
from posthog.open_notion_core.feature_models.f26_models import OpenNotionF26CommsDeliveryLogState

FEATURE_ID: str = "R07-F26"
FEATURE_KEY: str = "r07_f26"
OWNERSHIP_CODE: str = "OWN-18"
EVENT_TYPE: str = "com.strataiq.r07.r25_branded_email_edge_inbound_reply_pipe.v1"
CONTRACT_ID: str = "contracts.download.rpc.v1"
SCHEMA_VERSION: str = "1.0.0"
SLA_ENQUEUE_MS: float = 120.0

DKIM_SELECTOR: str = "open-notion"
VALID_MTA_STS_MODES: frozenset[str] = frozenset({"enforce", "testing", "none"})
VALID_RECORD_STATUSES: frozenset[str] = frozenset(
    {"active", "paused", "queued", "delivered", "bounced", "failed", "archived"}
)
_EMAIL_RE: re.Pattern[str] = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")
_MAX_EMAIL_LEN: int = 254
_MAX_SUBJECT_LEN: int = 998

repo = Batch1Repository(OpenNotionF26CommsDeliveryLogState)


def _validate_email(value: str, field_name: str) -> str:
    cleaned = value.strip().lower()
    if not cleaned or len(cleaned) > _MAX_EMAIL_LEN or not _EMAIL_RE.match(cleaned):
        raise ValueError(f"Invalid {field_name} email address.")
    return cleaned


def _extract_domain(email: str) -> str:
    cleaned = email.strip().lower()
    if "@" not in cleaned:
        raise ValueError("Email address must contain '@'.")
    return cleaned.rsplit("@", 1)[1]


def _build_reply_pipe_token(
    *,
    tenant_id: str,
    thread_id: str,
    sender: str,
    recipient: str,
) -> str:
    secret = get_validated_signing_secret()
    payload = f"{tenant_id}|{thread_id}|{sender}|{recipient}".encode()
    return hmac.new(secret, payload, hashlib.sha256).hexdigest()


def sign_dkim_header(
    sender: str,
    recipient: str,
    subject: str,
    body_text: str,
) -> str:
    """Sign outbound email fields using HMAC-SHA256 and return a DKIM-style header."""
    norm_sender = sender.strip().lower()
    norm_recipient = recipient.strip().lower()
    domain = _extract_domain(norm_sender)
    body_digest = hashlib.sha256(body_text.encode("utf-8")).digest()
    body_hash_b64 = base64.b64encode(body_digest).decode("ascii")

    canonical = (
        f"v=1;a=hmac-sha256;d={domain};s={DKIM_SELECTOR};"
        f"from={norm_sender};to={norm_recipient};subject={subject};bh={body_hash_b64}"
    )
    secret = get_validated_signing_secret()
    signature_hex = hmac.new(secret, canonical.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"v=1; a=hmac-sha256; d={domain}; s={DKIM_SELECTOR}; bh={body_hash_b64}; b={signature_hex}"


def verify_dkim_header(
    header: str,
    sender: str,
    recipient: str,
    subject: str,
    body_text: str,
) -> bool:
    """Verify a DKIM header in constant time against the provided email fields."""
    if not header or not header.strip():
        return False
    try:
        expected = sign_dkim_header(
            sender=sender,
            recipient=recipient,
            subject=subject,
            body_text=body_text,
        )
    except ValueError:
        return False
    return hmac.compare_digest(header.strip(), expected)


def build_email_dispatch_plan(
    *,
    tenant_id: str,
    sender: str,
    recipient: str,
    subject: str,
    body_text: str,
    mta_sts_mode: str = "enforce",
    reply_to_thread_id: str | None = None,
    fallback_used: bool = False,
) -> tuple[dict[str, Any], str]:
    """Validate inputs and construct a signed email dispatch plan with SHA-256 checksum."""
    started = time.perf_counter()

    norm_tenant = tenant_id.strip()
    if not norm_tenant:
        raise ValueError("tenant_id must be a non-empty string.")

    norm_sender = _validate_email(sender, "sender")
    norm_recipient = _validate_email(recipient, "recipient")

    norm_subject = subject.strip()
    if not norm_subject or len(norm_subject) > _MAX_SUBJECT_LEN:
        raise ValueError("subject must be non-empty and at most 998 characters.")

    norm_mta_sts = mta_sts_mode.strip().lower()
    if norm_mta_sts not in VALID_MTA_STS_MODES:
        raise ValueError("mta_sts_mode must be one of 'enforce', 'testing', or 'none'.")

    sender_domain = _extract_domain(norm_sender)
    recipient_domain = _extract_domain(norm_recipient)

    dkim_header = sign_dkim_header(
        sender=norm_sender,
        recipient=norm_recipient,
        subject=norm_subject,
        body_text=body_text,
    )
    dkim_verified = verify_dkim_header(
        dkim_header,
        sender=norm_sender,
        recipient=norm_recipient,
        subject=norm_subject,
        body_text=body_text,
    )

    if norm_mta_sts == "enforce":
        mta_sts_status = "enforced_tls"
    elif norm_mta_sts == "testing":
        mta_sts_status = "report_only"
    else:
        mta_sts_status = "disabled"

    mta_sts_policy: dict[str, Any] = {
        "mode": norm_mta_sts,
        "policy_status": mta_sts_status,
        "tls_required": norm_mta_sts == "enforce",
        "mx_domain": recipient_domain,
        "max_age_seconds": 604800 if norm_mta_sts != "none" else 0,
    }

    thread_id = (
        reply_to_thread_id.strip()
        if reply_to_thread_id is not None and reply_to_thread_id.strip()
        else f"thr_{uuid.uuid4().hex[:16]}"
    )
    reply_pipe_token = _build_reply_pipe_token(
        tenant_id=norm_tenant,
        thread_id=thread_id,
        sender=norm_sender,
        recipient=norm_recipient,
    )
    reply_pipe_address = f"reply+{thread_id}.{reply_pipe_token[:16]}@{sender_domain}"

    enqueue_latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
    sla_met = enqueue_latency_ms < SLA_ENQUEUE_MS

    result: dict[str, Any] = {
        "feature_id": FEATURE_ID,
        "ownership": OWNERSHIP_CODE,
        "contract_id": CONTRACT_ID,
        "schema_version": SCHEMA_VERSION,
        "tenant_id": norm_tenant,
        "sender": norm_sender,
        "sender_domain": sender_domain,
        "recipient": norm_recipient,
        "recipient_domain": recipient_domain,
        "subject": norm_subject,
        "body_sha256": sha256_hex(body_text),
        "dkim_header": dkim_header,
        "dkim_verified": dkim_verified,
        "mta_sts": mta_sts_policy,
        "mta_sts_mode": norm_mta_sts,
        "mta_sts_status": mta_sts_status,
        "reply_to_thread_id": thread_id,
        "reply_pipe_token": reply_pipe_token,
        "reply_pipe_address": reply_pipe_address,
        "fallback_used": fallback_used,
        "enqueue_latency_ms": enqueue_latency_ms,
        "sla_target_ms": SLA_ENQUEUE_MS,
        "sla_met": sla_met,
    }

    canonical_json = json.dumps(result, sort_keys=True, separators=(",", ":"))
    checksum_sha256 = sha256_hex(canonical_json)
    return result, checksum_sha256


def _build_cloud_event(
    *,
    tenant_id: str,
    actor_id: str,
    record_id: str,
    data: dict[str, Any],
) -> dict[str, Any]:
    return {
        "specversion": "1.0",
        "id": str(uuid.uuid4()),
        "source": f"urn:strataiq:open-notion:{FEATURE_KEY}:{tenant_id}",
        "type": EVENT_TYPE,
        "subject": record_id,
        "time": datetime.now(UTC).isoformat(),
        "datacontenttype": "application/json",
        "contractid": CONTRACT_ID,
        "schemaversion": SCHEMA_VERSION,
        "actorid": actor_id,
        "data": data,
    }


def _parse_body(request: Request) -> dict[str, Any]:
    raw_data: Any = request.data
    if isinstance(raw_data, dict):
        return {str(k): v for k, v in raw_data.items()}
    return {}


def _parse_limit(raw_limit: str | None, default: int = 20, maximum: int = 100) -> int:
    if raw_limit is None or not raw_limit.strip():
        return default
    try:
        parsed = int(raw_limit)
    except ValueError:
        return default
    return max(1, min(parsed, maximum))


def _is_sse_request(request: Request) -> bool:
    stream_param = str(request.query_params.get("stream", "")).strip().lower()
    if stream_param in {"1", "true", "yes"}:
        return True
    accept_header = str(request.headers.get("Accept", "")).lower()
    return "text/event-stream" in accept_header


class BrandedEmailEdgeView(APIView):
    """DRF APIView for R07-F26 Branded Email Edge & Inbound Reply Pipe."""

    authentication_classes: list[Any] = []
    permission_classes: list[Any] = []

    def get(
        self,
        request: Request,
        record_id: str | None = None,
    ) -> Response | StreamingHttpResponse:
        try:
            principal = authenticate_request(request, required_permission="open_notion:read")
            enforce_rate_limit(principal.tenant_id, FEATURE_KEY)
            circuit_state = check_circuit_breaker(principal.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

        if _is_sse_request(request):
            if record_id is not None:
                record = repo.get_for_tenant(principal.tenant_id, record_id)
                if record is None:
                    return no_store_response(
                        {"error": "not_found", "record_id": record_id},
                        status=404,
                    )
                sse_items: list[dict[str, Any]] = [record]
                next_cursor: str | None = None
            else:
                limit = _parse_limit(request.query_params.get("limit"))
                cursor = request.query_params.get("cursor") or None
                sse_items, next_cursor = repo.list_for_tenant_cursor(
                    principal.tenant_id,
                    limit=limit,
                    cursor=cursor,
                )

            def _event_stream() -> Iterator[str]:
                for item in sse_items:
                    serialized = json.dumps(item, separators=(",", ":"))
                    yield f"event: delivery_log\ndata: {serialized}\n\n"
                footer = json.dumps(
                    {
                        "count": len(sse_items),
                        "next_cursor": next_cursor,
                        "circuit_breaker": circuit_state,
                        "contract_id": CONTRACT_ID,
                        "schema_version": SCHEMA_VERSION,
                    },
                    separators=(",", ":"),
                )
                yield f"event: complete\ndata: {footer}\n\n"

            stream_response = StreamingHttpResponse(
                _event_stream(),
                content_type="text/event-stream",
            )
            stream_response["Cache-Control"] = "no-store"
            stream_response["X-Accel-Buffering"] = "no"
            return stream_response

        if record_id is not None:
            record = repo.get_for_tenant(principal.tenant_id, record_id)
            if record is None:
                return no_store_response(
                    {"error": "not_found", "record_id": record_id},
                    status=404,
                )
            return no_store_response(
                {
                    "record": record,
                    "circuit_breaker": circuit_state,
                    "contract_id": CONTRACT_ID,
                    "schema_version": SCHEMA_VERSION,
                },
                status=200,
            )

        limit = _parse_limit(request.query_params.get("limit"))
        cursor = request.query_params.get("cursor") or None
        items, next_cursor = repo.list_for_tenant_cursor(
            principal.tenant_id,
            limit=limit,
            cursor=cursor,
        )
        return no_store_response(
            {
                "items": items,
                "next_cursor": next_cursor,
                "count": len(items),
                "circuit_breaker": circuit_state,
                "contract_id": CONTRACT_ID,
                "schema_version": SCHEMA_VERSION,
            },
            status=200,
        )

    def post(self, request: Request) -> Response:
        started = time.perf_counter()
        try:
            principal = authenticate_request(request, required_permission="open_notion:write")
            enforce_rate_limit(principal.tenant_id, FEATURE_KEY)
            circuit_state = check_circuit_breaker(principal.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

        body = _parse_body(request)
        idem_key = (
            str(request.headers.get("Idempotency-Key") or "")
            or str(request.headers.get("X-Idempotency-Key") or "")
            or str(body.get("idempotency_key") or "")
        ).strip()
        if not idem_key:
            return no_store_response(
                {
                    "error": "missing_idempotency_key",
                    "detail": "Idempotency-Key header or idempotency_key field is required.",
                },
                status=400,
            )

        try:
            cached = check_idempotency(principal.tenant_id, FEATURE_KEY, idem_key, body)
        except AuthGuardError as exc:
            return error_response(exc)

        if cached is not None:
            cached_status, cached_body = cached
            return no_store_response(cached_body, status=cached_status)

        sender = str(body.get("sender") or "")
        recipient = str(body.get("recipient") or "")
        subject = str(body.get("subject") or "")
        body_text = str(body.get("body_text") or "")
        mta_sts_mode = str(body.get("mta_sts_mode") or "enforce")
        raw_thread_id = body.get("reply_to_thread_id")
        reply_to_thread_id = str(raw_thread_id) if raw_thread_id is not None else None
        fallback_used = bool(body.get("fallback_used", False))

        try:
            dispatch_plan, checksum_sha256 = build_email_dispatch_plan(
                tenant_id=principal.tenant_id,
                sender=sender,
                recipient=recipient,
                subject=subject,
                body_text=body_text,
                mta_sts_mode=mta_sts_mode,
                reply_to_thread_id=reply_to_thread_id,
                fallback_used=fallback_used,
            )
        except ValueError as exc:
            return no_store_response(
                {"error": "validation_error", "detail": str(exc)},
                status=400,
            )

        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
        record = repo.create_record(
            tenant_id=principal.tenant_id,
            idempotency_key=idem_key,
            status="active",
            payload_json=dispatch_plan,
            audit_checksum=checksum_sha256,
            latency_ms=latency_ms,
        )

        resource_id = str(record.get("id") or record.get("record_id") or idem_key)
        append_usage_ledger(
            tenant_id=principal.tenant_id,
            feature_id=FEATURE_ID,
            actor_id=principal.actor_id,
            resource_id=resource_id,
            units_consumed=1,
            cost_usd_micros=100,
        )

        cloud_event = _build_cloud_event(
            tenant_id=principal.tenant_id,
            actor_id=principal.actor_id,
            record_id=resource_id,
            data=dispatch_plan,
        )

        item_out = {
            **record,
            "result_json": {**dispatch_plan, "contract_id": CONTRACT_ID},
            "checksum_sha256": checksum_sha256,
        }
        response_body: dict[str, Any] = {
            "item": item_out,
            "record": record,
            "dispatch_plan": dispatch_plan,
            "audit_checksum": checksum_sha256,
            "cloud_event": cloud_event,
            "circuit_breaker": circuit_state,
            "contract_id": CONTRACT_ID,
            "schema_version": SCHEMA_VERSION,
            "usage_recorded": True,
        }
        save_idempotency(
            principal.tenant_id,
            FEATURE_KEY,
            idem_key,
            body,
            201,
            response_body,
        )
        return no_store_response(response_body, status=201)

    def patch(
        self,
        request: Request,
        record_id: str | None = None,
    ) -> Response:
        started = time.perf_counter()
        try:
            principal = authenticate_request(request, required_permission="open_notion:write")
            enforce_rate_limit(principal.tenant_id, FEATURE_KEY)
            circuit_state = check_circuit_breaker(principal.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

        body = _parse_body(request)
        target_id = (record_id or str(body.get("record_id") or "")).strip()
        if not target_id:
            return no_store_response(
                {"error": "missing_record_id", "detail": "record_id is required."},
                status=400,
            )

        raw_expected_version = body.get("expected_version")
        if (
            isinstance(raw_expected_version, bool)
            or not isinstance(raw_expected_version, int)
            or raw_expected_version < 1
        ):
            return no_store_response(
                {
                    "error": "invalid_expected_version",
                    "detail": "expected_version must be a positive integer.",
                },
                status=400,
            )

        existing = repo.get_for_tenant(principal.tenant_id, target_id)
        if existing is None:
            return no_store_response(
                {"error": "not_found", "record_id": target_id},
                status=404,
            )

        existing_payload_raw = existing.get("payload_json")
        existing_payload: dict[str, Any] = (
            {str(k): v for k, v in existing_payload_raw.items()} if isinstance(existing_payload_raw, dict) else {}
        )

        new_status = str(body.get("status") or existing.get("status") or "active").strip().lower()
        if new_status not in VALID_RECORD_STATUSES:
            return no_store_response(
                {
                    "error": "validation_error",
                    "detail": f"Unsupported status '{new_status}'.",
                },
                status=400,
            )

        sender = str(body.get("sender") or existing_payload.get("sender") or "")
        recipient = str(body.get("recipient") or existing_payload.get("recipient") or "")
        subject = str(body.get("subject") or existing_payload.get("subject") or "")
        body_text = str(body.get("body_text") if "body_text" in body else existing_payload.get("body_text", ""))
        mta_sts_mode = str(body.get("mta_sts_mode") or existing_payload.get("mta_sts_mode") or "enforce")
        raw_thread_id = body.get("reply_to_thread_id", existing_payload.get("reply_to_thread_id"))
        reply_to_thread_id = str(raw_thread_id) if raw_thread_id is not None else None
        fallback_used = bool(body.get("fallback_used", existing_payload.get("fallback_used", False)))

        try:
            dispatch_plan, checksum_sha256 = build_email_dispatch_plan(
                tenant_id=principal.tenant_id,
                sender=sender,
                recipient=recipient,
                subject=subject,
                body_text=body_text,
                mta_sts_mode=mta_sts_mode,
                reply_to_thread_id=reply_to_thread_id,
                fallback_used=fallback_used,
            )
        except ValueError as exc:
            return no_store_response(
                {"error": "validation_error", "detail": str(exc)},
                status=400,
            )

        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
        try:
            updated = repo.update_record(
                tenant_id=principal.tenant_id,
                record_id=target_id,
                expected_version=raw_expected_version,
                status=new_status,
                payload_json=dispatch_plan,
                audit_checksum=checksum_sha256,
                latency_ms=latency_ms,
            )
        except VersionConflictError as exc:
            return no_store_response(
                {
                    "error": "version_conflict",
                    "record_id": target_id,
                    "expected_version": exc.expected_version,
                    "actual_version": exc.actual_version,
                },
                status=409,
            )

        cloud_event = _build_cloud_event(
            tenant_id=principal.tenant_id,
            actor_id=principal.actor_id,
            record_id=target_id,
            data=dispatch_plan,
        )
        return no_store_response(
            {
                "record": updated,
                "dispatch_plan": dispatch_plan,
                "audit_checksum": checksum_sha256,
                "cloud_event": cloud_event,
                "circuit_breaker": circuit_state,
                "contract_id": CONTRACT_ID,
                "schema_version": SCHEMA_VERSION,
            },
            status=200,
        )

    def delete(
        self,
        request: Request,
        record_id: str | None = None,
    ) -> Response:
        try:
            principal = authenticate_request(request, required_permission="open_notion:write")
            enforce_rate_limit(principal.tenant_id, FEATURE_KEY)
            check_circuit_breaker(principal.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

        target_id = (record_id or str(request.query_params.get("record_id") or "")).strip()
        if not target_id:
            return no_store_response(
                {"error": "missing_record_id", "detail": "record_id is required."},
                status=400,
            )

        deleted = repo.soft_delete(principal.tenant_id, target_id)
        if not deleted:
            return no_store_response(
                {"error": "not_found", "record_id": target_id},
                status=404,
            )

        return no_store_response(
            {
                "deleted": True,
                "soft_deleted": True,
                "record_id": target_id,
                "ledger_refunded": False,
                "contract_id": CONTRACT_ID,
                "schema_version": SCHEMA_VERSION,
            },
            status=200,
        )
