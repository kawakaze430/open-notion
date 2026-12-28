"""R07-F33: Full i18n, RTL & Regional Compliance Pack (internal.core.v1).

Provides locale direction detection, canonical gzip bundle sizing against a 15 KB SLA,
deterministic bundle planning with SHA-256 checksums, and a hardened DRF APIView
supporting cursor pagination, SSE streaming, idempotent creation, optimistic locking,
and soft deletion with non-refundable usage ledger accounting.
"""

from __future__ import annotations

import gzip
import json
import time
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

from django.http import HttpResponse, StreamingHttpResponse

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
from posthog.open_notion_core.feature_models.f33_models import OpenNotionF33I18nOverrideBundle

CONTRACT_ID = "internal.core.v1"
FEATURE_ID = "R07-F33"
EVENT_TYPE = "com.strataiq.r07.full_i18n_rtl_regional_compliance_pack.v1"
RTL_LOCALES = frozenset({"ar", "he", "fa", "ur", "ps", "dv"})
SLA_MAX_GZIP_BYTES = 15360

repo = Batch1Repository(OpenNotionF33I18nOverrideBundle)


def _canonical_json(payload: Any) -> str:
    """Serialize *payload* into deterministic canonical JSON."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _normalize_locale(locale: str) -> str:
    """Normalize BCP 47 locale tag whitespace and separator casing."""
    raw = locale.strip().replace("_", "-")
    if not raw:
        raise ValueError("locale must be a non-empty BCP 47 tag")
    return raw


def is_rtl_locale(locale: str) -> bool:
    """Return True when the primary language subtag of *locale* is RTL."""
    normalized = locale.strip().replace("_", "-")
    if not normalized:
        return False
    primary_subtag = normalized.split("-", 1)[0].lower()
    return primary_subtag in RTL_LOCALES


def measure_gzip_bundle_bytes(messages: dict[str, str]) -> int:
    """Measure gzip-compressed byte size of canonically serialized *messages*."""
    canonical_bytes = _canonical_json(messages).encode("utf-8")
    return len(gzip.compress(canonical_bytes, mtime=0))


def _normalize_messages(messages: Any) -> dict[str, str]:
    """Validate and coerce an i18n message catalog mapping."""
    if not isinstance(messages, dict):
        raise ValueError("messages must be a JSON object mapping string keys to string values")
    normalized: dict[str, str] = {}
    for key, value in messages.items():
        if not isinstance(key, str) or not key.strip():
            raise ValueError("message keys must be non-empty strings")
        if not isinstance(value, str):
            raise ValueError(f"message value for key {key!r} must be a string")
        normalized[key] = value
    return normalized


def _normalize_frameworks(compliance_frameworks: list[str] | None) -> list[str]:
    """Deduplicate and sort compliance framework identifiers."""
    if compliance_frameworks is None:
        return []
    if not isinstance(compliance_frameworks, list):
        raise ValueError("compliance_frameworks must be a list of strings")
    cleaned = sorted({item.strip().upper() for item in compliance_frameworks if isinstance(item, str) and item.strip()})
    return cleaned


def build_i18n_bundle_plan(
    *,
    tenant_id: str,
    locale: str,
    region: str,
    messages: dict[str, str],
    compliance_frameworks: list[str] | None = None,
) -> tuple[dict[str, Any], str]:
    """Build a deterministic i18n/RTL/compliance bundle plan and its SHA-256 checksum.

    Returns a tuple of ``(plan_dict, plan_checksum_sha256)``.
    """
    clean_tenant = tenant_id.strip()
    if not clean_tenant:
        raise ValueError("tenant_id must be a non-empty string")
    clean_locale = _normalize_locale(locale)
    clean_region = region.strip().upper()
    if not clean_region:
        raise ValueError("region must be a non-empty string")

    clean_messages = _normalize_messages(messages)
    frameworks = _normalize_frameworks(compliance_frameworks)
    direction = "rtl" if is_rtl_locale(clean_locale) else "ltr"
    gzip_bytes = measure_gzip_bundle_bytes(clean_messages)
    bundle_sha256 = sha256_hex(_canonical_json(clean_messages))

    plan: dict[str, Any] = {
        "contract_id": CONTRACT_ID,
        "feature_id": FEATURE_ID,
        "tenant_id": clean_tenant,
        "locale": clean_locale,
        "region": clean_region,
        "direction": direction,
        "gzip_bytes": gzip_bytes,
        "within_15kb_sla": gzip_bytes <= SLA_MAX_GZIP_BYTES,
        "icu_key_count": len(clean_messages),
        "compliance_frameworks": frameworks,
        "bundle_sha256": bundle_sha256,
    }
    checksum = sha256_hex(_canonical_json(plan))
    return plan, checksum


def _serialize_record(record: Any) -> dict[str, Any]:
    """Serialize a repository record (dict or Django model instance) to JSON-safe dict."""
    if isinstance(record, dict):
        data = dict(record)
        if "id" in data and data["id"] is not None:
            data["id"] = str(data["id"])
        return data

    serialized: dict[str, Any] = {
        "id": str(getattr(record, "id", "")),
        "tenant_id": getattr(record, "tenant_id", ""),
        "status": getattr(record, "status", "active"),
        "version": int(getattr(record, "version", 1)),
        "payload_json": getattr(record, "payload_json", {}),
        "audit_checksum": getattr(record, "audit_checksum", ""),
        "idempotency_key": getattr(record, "idempotency_key", None),
        "latency_ms": getattr(record, "latency_ms", None),
    }
    for ts_field in ("created_at", "updated_at", "deleted_at"):
        value = getattr(record, ts_field, None)
        if value is not None:
            serialized[ts_field] = value.isoformat() if hasattr(value, "isoformat") else str(value)
    return serialized


def _build_cloud_event(
    *,
    tenant_id: str,
    record_id: str,
    action: str,
    result_json: dict[str, Any],
    checksum_sha256: str,
) -> dict[str, Any]:
    """Construct a CloudEvents v1.0 envelope for state-changing bundle operations."""
    return {
        "specversion": "1.0",
        "id": str(uuid.uuid4()),
        "source": f"/tenants/{tenant_id}/features/{FEATURE_ID}",
        "type": EVENT_TYPE,
        "subject": record_id,
        "time": datetime.now(UTC).isoformat(),
        "datacontenttype": "application/json",
        "data": {
            "contract_id": CONTRACT_ID,
            "feature_id": FEATURE_ID,
            "action": action,
            "tenant_id": tenant_id,
            "record_id": record_id,
            "checksum_sha256": checksum_sha256,
            "result": result_json,
        },
    }


def _sse_frame(event_name: str, payload: dict[str, Any]) -> str:
    """Format a single Server-Sent Events frame."""
    return f"event: {event_name}\ndata: {_canonical_json(payload)}\n\n"


def _parse_positive_int(raw: Any, *, field_name: str, default: int | None = None) -> int:
    """Parse a positive integer parameter or raise ValueError."""
    if raw is None or raw == "":
        if default is not None:
            return default
        raise ValueError(f"{field_name} is required")
    try:
        parsed = int(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field_name} must be an integer") from exc
    if parsed < 1:
        raise ValueError(f"{field_name} must be >= 1")
    return parsed


def _get_idempotency_key(request: Request, body: dict[str, Any]) -> str | None:
    """Extract an idempotency key from request headers or JSON payload."""
    header_val = request.headers.get("Idempotency-Key") or request.headers.get("X-Idempotency-Key")
    if isinstance(header_val, str) and header_val.strip():
        return header_val.strip()
    body_val = body.get("idempotency_key")
    if isinstance(body_val, str) and body_val.strip():
        return body_val.strip()
    return None


class I18nRtlCompliancePackView(APIView):
    """CRUD + SSE DRF endpoint for R07-F33 Full i18n, RTL & Regional Compliance Pack."""

    repo = Batch1Repository(OpenNotionF33I18nOverrideBundle)

    def get(self, request: Request, record_id: str | None = None) -> Response | HttpResponse | StreamingHttpResponse:
        try:
            principal = authenticate_request(request, required_permission="open_notion:read")
            enforce_rate_limit(principal.tenant_id, "f33_i18n_rtl_compliance_pack")
            cb_state = check_circuit_breaker(principal.tenant_id, "f33_i18n_rtl_compliance_pack")
        except AuthGuardError as exc:
            return error_response(exc)
        if record_id is not None:
            data = self.repo.get_for_tenant(principal.tenant_id, record_id)
            if data is None:
                return no_store_response({"error": "not_found", "record_id": record_id}, status=404)
            evt = {"specversion": "1.0", "id": record_id, "type": EVENT_TYPE, "data": data}
            if request.query_params.get("stream") == "1":

                def _gen() -> Iterator[str]:
                    yield f"event: i18n_bundle\ndata: {json.dumps(evt, sort_keys=True, default=str)}\n\n"

                resp = StreamingHttpResponse(_gen(), content_type="text/event-stream")
                resp["Cache-Control"] = "no-store"
                return resp
            return no_store_response({"item": data, "event": evt, "circuit_breaker_state": cb_state})
        raw_limit = request.query_params.get("limit", "50")
        limit = min(max(int(raw_limit) if raw_limit.isdigit() else 50, 1), 100)
        items, next_cursor = self.repo.list_for_tenant_cursor(
            principal.tenant_id, limit=limit, cursor=request.query_params.get("cursor")
        )
        if request.query_params.get("stream") == "true" or "text/event-stream" in request.headers.get("Accept", ""):
            return sse_event_response(
                "f33_i18n_rtl_compliance_pack", {"feature_id": "R07-F33", "items": items, "next_cursor": next_cursor}
            )
        return no_store_response({"items": items, "next_cursor": next_cursor, "circuit_breaker_state": cb_state})

    def post(self, request: Request) -> Response:
        started = time.perf_counter()
        try:
            principal = authenticate_request(request, required_permission="open_notion:write")
            enforce_rate_limit(principal.tenant_id, "f33_i18n_rtl_compliance_pack")
            cb_state = check_circuit_breaker(principal.tenant_id, "f33_i18n_rtl_compliance_pack")
        except AuthGuardError as exc:
            return error_response(exc)
        if not isinstance(request.data, dict):
            return no_store_response({"error": "validation_error"}, status=400)
        body = dict(request.data)
        idem_key = (request.headers.get("Idempotency-Key") or "").strip()
        if idem_key:
            try:
                cached = check_idempotency(principal.tenant_id, "f33_i18n_rtl_compliance_pack", idem_key, body)
            except AuthGuardError as exc:
                return error_response(exc)
            if cached is not None:
                return no_store_response(cached[1], status=cached[0])
        try:
            raw_msgs = body.get("messages") or {}
            if not isinstance(raw_msgs, dict):
                raise ValueError("messages must be a dict")
            result, checksum = build_i18n_bundle_plan(
                tenant_id=principal.tenant_id,
                locale=str(body.get("locale", "")),
                region=str(body.get("region", "GLOBAL")),
                messages={str(k): str(v) for k, v in raw_msgs.items()},
                compliance_frameworks=[str(x) for x in (body.get("compliance_frameworks") or [])] or None,
            )
        except ValueError as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)
        stored = {**body, "result_json": result, "contract_id": CONTRACT_ID, "checksum_sha256": checksum}
        serialized = self.repo.create_record(
            tenant_id=principal.tenant_id,
            idempotency_key=idem_key,
            status="active",
            payload_json=stored,
            audit_checksum=checksum,
            latency_ms=round((time.perf_counter() - started) * 1000.0, 3),
        )
        rec_id = str(serialized["id"])
        append_usage_ledger(
            tenant_id=principal.tenant_id,
            feature_id=FEATURE_ID,
            actor_id=principal.actor_id,
            resource_id=rec_id,
            units_consumed=1,
            cost_usd_micros=100,
        )
        item_out = {**serialized, "result_json": result, "checksum_sha256": checksum}
        evt = {"specversion": "1.0", "id": rec_id, "type": EVENT_TYPE, "data": item_out}
        resp_body = {"item": item_out, "event": evt, "circuit_breaker_state": cb_state}
        if idem_key:
            save_idempotency(principal.tenant_id, "f33_i18n_rtl_compliance_pack", idem_key, body, 201, resp_body)
        return no_store_response(resp_body, status=201)

    def patch(self, request: Request, record_id: str | None = None) -> Response:
        started = time.perf_counter()
        try:
            principal = authenticate_request(request, required_permission="open_notion:write")
            enforce_rate_limit(principal.tenant_id, "f33_i18n_rtl_compliance_pack")
            cb_state = check_circuit_breaker(principal.tenant_id, "f33_i18n_rtl_compliance_pack")
        except AuthGuardError as exc:
            return error_response(exc)
        if record_id is None or not isinstance(request.data, dict):
            return no_store_response({"error": "validation_error"}, status=400)
        body = dict(request.data)
        expected_version = body.get("expected_version")
        if not isinstance(expected_version, int) or isinstance(expected_version, bool):
            return no_store_response({"error": "validation_error"}, status=400)
        existing = self.repo.get_for_tenant(principal.tenant_id, record_id)
        if existing is None:
            return no_store_response({"error": "not_found", "record_id": record_id}, status=404)
        merged = {**(existing.get("payload_json") or {}), **body}
        raw_msgs = merged.get("messages") or {}
        result, checksum = build_i18n_bundle_plan(
            tenant_id=principal.tenant_id,
            locale=str(merged.get("locale", "en-US")),
            region=str(merged.get("region", "GLOBAL")),
            messages={str(k): str(v) for k, v in raw_msgs.items()} if isinstance(raw_msgs, dict) else {},
            compliance_frameworks=[str(x) for x in (merged.get("compliance_frameworks") or [])] or None,
        )
        try:
            updated = self.repo.update_record(
                tenant_id=principal.tenant_id,
                record_id=record_id,
                expected_version=expected_version,
                status="active",
                payload_json={**merged, "result_json": result, "checksum_sha256": checksum},
                audit_checksum=checksum,
                latency_ms=round((time.perf_counter() - started) * 1000.0, 3),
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
        return no_store_response(
            {"item": {**updated, "result_json": result, "checksum_sha256": checksum}, "circuit_breaker_state": cb_state}
        )

    def delete(self, request: Request, record_id: str | None = None) -> Response:
        try:
            principal = authenticate_request(request, required_permission="open_notion:write")
            enforce_rate_limit(principal.tenant_id, "f33_i18n_rtl_compliance_pack")
        except AuthGuardError as exc:
            return error_response(exc)
        if record_id is None:
            return no_store_response({"error": "validation_error"}, status=400)
        if not self.repo.soft_delete(principal.tenant_id, record_id):
            return no_store_response({"error": "not_found", "record_id": record_id}, status=404)
        return no_store_response(
            {"deleted": True, "soft_deleted": True, "record_id": record_id, "ledger_refunded": False}
        )
