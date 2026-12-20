from __future__ import annotations

import re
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
from posthog.open_notion_core.feature_models.f56_models import OpenNotionF56HistoricalEventBackfill

FEATURE_ID = "R07-F56"
FEATURE_KEY = "f56_historical_event_backfill"
EVENT_TYPE = "com.strataiq.r07.zero_downtime_historical_event_backfill.v1"

ALLOWED_SOURCE_PLATFORMS = frozenset({"amplitude", "mixpanel", "segment", "s3_parquet", "custom"})
SLA_100M_MINUTES = 15.0
REDACTED_MARKER = "[REDACTED]"

_TOKEN_RE = re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]+=*|\bsk-[A-Za-z0-9_\-]{12,}")
_EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_PHONE_RE = re.compile(r"(?<!\w)(?:\+?\d{1,3}[\s.\-]?)?(?:\(\d{3}\)|\d{3})[\s.\-]?\d{3}[\s.\-]?\d{4}(?!\w)")
_PII_PATTERNS: tuple[re.Pattern[str], ...] = (_TOKEN_RE, _EMAIL_RE, _SSN_RE, _PHONE_RE)


def _scrub_value(value: Any) -> tuple[Any, int]:
    if isinstance(value, str):
        scrubbed = value
        redactions = 0
        for pattern in _PII_PATTERNS:
            scrubbed, count = pattern.subn(REDACTED_MARKER, scrubbed)
            redactions += count
        return scrubbed, redactions
    if isinstance(value, dict):
        return scrub_event_pii(value)
    if isinstance(value, list):
        items: list[Any] = []
        redactions = 0
        for item in value:
            clean_item, count = _scrub_value(item)
            items.append(clean_item)
            redactions += count
        return items, redactions
    return value, 0


def scrub_event_pii(properties: dict[str, Any]) -> tuple[dict[str, Any], int]:
    """Recursively redact emails, SSNs, phone numbers, and Bearer/sk- tokens."""
    if not isinstance(properties, dict):
        raise ValueError("properties must be a dict")
    cleaned: dict[str, Any] = {}
    total_redactions = 0
    for key, value in properties.items():
        clean_value, count = _scrub_value(value)
        cleaned[str(key)] = clean_value
        total_redactions += count
    return cleaned, total_redactions


def plan_historical_backfill(
    source_platform: str,
    events: list[dict[str, Any]],
    *,
    partition_count: int = 8,
    target_events_per_min: int = 7_000_000,
) -> dict[str, Any]:
    """Validate, scrub PII, deduplicate with UUIDv5, and bucket historical backfill events."""
    platform = str(source_platform).strip().lower()
    if platform not in ALLOWED_SOURCE_PLATFORMS:
        allowed = ", ".join(sorted(ALLOWED_SOURCE_PLATFORMS))
        raise ValueError(f"source_platform must be one of: {allowed}")
    if not isinstance(events, list) or not events:
        raise ValueError("events must be a non-empty list of dicts")
    if isinstance(partition_count, bool) or partition_count < 1:
        raise ValueError("partition_count must be a positive integer")
    if isinstance(target_events_per_min, bool) or target_events_per_min < 1:
        raise ValueError("target_events_per_min must be a positive integer")

    seen_ids: set[str] = set()
    deduplicated_count = 0
    pii_redactions_count = 0
    partition_counts: dict[str, int] = {str(idx): 0 for idx in range(partition_count)}
    unique_event_ids: list[str] = []

    for idx, event in enumerate(events):
        if not isinstance(event, dict):
            raise ValueError(f"events[{idx}] must be a dict")

        distinct_id = str(event.get("distinct_id", ""))
        event_name = str(event.get("event", event.get("event_name", "")))
        timestamp = str(event.get("timestamp", ""))
        raw_props = event.get("properties", {})
        if not isinstance(raw_props, dict):
            raise ValueError(f"events[{idx}].properties must be a dict")

        props_sha256 = sha256_hex(json.dumps(raw_props, sort_keys=True, separators=(",", ":")))
        _, redactions = scrub_event_pii(raw_props)
        pii_redactions_count += redactions

        dedup_uuid = uuid.uuid5(
            uuid.NAMESPACE_URL,
            f"{platform}:{distinct_id}:{event_name}:{timestamp}:{props_sha256}",
        )
        dedup_id = str(dedup_uuid)
        if dedup_id in seen_ids:
            deduplicated_count += 1
            continue

        seen_ids.add(dedup_id)
        bucket = dedup_uuid.int % partition_count
        partition_counts[str(bucket)] += 1
        unique_event_ids.append(dedup_id)

    unique_events_count = len(unique_event_ids)
    estimated_minutes_100m = round(100_000_000.0 / float(target_events_per_min), 2)
    sla_100m_under_15min = estimated_minutes_100m < SLA_100M_MINUTES

    return {
        "feature_id": FEATURE_ID,
        "source_platform": platform,
        "domain_ref": platform,
        "total_events_count": len(events),
        "unique_events_count": unique_events_count,
        "deduplicated_count": deduplicated_count,
        "pii_redactions_count": pii_redactions_count,
        "partition_count": partition_count,
        "partition_buckets": partition_counts,
        "sample_dedup_ids": unique_event_ids[:10],
        "target_events_per_min": target_events_per_min,
        "estimated_minutes_100m": estimated_minutes_100m,
        "sla_100m_under_15min": sla_100m_under_15min,
        "dedup_strategy": "uuid5_deterministic",
        "loader_engine": "rust_s3_parquet_partition_loader",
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


class HistoricalEventBackfillView(APIView):
    """DRF API view for R07-F56 Zero-Downtime Historical Event Backfill."""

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

        repo = Batch1Repository(OpenNotionF56HistoricalEventBackfill)
        if record_id:
            rec = repo.get_for_tenant(auth.tenant_id, record_id)
            if rec is None:
                return no_store_response({"error": "not_found", "feature_id": FEATURE_ID}, status=404)
            return no_store_response({"item": rec}, status=200)

        items, next_cursor = repo.list_for_tenant_cursor(auth.tenant_id)
        if request.query_params.get("stream") == "true" or "text/event-stream" in request.headers.get("Accept", ""):
            return sse_event_response(
                FEATURE_KEY,
                {"feature_id": FEATURE_ID, "items": items, "next_cursor": next_cursor},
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
            source_platform = str(payload.get("source_platform", "")).strip().lower()
            raw_events = payload.get("events")
            events: list[dict[str, Any]] = list(raw_events) if isinstance(raw_events, list) else []
            partition_count = int(payload.get("partition_count", 8))
            target_events_per_min = int(payload.get("target_events_per_min", 7_000_000))
            result = plan_historical_backfill(
                source_platform,
                events,
                partition_count=partition_count,
                target_events_per_min=target_events_per_min,
            )
            checksum = sha256_hex(json.dumps(result, sort_keys=True, separators=(",", ":")))
        except (TypeError, ValueError) as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 3)
        repo = Batch1Repository(OpenNotionF56HistoricalEventBackfill)
        rec = repo.create_record(
            tenant_id=auth.tenant_id,
            idempotency_key=idem_key or "",
            status="completed",
            payload_json=result,
            audit_checksum=checksum,
            latency_ms=latency_ms,
            extra_fields={"actor_id": auth.actor_id, "domain_ref": source_platform},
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
            source_platform = str(payload.get("source_platform", "amplitude")).strip().lower()
            raw_events = payload.get("events")
            events: list[dict[str, Any]] = (
                list(raw_events)
                if isinstance(raw_events, list)
                else [{"distinct_id": "default", "event": "backfill_ping", "timestamp": "2026-01-01T00:00:00Z"}]
            )
            partition_count = int(payload.get("partition_count", 8))
            target_events_per_min = int(payload.get("target_events_per_min", 7_000_000))
            result = plan_historical_backfill(
                source_platform,
                events,
                partition_count=partition_count,
                target_events_per_min=target_events_per_min,
            )
            checksum = sha256_hex(json.dumps(result, sort_keys=True, separators=(",", ":")))
        except (TypeError, ValueError) as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 3)
        repo = Batch1Repository(OpenNotionF56HistoricalEventBackfill)
        try:
            updated = repo.update_record(
                tenant_id=auth.tenant_id,
                record_id=target_id,
                expected_version=expected_version,
                status="completed",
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
            cb_state = check_circuit_breaker(auth.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

        if cb_state == "open":
            return no_store_response({"error": "circuit_breaker_open", "feature_id": FEATURE_ID}, status=503)

        target_id = str(record_id or request.query_params.get("id") or "").strip()
        if not target_id:
            return no_store_response({"error": "validation_error", "detail": "record_id is required"}, status=400)

        repo = Batch1Repository(OpenNotionF56HistoricalEventBackfill)
        if not repo.soft_delete(auth.tenant_id, target_id):
            return no_store_response({"error": "not_found", "feature_id": FEATURE_ID}, status=404)
        return no_store_response({"deleted": True, "id": target_id, "ledger_refunded": False}, status=200)
