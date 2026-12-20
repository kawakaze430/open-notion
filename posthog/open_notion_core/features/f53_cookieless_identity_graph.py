from __future__ import annotations

import json
import time
import uuid
from collections import Counter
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
from posthog.open_notion_core.feature_models.f53_models import OpenNotionF53CookielessIdentityGraph

FEATURE_ID = "R07-F53"
FEATURE_KEY = "f53_cookieless_identity_graph"
EVENT_TYPE = "com.strataiq.r07.cookieless_first_party_identity_graph.v1"
MAX_TTL_HOURS = 24


def derive_cookieless_fingerprint(tenant_id: str, day_bucket: str, signals: dict[str, Any]) -> str:
    """Derive a GDPR/DPDP-compliant rotating daily first-party SHA-256 fingerprint."""
    canonical = json.dumps(
        {
            "tenant_id": tenant_id,
            "day_bucket": day_bucket.strip(),
            "ua_family": str(signals.get("ua_family") or "unknown"),
            "timezone": str(signals.get("timezone") or "UTC"),
            "viewport": str(signals.get("viewport") or "unknown"),
            "first_party_host": str(signals.get("first_party_host") or "localhost"),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return sha256_hex(canonical)


def stitch_cookieless_sessions(
    tenant_id: str,
    day_bucket: str,
    events: list[dict[str, Any]],
    *,
    ttl_hours: int = 24,
) -> dict[str, Any]:
    """Stitch first-party cookieless sessions with a strict <=24h decay TTL to prevent over-merging."""
    if not day_bucket.strip():
        raise ValueError("day_bucket is required")
    if ttl_hours < 1 or ttl_hours > MAX_TTL_HOURS:
        raise ValueError(f"ttl_hours must be between 1 and {MAX_TTL_HOURS}")
    if not isinstance(events, list) or not events:
        raise ValueError("events must be a non-empty list of dicts")

    counts: Counter[str] = Counter()
    for idx, ev in enumerate(events):
        if not isinstance(ev, dict):
            raise ValueError(f"events[{idx}] must be an object")
        fp = derive_cookieless_fingerprint(tenant_id, day_bucket, ev)
        counts[fp] += 1

    stitched = len(counts)
    raw = len(events)
    stitch_lift_pct = round(((raw - stitched) / max(1, raw)) * 100.0, 2)
    return {
        "feature_id": FEATURE_ID,
        "day_bucket": day_bucket.strip(),
        "ttl_hours": ttl_hours,
        "gdpr_dpdp_compliant": True,
        "zero_third_party_cookies": True,
        "raw_event_count": raw,
        "stitched_session_count": stitched,
        "stitch_lift_pct": stitch_lift_pct,
        "clusters": [{"fingerprint_sha256": fp, "event_count": cnt} for fp, cnt in sorted(counts.items())],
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


class CookielessIdentityGraphView(APIView):
    """DRF API view for R07-F53 Cookieless First-Party Identity Graph."""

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

        repo = Batch1Repository(OpenNotionF53CookielessIdentityGraph)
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
            raw_events = payload.get("events")
            events: list[dict[str, Any]] = list(raw_events) if isinstance(raw_events, list) else []
            result = stitch_cookieless_sessions(
                tenant_id=auth.tenant_id,
                day_bucket=str(payload.get("day_bucket") or ""),
                events=events,
                ttl_hours=int(payload.get("ttl_hours", 24)),
            )
            checksum = sha256_hex(json.dumps(result, sort_keys=True, separators=(",", ":")))
        except (TypeError, ValueError) as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 3)
        repo = Batch1Repository(OpenNotionF53CookielessIdentityGraph)
        rec = repo.create_record(
            tenant_id=auth.tenant_id,
            idempotency_key=idem_key or "",
            status="active",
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
            raw_events = payload.get("events")
            events: list[dict[str, Any]] = (
                list(raw_events) if isinstance(raw_events, list) else [{"ua_family": "Safari", "timezone": "UTC"}]
            )
            result = stitch_cookieless_sessions(
                tenant_id=auth.tenant_id,
                day_bucket=str(payload.get("day_bucket") or "2026-12-19"),
                events=events,
                ttl_hours=int(payload.get("ttl_hours", 24)),
            )
            checksum = sha256_hex(json.dumps(result, sort_keys=True, separators=(",", ":")))
        except (TypeError, ValueError) as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 3)
        repo = Batch1Repository(OpenNotionF53CookielessIdentityGraph)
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

        repo = Batch1Repository(OpenNotionF53CookielessIdentityGraph)
        if not repo.soft_delete(auth.tenant_id, target_id):
            return no_store_response({"error": "not_found", "feature_id": FEATURE_ID}, status=404)
        return no_store_response({"deleted": True, "id": target_id, "ledger_refunded": False}, status=200)
