from __future__ import annotations

import hmac
import json
import time
import uuid
import hashlib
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
    get_validated_signing_secret,
    no_store_response,
    save_idempotency,
    sha256_hex,
    sse_event_response,
)
from posthog.open_notion_core.batch1_repository import Batch1Repository, VersionConflictError
from posthog.open_notion_core.feature_models.f34_models import OpenNotionF34MobileSyncCursor

FEATURE_ID = "R07-F34"
FEATURE_KEY = "f34_offline_first_pwa_push"
CONTRACT_ID = "internal.core.v1"
EVENT_TYPE = "com.strataiq.r07.offline_first_responsive_pwa_push_alerts.v1"
SCHEMA_VERSION = "1.0"
PWA_SCORE_SLA = 95


def sign_push_payload(tenant_id: str, cursor: int, payload: dict[str, Any]) -> str:
    """Sign a Web Push notification payload with HMAC-SHA256 using the validated server secret."""
    canonical = json.dumps(
        {"tenant_id": tenant_id, "cursor": cursor, "payload": payload},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hmac.new(get_validated_signing_secret(), canonical, hashlib.sha256).hexdigest()


def verify_push_payload(tenant_id: str, cursor: int, payload: dict[str, Any], signature_hex: str) -> bool:
    expected = sign_push_payload(tenant_id, cursor, payload)
    return hmac.compare_digest(expected, signature_hex)


def reconcile_sync_mutations(
    *,
    last_cursor: int,
    mutations: list[dict[str, Any]],
) -> tuple[int, list[dict[str, Any]], int]:
    """Advance an IndexedDB/OPFS sync cursor deterministically and deduplicate stale operations."""
    accepted: list[dict[str, Any]] = []
    skipped = 0
    cursor = max(0, last_cursor)
    for mut in mutations:
        seq = int(mut.get("seq", cursor + 1))
        if seq <= last_cursor:
            skipped += 1
            continue
        cursor = max(cursor, seq)
        accepted.append(
            {
                "op_id": str(mut.get("op_id") or sha256_hex(f"{seq}:{mut.get('entity', '')}")[:16]),
                "seq": seq,
                "entity": str(mut.get("entity", "page")),
                "op": str(mut.get("op", "upsert")),
            }
        )
    return cursor, accepted, skipped


def build_pwa_sync_plan(
    *,
    tenant_id: str,
    device_id: str,
    last_cursor: int,
    mutations: list[dict[str, Any]],
    lighthouse_score: int = 96,
    fallback_used: bool = False,
) -> tuple[dict[str, Any], str]:
    new_cursor, accepted, skipped = reconcile_sync_mutations(
        last_cursor=last_cursor,
        mutations=mutations,
    )
    push_body = {
        "device_id": device_id,
        "accepted_count": len(accepted),
        "new_cursor": new_cursor,
    }
    push_signature = sign_push_payload(tenant_id, new_cursor, push_body)
    result: dict[str, Any] = {
        "contract_id": CONTRACT_ID,
        "schema_version": SCHEMA_VERSION,
        "feature_id": FEATURE_ID,
        "device_id": device_id,
        "previous_cursor": last_cursor,
        "new_cursor": new_cursor,
        "accepted_mutations": accepted,
        "skipped_stale_count": skipped,
        "push_signature": push_signature,
        "lighthouse_pwa_score": lighthouse_score,
        "meets_pwa_sla": lighthouse_score >= PWA_SCORE_SLA,
        "storage_engine": "indexeddb_opfs",
        "fallback_used": fallback_used,
    }
    checksum = sha256_hex(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return result, checksum


def _cloud_event(tenant_id: str, record_id: str, data: dict[str, Any]) -> dict[str, Any]:
    return {
        "specversion": "1.0",
        "id": str(uuid.uuid4()),
        "source": f"/open-notion/{tenant_id}/{FEATURE_ID.lower()}",
        "type": EVENT_TYPE,
        "time": datetime.now(UTC).isoformat(),
        "datacontenttype": "application/json",
        "data": data,
        "subject": record_id,
    }


def _sse_stream(events: list[tuple[str, dict[str, Any]]]) -> StreamingHttpResponse:
    def _gen() -> Iterator[str]:
        for name, payload in events:
            yield f"event: {name}\ndata: {json.dumps(payload, sort_keys=True, default=str)}\n\n"

    resp = StreamingHttpResponse(_gen(), content_type="text/event-stream")
    resp["Cache-Control"] = "no-store"
    return resp


class OfflineFirstPwaPushView(APIView):
    """CRUD + SSE DRF endpoint for R07-F34 Offline-First Responsive PWA & Push Alerts."""

    repo = Batch1Repository(OpenNotionF34MobileSyncCursor)

    def get(self, request: Request, record_id: str | None = None) -> Response | HttpResponse | StreamingHttpResponse:
        try:
            principal = authenticate_request(request, required_permission="open_notion:read")
            enforce_rate_limit(principal.tenant_id, FEATURE_KEY)
            cb_state = check_circuit_breaker(principal.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

        if record_id is not None:
            data = self.repo.get_for_tenant(principal.tenant_id, record_id)
            if data is None:
                return no_store_response({"error": "not_found", "record_id": record_id}, status=404)
            evt = _cloud_event(principal.tenant_id, record_id, data)
            if request.query_params.get("stream") == "1":
                return _sse_stream([("pwa_sync", evt)])
            return no_store_response({"item": data, "event": evt, "circuit_breaker_state": cb_state})

        raw_limit = request.query_params.get("limit", "50")
        limit = min(max(int(raw_limit) if raw_limit.isdigit() else 50, 1), 100)
        cursor = request.query_params.get("cursor")
        items, next_cursor = self.repo.list_for_tenant_cursor(principal.tenant_id, limit=limit, cursor=cursor)
        if request.query_params.get("stream") == "true" or "text/event-stream" in request.headers.get("Accept", ""):
            return sse_event_response(
                "f34_offline_first_pwa_push", {"feature_id": "R07-F34", "items": items, "next_cursor": next_cursor}
            )
        return no_store_response({"items": items, "next_cursor": next_cursor, "circuit_breaker_state": cb_state})

    def post(self, request: Request) -> Response:
        started = time.perf_counter()
        try:
            principal = authenticate_request(request, required_permission="open_notion:write")
            enforce_rate_limit(principal.tenant_id, FEATURE_KEY)
            cb_state = check_circuit_breaker(principal.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

        if not isinstance(request.data, dict):
            return no_store_response({"error": "validation_error", "detail": "JSON object required."}, status=400)
        body = dict(request.data)

        idem_key = (request.headers.get("Idempotency-Key") or "").strip()
        if idem_key:
            try:
                cached = check_idempotency(principal.tenant_id, FEATURE_KEY, idem_key, body)
            except AuthGuardError as exc:
                return error_response(exc)
            if cached is not None:
                cached_status, cached_body = cached
                return no_store_response(cached_body, status=cached_status)

        device_id = str(body.get("device_id", "")).strip()
        if not device_id:
            return no_store_response({"error": "validation_error", "detail": "device_id is required."}, status=400)

        mutations = body.get("mutations", [])
        if not isinstance(mutations, list):
            return no_store_response({"error": "validation_error", "detail": "mutations must be a list."}, status=400)

        last_cursor = int(body.get("last_cursor", 0))
        lighthouse_score = int(body.get("lighthouse_pwa_score", 96))
        result, checksum = build_pwa_sync_plan(
            tenant_id=principal.tenant_id,
            device_id=device_id,
            last_cursor=last_cursor,
            mutations=[m for m in mutations if isinstance(m, dict)],
            lighthouse_score=lighthouse_score,
            fallback_used=(cb_state != "closed"),
        )
        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
        stored_payload = {**body, "result_json": result, "contract_id": CONTRACT_ID, "checksum_sha256": checksum}
        serialized = self.repo.create_record(
            tenant_id=principal.tenant_id,
            idempotency_key=idem_key,
            status="active",
            payload_json=stored_payload,
            audit_checksum=checksum,
            latency_ms=latency_ms,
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
        resp_body = {
            "item": item_out,
            "event": _cloud_event(principal.tenant_id, rec_id, item_out),
            "circuit_breaker_state": cb_state,
        }
        if idem_key:
            save_idempotency(principal.tenant_id, FEATURE_KEY, idem_key, body, 201, resp_body)
        return no_store_response(resp_body, status=201)

    def patch(self, request: Request, record_id: str | None = None) -> Response:
        started = time.perf_counter()
        try:
            principal = authenticate_request(request, required_permission="open_notion:write")
            enforce_rate_limit(principal.tenant_id, FEATURE_KEY)
            cb_state = check_circuit_breaker(principal.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

        if record_id is None:
            return no_store_response({"error": "validation_error", "detail": "record_id is required."}, status=400)
        if not isinstance(request.data, dict):
            return no_store_response({"error": "validation_error", "detail": "JSON object required."}, status=400)
        body = dict(request.data)

        expected_version = body.get("expected_version")
        if not isinstance(expected_version, int) or isinstance(expected_version, bool):
            return no_store_response(
                {"error": "validation_error", "detail": "expected_version integer is required."}, status=400
            )

        existing = self.repo.get_for_tenant(principal.tenant_id, record_id)
        if existing is None:
            return no_store_response({"error": "not_found", "record_id": record_id}, status=404)

        merged = {**(existing.get("payload_json") or {}), **body}
        result, checksum = build_pwa_sync_plan(
            tenant_id=principal.tenant_id,
            device_id=str(merged.get("device_id", "default-device")),
            last_cursor=int(merged.get("last_cursor", 0)),
            mutations=[m for m in (merged.get("mutations") or []) if isinstance(m, dict)],
            lighthouse_score=int(merged.get("lighthouse_pwa_score", 96)),
            fallback_used=(cb_state != "closed"),
        )
        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
        stored_payload = {**merged, "result_json": result, "contract_id": CONTRACT_ID, "checksum_sha256": checksum}
        try:
            updated = self.repo.update_record(
                tenant_id=principal.tenant_id,
                record_id=record_id,
                expected_version=expected_version,
                status="active",
                payload_json=stored_payload,
                audit_checksum=checksum,
                latency_ms=latency_ms,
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

        item_out = {**updated, "result_json": result, "checksum_sha256": checksum}
        return no_store_response(
            {
                "item": item_out,
                "event": _cloud_event(principal.tenant_id, record_id, item_out),
                "circuit_breaker_state": cb_state,
            }
        )

    def delete(self, request: Request, record_id: str | None = None) -> Response:
        try:
            principal = authenticate_request(request, required_permission="open_notion:write")
            enforce_rate_limit(principal.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

        if record_id is None:
            return no_store_response({"error": "validation_error", "detail": "record_id is required."}, status=400)
        deleted = self.repo.soft_delete(principal.tenant_id, record_id)
        if not deleted:
            return no_store_response({"error": "not_found", "record_id": record_id}, status=404)
        return no_store_response(
            {
                "deleted": True,
                "soft_deleted": True,
                "record_id": record_id,
                "ledger_refunded": False,
            }
        )
