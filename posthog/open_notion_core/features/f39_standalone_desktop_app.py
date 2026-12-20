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
from posthog.open_notion_core.feature_models.f39_models import OpenNotionF39DesktopSyncState

FEATURE_ID = "R07-F39"
FEATURE_KEY = "f39_standalone_desktop_app"
CONTRACT_ID = "contracts.desktop.shell.v1"
EVENT_TYPE = "com.strataiq.r07.standalone_desktop_application.v1"
SCHEMA_VERSION = "1.0"
SUPPORTED_PLATFORMS = frozenset({"windows-11", "macos-14+", "ubuntu-24.04"})


def sign_desktop_delta_packet(tenant_id: str, device_id: str, last_seq: int, ops: list[dict[str, Any]]) -> str:
    canonical = json.dumps(
        {"tenant_id": tenant_id, "device_id": device_id, "last_seq": last_seq, "ops": ops},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hmac.new(get_validated_signing_secret(), canonical, hashlib.sha256).hexdigest()


def verify_desktop_delta_packet(
    tenant_id: str, device_id: str, last_seq: int, ops: list[dict[str, Any]], signature_hex: str
) -> bool:
    return hmac.compare_digest(sign_desktop_delta_packet(tenant_id, device_id, last_seq, ops), signature_hex)


def reconcile_desktop_delta(
    *,
    last_seq: int,
    pending_ops: list[dict[str, Any]],
) -> tuple[int, list[dict[str, Any]], list[dict[str, Any]]]:
    """Deterministically apply pending SQLCipher delta ops and separate conflicts."""
    applied: list[dict[str, Any]] = []
    conflicts: list[dict[str, Any]] = []
    current_seq = max(0, last_seq)
    for op in pending_ops:
        op_seq = int(op.get("seq", current_seq + 1))
        if op_seq <= last_seq:
            conflicts.append({"seq": op_seq, "reason": "stale_sequence", "op": op})
            continue
        current_seq = max(current_seq, op_seq)
        applied.append(
            {
                "seq": op_seq,
                "table": str(op.get("table", "local_spans")),
                "action": str(op.get("action", "upsert")),
            }
        )
    return current_seq, applied, conflicts


def build_desktop_sync_plan(
    *,
    tenant_id: str,
    device_id: str,
    platform: str,
    last_seq: int,
    pending_ops: list[dict[str, Any]],
    air_gapped: bool = False,
    fallback_used: bool = False,
) -> tuple[dict[str, Any], str]:
    clean_platform = platform.strip().lower()
    if clean_platform not in SUPPORTED_PLATFORMS:
        raise ValueError(f"Unsupported desktop platform '{platform}'")
    next_seq, applied, conflicts = reconcile_desktop_delta(last_seq=last_seq, pending_ops=pending_ops)
    delta_sig = sign_desktop_delta_packet(tenant_id, device_id, next_seq, applied)
    result: dict[str, Any] = {
        "contract_id": CONTRACT_ID,
        "schema_version": SCHEMA_VERSION,
        "feature_id": FEATURE_ID,
        "device_id": device_id,
        "platform": clean_platform,
        "air_gapped": air_gapped,
        "ipc_namespace": "invoke://local/standalone_desktop_app_telemetry_workbench_deskt/*",
        "storage_engine": "sqlcipher_local",
        "previous_seq": last_seq,
        "next_seq": next_seq,
        "applied_ops": applied,
        "conflict_ops": conflicts,
        "delta_signature": delta_sig,
        "cold_launch_budget_ms": 1500,
        "idle_ram_budget_mb": 180,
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


class StandaloneDesktopApplicationView(APIView):
    """CRUD + SSE DRF endpoint for R07-F39 Standalone Desktop Application."""

    repo = Batch1Repository(OpenNotionF39DesktopSyncState)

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

                def _gen() -> Iterator[str]:
                    yield f"event: desktop_sync\ndata: {json.dumps(evt, sort_keys=True, default=str)}\n\n"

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
                "f39_standalone_desktop_app", {"feature_id": "R07-F39", "items": items, "next_cursor": next_cursor}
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
                return no_store_response(cached[1], status=cached[0])

        device_id = str(body.get("device_id", "")).strip()
        if not device_id:
            return no_store_response({"error": "validation_error", "detail": "device_id is required."}, status=400)
        raw_ops = body.get("pending_ops", [])
        if not isinstance(raw_ops, list):
            return no_store_response({"error": "validation_error", "detail": "pending_ops must be a list."}, status=400)

        try:
            result, checksum = build_desktop_sync_plan(
                tenant_id=principal.tenant_id,
                device_id=device_id,
                platform=str(body.get("platform", "macos-14+")),
                last_seq=int(body.get("last_seq", 0)),
                pending_ops=[op for op in raw_ops if isinstance(op, dict)],
                air_gapped=bool(body.get("air_gapped", False)),
                fallback_used=(cb_state != "closed"),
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
        if record_id is None or not isinstance(request.data, dict):
            return no_store_response({"error": "validation_error"}, status=400)
        body = dict(request.data)
        expected_version = body.get("expected_version")
        if not isinstance(expected_version, int) or isinstance(expected_version, bool):
            return no_store_response({"error": "validation_error", "detail": "expected_version required."}, status=400)
        existing = self.repo.get_for_tenant(principal.tenant_id, record_id)
        if existing is None:
            return no_store_response({"error": "not_found", "record_id": record_id}, status=404)
        merged = {**(existing.get("payload_json") or {}), **body}
        result, checksum = build_desktop_sync_plan(
            tenant_id=principal.tenant_id,
            device_id=str(merged.get("device_id", "desktop-1")),
            platform=str(merged.get("platform", "macos-14+")),
            last_seq=int(merged.get("last_seq", 0)),
            pending_ops=[op for op in (merged.get("pending_ops") or []) if isinstance(op, dict)],
            air_gapped=bool(merged.get("air_gapped", False)),
            fallback_used=(cb_state != "closed"),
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
            {
                "item": {**updated, "result_json": result, "checksum_sha256": checksum},
                "event": _cloud_event(principal.tenant_id, record_id, updated),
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
            return no_store_response({"error": "validation_error"}, status=400)
        if not self.repo.soft_delete(principal.tenant_id, record_id):
            return no_store_response({"error": "not_found", "record_id": record_id}, status=404)
        return no_store_response(
            {"deleted": True, "soft_deleted": True, "record_id": record_id, "ledger_refunded": False}
        )
