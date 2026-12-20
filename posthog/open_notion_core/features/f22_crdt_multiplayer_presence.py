from __future__ import annotations

import json
import time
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
)
from posthog.open_notion_core.batch1_repository import Batch1Repository, VersionConflictError
from posthog.open_notion_core.feature_models.f22_models import OpenNotionF22CollabCrdtSnapshotState

EVENT_TYPE = "com.strataiq.r07.r11_crdt_multiplayer_co_editing_presence.v1"
CONTRACT_ID = "contracts.collab.yjs.ws.v1"
SCHEMA_VERSION = "1.0.0"
SLA_PROPAGATION_P95_MS = 40.0

FEATURE_ID = "R07-F22"
OWNER_CODE = "OWN-06"
MAX_CONCURRENT_EDITORS = 25
DEFAULT_PRESENCE_TTL_SECONDS = 30
MAX_PRESENCE_TTL_SECONDS = 3600
DEFAULT_PAGE_LIMIT = 50
MAX_PAGE_LIMIT = 200


def _is_non_bool_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _normalize_state_vector(raw_sv: dict[str, int]) -> dict[str, int]:
    normalized: dict[str, int] = {}
    for client_id in sorted(raw_sv):
        key = client_id.strip()
        if not key:
            continue
        clock = raw_sv[client_id]
        normalized[key] = max(0, int(clock))
    return normalized


def merge_state_vectors(
    local_sv: dict[str, int],
    remote_sv: dict[str, int],
) -> dict[str, int]:
    """Return deterministic element-wise max merge of two Yjs-compatible state vectors."""
    norm_local = _normalize_state_vector(local_sv)
    norm_remote = _normalize_state_vector(remote_sv)
    all_clients = sorted(set(norm_local) | set(norm_remote))
    return {client_id: max(norm_local.get(client_id, 0), norm_remote.get(client_id, 0)) for client_id in all_clients}


def _extract_remote_state_vector(remote_updates: list[dict[str, Any]]) -> dict[str, int]:
    merged_remote: dict[str, int] = {}
    for update in remote_updates:
        nested_sv = update.get("state_vector")
        if isinstance(nested_sv, dict):
            candidate_sv: dict[str, int] = {}
            for key, val in nested_sv.items():
                if isinstance(key, str) and _is_non_bool_int(val):
                    candidate_sv[key] = max(0, val)
            merged_remote = merge_state_vectors(merged_remote, candidate_sv)

        client_id = update.get("client_id")
        clock_raw = update.get("clock", update.get("lamport_clock"))
        if (
            isinstance(client_id, str)
            and client_id.strip()
            and isinstance(clock_raw, int)
            and not isinstance(clock_raw, bool)
        ):
            merged_remote = merge_state_vectors(
                merged_remote,
                {client_id.strip(): max(0, int(clock_raw))},
            )
    return merged_remote


def compute_crdt_sync_snapshot(
    *,
    tenant_id: str,
    document_id: str,
    local_state_vector: dict[str, int],
    remote_updates: list[dict[str, Any]],
    active_editors: list[str],
    presence_ttl_seconds: int = DEFAULT_PRESENCE_TTL_SECONDS,
    fallback_used: bool = False,
) -> tuple[dict[str, Any], str]:
    """Compute a deterministic CRDT sync snapshot, missing delta ranges, and SLA status."""
    norm_local = _normalize_state_vector(local_state_vector)
    remote_sv = _extract_remote_state_vector(remote_updates)
    merged_sv = merge_state_vectors(norm_local, remote_sv)

    missing_delta_ranges: dict[str, dict[str, int]] = {}
    missing_ops_total = 0
    for client_id in sorted(merged_sv):
        local_clock = norm_local.get(client_id, 0)
        merged_clock = merged_sv[client_id]
        if merged_clock > local_clock:
            missing_ops = merged_clock - local_clock
            missing_delta_ranges[client_id] = {
                "from_clock": local_clock,
                "to_clock": merged_clock,
                "missing_ops": missing_ops,
            }
            missing_ops_total += missing_ops

    unique_editors = sorted({editor.strip() for editor in active_editors if isinstance(editor, str) and editor.strip()})
    active_editor_count = len(unique_editors)
    clamped_ttl = max(1, min(int(presence_ttl_seconds), MAX_PRESENCE_TTL_SECONDS))

    concurrency_within_limit = active_editor_count <= MAX_CONCURRENT_EDITORS
    estimated_propagation_ms = round(
        2.0 + (active_editor_count * 1.1) + min(missing_ops_total * 0.05, 10.0),
        3,
    )
    sla_within_budget = concurrency_within_limit and (estimated_propagation_ms < SLA_PROPAGATION_P95_MS)

    result_dict: dict[str, Any] = {
        "feature_id": FEATURE_ID,
        "owner": OWNER_CODE,
        "contract_id": CONTRACT_ID,
        "schema_version": SCHEMA_VERSION,
        "tenant_id": tenant_id,
        "document_id": document_id,
        "local_state_vector": norm_local,
        "remote_state_vector": remote_sv,
        "merged_state_vector": merged_sv,
        "missing_delta_ranges": missing_delta_ranges,
        "missing_ops_total": missing_ops_total,
        "remote_update_count": len(remote_updates),
        "active_editors": unique_editors,
        "active_editor_count": active_editor_count,
        "presence_ttl_seconds": clamped_ttl,
        "fallback_used": bool(fallback_used),
        "max_concurrent_editors": MAX_CONCURRENT_EDITORS,
        "concurrency_within_limit": concurrency_within_limit,
        "sla_propagation_p95_ms": SLA_PROPAGATION_P95_MS,
        "estimated_propagation_ms": estimated_propagation_ms,
        "sla_within_budget": sla_within_budget,
    }

    canonical_payload = json.dumps(result_dict, sort_keys=True, separators=(",", ":"))
    checksum_sha256 = sha256_hex(canonical_payload)
    return result_dict, checksum_sha256


def _execute_domain_f22(tenant_id: str, actor_id: str, body: dict[str, Any]) -> tuple[dict[str, Any], str]:
    document_id = str(body.get("document_id") or "doc-default")
    raw_lsv = body.get("local_state_vector")
    local_sv: dict[str, int] = raw_lsv if isinstance(raw_lsv, dict) else {}
    raw_ru = body.get("remote_updates")
    remote_updates: list[Any] = raw_ru if isinstance(raw_ru, list) else []
    raw_ae = body.get("active_editors")
    active_editors: list[Any] = raw_ae if isinstance(raw_ae, list) else [actor_id]
    return compute_crdt_sync_snapshot(
        tenant_id=tenant_id,
        document_id=document_id,
        local_state_vector=local_sv,
        remote_updates=[u for u in remote_updates if isinstance(u, dict)],
        active_editors=[str(e) for e in active_editors],
        presence_ttl_seconds=int(body.get("presence_ttl_seconds", 30)),
        fallback_used=bool(body.get("fallback_used", False)),
    )


def _b5_cloud_event(
    tenant_id: str, record_id: str, event_type: str, source_suffix: str, data: dict[str, Any]
) -> dict[str, Any]:
    return {
        "specversion": "1.0",
        "id": f"evt-{record_id}",
        "source": f"/open_notion/tenants/{tenant_id}/{source_suffix}",
        "type": event_type,
        "datacontenttype": "application/json",
        "subject": record_id,
        "data": data,
    }


def _b5_sse_response(event_name: str, payload: dict[str, Any]) -> HttpResponse:
    body = f"event: {event_name}\ndata: {json.dumps(payload, sort_keys=True)}\n\n"
    resp = HttpResponse(body, content_type="text/event-stream; charset=utf-8")
    resp["Cache-Control"] = "no-store"
    resp["X-Accel-Buffering"] = "no"
    return resp


class CrdtMultiplayerPresenceView(APIView):
    """DRF REST view for R07-F22 R11 CRDT Multiplayer Co-Editing & Presence."""

    permission_classes: list[Any] = []
    repo = Batch1Repository(OpenNotionF22CollabCrdtSnapshotState)

    def _auth_and_guard(self, request: Request, *, require_write: bool = False) -> Any:
        perm = "open_notion:write" if require_write else "open_notion:read"
        principal = authenticate_request(request, required_permission=perm)
        enforce_rate_limit(principal.tenant_id, "r07_f22")
        check_circuit_breaker(principal.tenant_id, "r07_f22")
        return principal

    def get(self, request: Request, record_id: str | None = None) -> HttpResponse | Response:
        try:
            principal = self._auth_and_guard(request, require_write=False)
        except AuthGuardError as exc:
            return error_response(exc)

        wants_sse = request.query_params.get("stream") == "1" or "text/event-stream" in request.headers.get(
            "Accept", ""
        )
        if record_id:
            data = self.repo.get_for_tenant(principal.tenant_id, record_id)
            if not data:
                return no_store_response({"error": "not_found", "record_id": record_id}, status=404)
            evt = _b5_cloud_event(principal.tenant_id, record_id, EVENT_TYPE, "f22", data)
            if wants_sse:
                return _b5_sse_response("r07_f22.item", evt)
            return no_store_response({"item": data, "event": evt})

        cursor = request.query_params.get("cursor") or None
        try:
            limit = max(1, min(100, int(request.query_params.get("limit", "25"))))
        except ValueError:
            return no_store_response({"error": "invalid_limit"}, status=400)

        items, next_cursor = self.repo.list_for_tenant_cursor(principal.tenant_id, limit=limit, cursor=cursor)
        payload = {
            "items": items,
            "next_cursor": next_cursor,
            "contract_id": CONTRACT_ID,
            "event_type": EVENT_TYPE,
        }
        if wants_sse:
            return _b5_sse_response("r07_f22.list", payload)
        return no_store_response(payload)

    def post(self, request: Request, record_id: str | None = None) -> Response:
        t0 = time.perf_counter()
        try:
            principal = self._auth_and_guard(request, require_write=True)
        except AuthGuardError as exc:
            return error_response(exc)

        body = request.data if isinstance(request.data, dict) else {}
        idem_key = request.headers.get("Idempotency-Key", "").strip() or None
        if idem_key:
            try:
                cached = check_idempotency(principal.tenant_id, "r07_f22", idem_key, body)
                if cached is not None:
                    status_code, resp_payload = cached
                    return no_store_response({**resp_payload, "idempotent_replay": True}, status=status_code)
            except AuthGuardError as exc:
                return error_response(exc)

        try:
            result, checksum = _execute_domain_f22(principal.tenant_id, principal.actor_id, body)
        except (TypeError, ValueError) as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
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
            feature_id="R07-F22",
            actor_id=principal.actor_id,
            resource_id=rec_id,
            units_consumed=1,
            cost_usd_micros=100,
        )
        item_out = {**serialized, "result_json": result, "checksum_sha256": checksum}
        resp_body = {
            "item": item_out,
            "event": _b5_cloud_event(principal.tenant_id, rec_id, EVENT_TYPE, "f22", item_out),
        }
        if idem_key:
            save_idempotency(principal.tenant_id, "r07_f22", idem_key, body, 201, resp_body)
        return no_store_response(resp_body, status=201)

    def patch(self, request: Request, record_id: str | None = None) -> Response:
        t0 = time.perf_counter()
        try:
            principal = self._auth_and_guard(request, require_write=True)
        except AuthGuardError as exc:
            return error_response(exc)

        if not record_id:
            return no_store_response({"error": "record_id_required"}, status=400)

        body = request.data if isinstance(request.data, dict) else {}
        expected_version = body.get("expected_version")
        if not isinstance(expected_version, int) or isinstance(expected_version, bool) or expected_version < 1:
            return no_store_response(
                {"error": "invalid_expected_version", "detail": "expected_version integer >= 1 required."},
                status=400,
            )

        existing = self.repo.get_for_tenant(principal.tenant_id, record_id)
        if not existing:
            return no_store_response({"error": "not_found", "record_id": record_id}, status=404)

        raw_prev = existing.get("payload_json")
        prev_payload: dict[str, Any] = raw_prev if isinstance(raw_prev, dict) else {}
        merged_body = {k: v for k, v in prev_payload.items() if k != "result_json"}
        merged_body.update({k: v for k, v in body.items() if k != "expected_version"})

        try:
            result, checksum = _execute_domain_f22(principal.tenant_id, principal.actor_id, merged_body)
        except (TypeError, ValueError) as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        stored_payload = {**merged_body, "result_json": result, "contract_id": CONTRACT_ID, "checksum_sha256": checksum}
        try:
            updated = self.repo.update_record(
                tenant_id=principal.tenant_id,
                record_id=record_id,
                expected_version=expected_version,
                status=str(body.get("status", existing.get("status", "active"))),
                payload_json=stored_payload,
                audit_checksum=checksum,
                latency_ms=latency_ms,
            )
        except VersionConflictError as exc:
            return no_store_response(
                {
                    "error": "version_conflict",
                    "detail": str(exc),
                    "expected_version": exc.expected_version,
                    "actual_version": exc.actual_version,
                },
                status=409,
            )

        item_out = {**updated, "result_json": result, "checksum_sha256": checksum}
        return no_store_response(
            {"item": item_out, "event": _b5_cloud_event(principal.tenant_id, record_id, EVENT_TYPE, "f22", item_out)}
        )

    def delete(self, request: Request, record_id: str | None = None) -> Response:
        try:
            principal = self._auth_and_guard(request, require_write=True)
        except AuthGuardError as exc:
            return error_response(exc)

        if not record_id:
            return no_store_response({"error": "record_id_required"}, status=400)

        deleted = self.repo.soft_delete(principal.tenant_id, record_id)
        if not deleted:
            return no_store_response({"error": "not_found", "record_id": record_id}, status=404)
        return no_store_response({"deleted": True, "record_id": record_id, "ledger_refunded": False})
