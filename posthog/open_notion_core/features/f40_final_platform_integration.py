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
from posthog.open_notion_core.feature_models.f40_models import OpenNotionF40PlatformIntegrationBinding

FEATURE_ID = "R07-F40"
FEATURE_KEY = "f40_final_platform_integration"
CONTRACT_ID = "contracts.platform.sdk.p1_p8.v1"
EVENT_TYPE = "com.strataiq.r07.final_platform_integration_p6_strataiq_intellige.v1"
SCHEMA_VERSION = "1.0"
PARTICIPATING_REPOS = ("R07", "R16", "R24", "R37", "R41", "R42")
SDK_HOP_BUDGET_MS = 25
FALLBACK_BUDGET_MS = 500


def sign_platform_binding(tenant_id: str, platform_id: str, zed_token: str, participating_repos: list[str]) -> str:
    canonical = json.dumps(
        {
            "tenant_id": tenant_id,
            "platform_id": platform_id,
            "zed_token": zed_token,
            "repos": sorted(participating_repos),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hmac.new(get_validated_signing_secret(), canonical, hashlib.sha256).hexdigest()


def verify_platform_binding(
    tenant_id: str, platform_id: str, zed_token: str, participating_repos: list[str], signature_hex: str
) -> bool:
    return hmac.compare_digest(
        sign_platform_binding(tenant_id, platform_id, zed_token, participating_repos), signature_hex
    )


def build_platform_integration_plan(
    *,
    tenant_id: str,
    platform_id: str,
    zed_token: str,
    peer_statuses: dict[str, str] | None = None,
    standalone_override: bool = False,
    fallback_used: bool = False,
) -> tuple[dict[str, Any], str]:
    clean_platform = platform_id.strip() or "P6:StrataIQ"
    statuses = peer_statuses or dict.fromkeys(PARTICIPATING_REPOS, "healthy")
    degraded_peers = sorted([repo for repo, st in statuses.items() if st != "healthy"])
    effective_fallback = fallback_used or standalone_override or bool(degraded_peers)
    binding_status = "standalone_fallback" if effective_fallback else "connected"
    binding_sig = sign_platform_binding(tenant_id, clean_platform, zed_token, list(PARTICIPATING_REPOS))
    result: dict[str, Any] = {
        "contract_id": CONTRACT_ID,
        "schema_version": SCHEMA_VERSION,
        "feature_id": FEATURE_ID,
        "sdk_package": "@strataiq/r07-telemetry-sdk",
        "platform_id": clean_platform,
        "participating_repos": list(PARTICIPATING_REPOS),
        "binding_status": binding_status,
        "degraded_peers": degraded_peers,
        "zed_token_sha256": sha256_hex(zed_token),
        "binding_signature": binding_sig,
        "sdk_hop_budget_ms": SDK_HOP_BUDGET_MS,
        "fallback_budget_ms": FALLBACK_BUDGET_MS,
        "standalone_guaranteed": True,
        "fallback_used": effective_fallback,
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


class FinalPlatformIntegrationView(APIView):
    """CRUD + SSE DRF endpoint for R07-F40 Final Platform Integration (P6: StrataIQ)."""

    repo = Batch1Repository(OpenNotionF40PlatformIntegrationBinding)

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
                    yield f"event: platform_binding\ndata: {json.dumps(evt, sort_keys=True, default=str)}\n\n"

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
                "f40_final_platform_integration", {"feature_id": "R07-F40", "items": items, "next_cursor": next_cursor}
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

        zed_token = str(body.get("zed_token", "")).strip()
        if not zed_token:
            return no_store_response({"error": "validation_error", "detail": "zed_token is required."}, status=400)
        raw_peers = body.get("peer_statuses")
        peer_statuses = {str(k): str(v) for k, v in raw_peers.items()} if isinstance(raw_peers, dict) else None

        result, checksum = build_platform_integration_plan(
            tenant_id=principal.tenant_id,
            platform_id=str(body.get("platform_id", "P6:StrataIQ")),
            zed_token=zed_token,
            peer_statuses=peer_statuses,
            standalone_override=bool(body.get("standalone_override", False)),
            fallback_used=(cb_state != "closed"),
        )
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
        raw_peers = merged.get("peer_statuses")
        peer_statuses = {str(k): str(v) for k, v in raw_peers.items()} if isinstance(raw_peers, dict) else None
        result, checksum = build_platform_integration_plan(
            tenant_id=principal.tenant_id,
            platform_id=str(merged.get("platform_id", "P6:StrataIQ")),
            zed_token=str(merged.get("zed_token", "zed_v1")),
            peer_statuses=peer_statuses,
            standalone_override=bool(merged.get("standalone_override", False)),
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
