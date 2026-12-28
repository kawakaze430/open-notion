"""R07-F37: Cross-Org Federated Sharing & Data Marketplace (internal.core.v1)."""

from __future__ import annotations

import hmac
import json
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
from posthog.open_notion_core.feature_models.f37_models import OpenNotionF37EcosystemFederationLink

FEATURE_ID = "R07-F37"
CONTRACT_ID = "internal.core.v1"
EVENT_TYPE = "com.strataiq.r07.cross_org_federated_sharing_data_marketplace.v1"

NEGOTIATION_BUDGET_MS = 50
DEFAULT_LIST_LIMIT = 50
MAX_LIST_LIMIT = 200


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _normalize_capability(raw: Any) -> str:
    if not isinstance(raw, str):
        raise ValueError("capabilities must be non-empty strings")
    cap = raw.strip()
    if not cap:
        raise ValueError("capabilities must not be empty")
    if "*" in cap:
        raise ValueError(f"wildcard capability is forbidden: {cap!r}")
    return cap


def negotiate_federation_capabilities(
    local_caps: list[str],
    peer_caps: list[str],
) -> list[str]:
    """Return the sorted intersection of local and peer capabilities, rejecting wildcards."""
    if not isinstance(local_caps, list) or not isinstance(peer_caps, list):
        raise ValueError("local_caps and peer_caps must be lists of strings")

    normalized_local = {cap.strip() for cap in local_caps if isinstance(cap, str) and cap.strip() and "*" not in cap}
    normalized_peer = {cap.strip() for cap in peer_caps if isinstance(cap, str) and cap.strip() and "*" not in cap}
    return sorted(normalized_local & normalized_peer)


def _handshake_message(
    tenant_id: str,
    peer_org_id: str,
    negotiated_caps: list[str],
) -> bytes:
    payload = {
        "contract_id": CONTRACT_ID,
        "feature_id": FEATURE_ID,
        "negotiated_capabilities": sorted(_normalize_capability(cap) for cap in negotiated_caps),
        "peer_org_id": peer_org_id.strip(),
        "tenant_id": tenant_id.strip(),
    }
    return _canonical_json(payload).encode("utf-8")


def sign_federation_handshake(
    tenant_id: str,
    peer_org_id: str,
    negotiated_caps: list[str],
) -> str:
    """Compute HMAC-SHA256 hex signature for a negotiated federation handshake."""
    if not tenant_id or not isinstance(tenant_id, str) or not tenant_id.strip():
        raise ValueError("tenant_id must be a non-empty string")
    if not peer_org_id or not isinstance(peer_org_id, str) or not peer_org_id.strip():
        raise ValueError("peer_org_id must be a non-empty string")
    if not isinstance(negotiated_caps, list):
        raise ValueError("negotiated_caps must be a list of strings")

    secret = get_validated_signing_secret()
    message = _handshake_message(tenant_id, peer_org_id, negotiated_caps)
    return hmac.new(secret, message, hashlib.sha256).hexdigest()


def verify_federation_handshake(
    tenant_id: str,
    peer_org_id: str,
    negotiated_caps: list[str],
    signature_hex: str,
) -> bool:
    """Verify an HMAC-SHA256 handshake signature using constant-time comparison."""
    if not isinstance(signature_hex, str) or not signature_hex.strip():
        return False
    try:
        expected = sign_federation_handshake(tenant_id, peer_org_id, negotiated_caps)
    except ValueError:
        return False
    return hmac.compare_digest(expected, signature_hex.strip().lower())


def build_federation_link_plan(
    *,
    tenant_id: str,
    peer_org_id: str,
    local_capabilities: list[str],
    peer_capabilities: list[str],
    dataset_slug: str,
    fallback_used: bool = False,
) -> tuple[dict[str, Any], str]:
    """Build a deterministic federation link plan and its SHA-256 checksum."""
    if not isinstance(tenant_id, str) or not tenant_id.strip():
        raise ValueError("tenant_id must be a non-empty string")
    if not isinstance(peer_org_id, str) or not peer_org_id.strip():
        raise ValueError("peer_org_id must be a non-empty string")
    if not isinstance(dataset_slug, str) or not dataset_slug.strip():
        raise ValueError("dataset_slug must be a non-empty string")

    clean_tenant_id = tenant_id.strip()
    clean_peer_org_id = peer_org_id.strip()
    clean_dataset_slug = dataset_slug.strip()

    negotiated = negotiate_federation_capabilities(
        local_capabilities,
        peer_capabilities,
    )
    signature = sign_federation_handshake(
        clean_tenant_id,
        clean_peer_org_id,
        negotiated,
    )
    plan: dict[str, Any] = {
        "contract_id": CONTRACT_ID,
        "peer_org_id": clean_peer_org_id,
        "dataset_slug": clean_dataset_slug,
        "negotiated_capabilities": negotiated,
        "handshake_signature": signature,
        "negotiation_budget_ms": NEGOTIATION_BUDGET_MS,
        "fallback_used": bool(fallback_used),
    }
    checksum = sha256_hex(_canonical_json(plan))
    return plan, checksum


def _extract_auth_field(auth_ctx: Any, key: str, default: str = "") -> str:
    if isinstance(auth_ctx, dict):
        value = auth_ctx.get(key, default)
    else:
        value = getattr(auth_ctx, key, default)
    return str(value) if value is not None else default


def _serialize_record(record: Any) -> dict[str, Any]:
    if isinstance(record, dict):
        return dict(record)
    if hasattr(record, "to_dict") and callable(record.to_dict):
        return dict(record.to_dict())
    return {
        "id": str(getattr(record, "id", "")),
        "tenant_id": str(getattr(record, "tenant_id", "")),
        "version": getattr(record, "version", 1),
        "status": getattr(record, "status", "active"),
        "peer_org_id": getattr(record, "peer_org_id", None),
        "dataset_slug": getattr(record, "dataset_slug", None),
        "result_json": getattr(record, "result_json", None),
        "checksum_sha256": getattr(record, "checksum_sha256", None),
        "is_deleted": bool(getattr(record, "is_deleted", False)),
    }


def _build_event(
    *,
    tenant_id: str,
    actor_id: str,
    resource_id: str,
    action: str,
    checksum_sha256: str,
) -> dict[str, Any]:
    return {
        "specversion": "1.0",
        "id": str(uuid.uuid4()),
        "type": EVENT_TYPE,
        "source": f"/open-notion/{FEATURE_ID}",
        "time": _utc_now_iso(),
        "datacontenttype": "application/json",
        "data": {
            "feature_id": FEATURE_ID,
            "contract_id": CONTRACT_ID,
            "tenant_id": tenant_id,
            "actor_id": actor_id,
            "resource_id": resource_id,
            "action": action,
            "checksum_sha256": checksum_sha256,
        },
    }


def _parse_limit(raw_limit: Any) -> int:
    if raw_limit is None or raw_limit == "":
        return DEFAULT_LIST_LIMIT
    limit = int(raw_limit)
    if limit < 1 or limit > MAX_LIST_LIMIT:
        raise ValueError(f"limit must be between 1 and {MAX_LIST_LIMIT}")
    return limit


class FederatedDataMarketplaceView(APIView):
    """DRF endpoint for R07-F37 cross-org federated sharing & data marketplace."""

    def _authenticate_and_guard(
        self,
        request: Request,
    ) -> tuple[str, str, str] | Response:
        try:
            auth_ctx = authenticate_request(
                request,
                required_permission=(
                    "open_notion:read" if request.method in ("GET", "HEAD", "OPTIONS") else "open_notion:write"
                ),
            )
            tenant_id = _extract_auth_field(auth_ctx, "tenant_id")
            actor_id = _extract_auth_field(auth_ctx, "actor_id", "unknown")
            enforce_rate_limit(tenant_id, FEATURE_ID)
            breaker_state = check_circuit_breaker(tenant_id, FEATURE_ID)
            return tenant_id, actor_id, breaker_state
        except AuthGuardError as exc:
            return error_response(exc)

    def _repository(self) -> Batch1Repository:
        return Batch1Repository(OpenNotionF37EcosystemFederationLink)

    def get(self, request: Request, record_id: str | None = None) -> Response | HttpResponse:
        guard = self._authenticate_and_guard(request)
        if isinstance(guard, Response):
            return guard
        tenant_id, _actor_id, breaker_state = guard
        repo = self._repository()

        if record_id is not None:
            record = repo.get_for_tenant(tenant_id, record_id)
            if record is None:
                return no_store_response(
                    {"error": "federation link not found", "feature_id": FEATURE_ID},
                    status=404,
                )
            return no_store_response(
                {
                    "feature_id": FEATURE_ID,
                    "contract_id": CONTRACT_ID,
                    "circuit_breaker_state": breaker_state,
                    "item": _serialize_record(record),
                },
                status=200,
            )

        try:
            limit = _parse_limit(request.query_params.get("limit"))
        except (TypeError, ValueError) as exc:
            return no_store_response({"error": str(exc)}, status=400)

        cursor = request.query_params.get("cursor") or None
        items, next_cursor = repo.list_for_tenant_cursor(
            tenant_id,
            limit=limit,
            cursor=cursor,
        )
        serialized_items = [_serialize_record(item) for item in items]
        if request.query_params.get("stream") == "true" or "text/event-stream" in request.headers.get("Accept", ""):
            return sse_event_response(
                FEATURE_ID, {"feature_id": FEATURE_ID, "items": serialized_items, "next_cursor": next_cursor}
            )
        return no_store_response(
            {
                "feature_id": FEATURE_ID,
                "contract_id": CONTRACT_ID,
                "circuit_breaker_state": breaker_state,
                "items": serialized_items,
                "next_cursor": next_cursor,
            },
            status=200,
        )

    def post(self, request: Request) -> Response:
        guard = self._authenticate_and_guard(request)
        if isinstance(guard, Response):
            return guard
        tenant_id, actor_id, breaker_state = guard

        payload = request.data if isinstance(request.data, dict) else None
        if payload is None:
            return no_store_response(
                {"error": "request body must be a JSON object"},
                status=400,
            )

        idempotency_key = str(
            request.headers.get("Idempotency-Key") or request.headers.get("X-Idempotency-Key") or ""
        ).strip()
        if idempotency_key:
            cached = check_idempotency(
                tenant_id,
                FEATURE_ID,
                idempotency_key,
                payload,
            )
            if cached is not None:
                cached_status, cached_body = cached
                return no_store_response(cached_body, status=cached_status)

        try:
            peer_org_id = payload.get("peer_org_id", "")
            dataset_slug = payload.get("dataset_slug", "")
            local_capabilities = payload.get("local_capabilities", [])
            peer_capabilities = payload.get("peer_capabilities", [])
            fallback_used = bool(payload.get("fallback_used", False)) or (breaker_state == "open")
            result, checksum = build_federation_link_plan(
                tenant_id=tenant_id,
                peer_org_id=peer_org_id,
                local_capabilities=local_capabilities,
                peer_capabilities=peer_capabilities,
                dataset_slug=dataset_slug,
                fallback_used=fallback_used,
            )
        except ValueError as exc:
            return no_store_response({"error": str(exc)}, status=400)

        repo = self._repository()
        record_payload: dict[str, Any] = {
            "peer_org_id": result["peer_org_id"],
            "dataset_slug": result["dataset_slug"],
            "result_json": result,
            "checksum_sha256": checksum,
        }
        record = repo.create_record(
            tenant_id=tenant_id,
            idempotency_key=idempotency_key or "",
            status="active",
            payload_json=record_payload,
            audit_checksum=checksum,
            latency_ms=1.0,
        )
        serialized = _serialize_record(record)
        resource_id = str(serialized.get("id") or "")

        append_usage_ledger(
            tenant_id=tenant_id,
            feature_id="R07-F37",
            actor_id=actor_id,
            resource_id=resource_id,
            units_consumed=1,
            cost_usd_micros=100,
        )
        evt = _build_event(
            tenant_id=tenant_id,
            actor_id=actor_id,
            resource_id=resource_id,
            action="created",
            checksum_sha256=checksum,
        )
        response_body: dict[str, Any] = {
            "item": {
                **serialized,
                "result_json": result,
                "checksum_sha256": checksum,
            },
            "event": evt,
        }
        if idempotency_key:
            save_idempotency(
                tenant_id,
                FEATURE_ID,
                idempotency_key,
                payload,
                201,
                response_body,
            )
        return no_store_response(response_body, status=201)

    def patch(self, request: Request, record_id: str | None = None) -> Response:
        guard = self._authenticate_and_guard(request)
        if isinstance(guard, Response):
            return guard
        tenant_id, actor_id, breaker_state = guard

        payload = request.data if isinstance(request.data, dict) else None
        if payload is None:
            return no_store_response(
                {"error": "request body must be a JSON object"},
                status=400,
            )

        target_id = str(record_id or payload.get("id") or "").strip()
        if not target_id:
            return no_store_response({"error": "record id is required"}, status=400)

        expected_version = payload.get("version")
        if not isinstance(expected_version, int) or isinstance(expected_version, bool):
            return no_store_response(
                {"error": "integer version is required for optimistic locking"},
                status=400,
            )

        repo = self._repository()
        existing = repo.get_for_tenant(tenant_id, target_id)
        if existing is None:
            return no_store_response(
                {"error": "federation link not found", "feature_id": FEATURE_ID},
                status=404,
            )
        existing_data = _serialize_record(existing)
        existing_result = existing_data.get("result_json") or {}

        try:
            peer_org_id = payload.get(
                "peer_org_id",
                existing_data.get("peer_org_id") or existing_result.get("peer_org_id", ""),
            )
            dataset_slug = payload.get(
                "dataset_slug",
                existing_data.get("dataset_slug") or existing_result.get("dataset_slug", ""),
            )
            local_capabilities = payload.get(
                "local_capabilities",
                existing_result.get("negotiated_capabilities", []),
            )
            peer_capabilities = payload.get(
                "peer_capabilities",
                existing_result.get("negotiated_capabilities", []),
            )
            fallback_used = bool(payload.get("fallback_used", existing_result.get("fallback_used", False))) or (
                breaker_state == "open"
            )
            result, checksum = build_federation_link_plan(
                tenant_id=tenant_id,
                peer_org_id=peer_org_id,
                local_capabilities=local_capabilities,
                peer_capabilities=peer_capabilities,
                dataset_slug=dataset_slug,
                fallback_used=fallback_used,
            )
        except ValueError as exc:
            return no_store_response({"error": str(exc)}, status=400)

        update_payload: dict[str, Any] = {
            "peer_org_id": result["peer_org_id"],
            "dataset_slug": result["dataset_slug"],
            "result_json": result,
            "checksum_sha256": checksum,
        }
        try:
            updated = repo.update_record(
                tenant_id=tenant_id,
                record_id=target_id,
                expected_version=expected_version,
                status="active",
                payload_json=update_payload,
                audit_checksum=checksum,
                latency_ms=1.0,
            )
        except VersionConflictError as exc:
            return no_store_response(
                {
                    "error": "version conflict",
                    "detail": str(exc),
                    "feature_id": FEATURE_ID,
                },
                status=409,
            )

        if updated is None:
            return no_store_response(
                {"error": "federation link not found", "feature_id": FEATURE_ID},
                status=404,
            )

        serialized = _serialize_record(updated)
        evt = _build_event(
            tenant_id=tenant_id,
            actor_id=actor_id,
            resource_id=target_id,
            action="updated",
            checksum_sha256=checksum,
        )
        return no_store_response(
            {
                "item": {
                    **serialized,
                    "result_json": result,
                    "checksum_sha256": checksum,
                },
                "event": evt,
            },
            status=200,
        )

    def delete(self, request: Request, record_id: str | None = None) -> Response:
        guard = self._authenticate_and_guard(request)
        if isinstance(guard, Response):
            return guard
        tenant_id, actor_id, _breaker_state = guard

        payload = request.data if isinstance(request.data, dict) else {}
        target_id = str(record_id or payload.get("id") or request.query_params.get("id") or "").strip()
        if not target_id:
            return no_store_response({"error": "record id is required"}, status=400)

        repo = self._repository()
        existing = repo.get_for_tenant(tenant_id, target_id)
        if existing is None:
            return no_store_response(
                {"error": "federation link not found", "feature_id": FEATURE_ID},
                status=404,
            )

        deleted = repo.soft_delete(tenant_id, target_id)
        if not deleted:
            return no_store_response(
                {"error": "federation link not found", "feature_id": FEATURE_ID},
                status=404,
            )

        checksum = str(_serialize_record(existing).get("checksum_sha256") or "")
        evt = _build_event(
            tenant_id=tenant_id,
            actor_id=actor_id,
            resource_id=target_id,
            action="deleted",
            checksum_sha256=checksum,
        )
        return no_store_response(
            {
                "deleted": True,
                "id": target_id,
                "ledger_refunded": False,
                "event": evt,
            },
            status=200,
        )
