"""R07-F27: SSO (SAML/OIDC), SCIM & Immutable Audit Log (OWN-19).

Implements atomic SCIM-to-ReBAC tuple mapping, SHA-256 hash-chained immutable audit
logging, <50ms propagation SLA tracking, and tenant-scoped CRUD + SSE API endpoints
conforming to ``contracts.auth.rebac.grpc.v1``.
"""

from __future__ import annotations

import hmac
import json
import time
import hashlib
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

from django.http import HttpResponseBase, StreamingHttpResponse

from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from posthog.open_notion_core.auth_guard import (
    AuthenticatedPrincipal,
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
from posthog.open_notion_core.batch1_repository import Batch1Repository
from posthog.open_notion_core.feature_models.f27_models import OpenNotionF27EnterpriseScimSyncState

FEATURE_ID = "R07-F27"
FEATURE_KEY = "r07_f27"
OWNER_ID = "OWN-19"
EVENT_TYPE = "com.strataiq.r07.sso_saml_oidc_scim_immutable_audit_log.v1"
CONTRACT_ID = "contracts.auth.rebac.grpc.v1"
SCHEMA_VERSION = "1.0.0"
SLA_SCIM_PROPAGATION_MS = 50.0

GENESIS_HASH = "GENESIS"
SUPPORTED_PROTOCOLS: frozenset[str] = frozenset({"saml2", "oidc"})
DEFAULT_SCIM_ROLE_MAP: dict[str, str] = {
    "admins": "owner",
    "admin": "owner",
    "owners": "owner",
    "editors": "editor",
    "editor": "editor",
    "writers": "editor",
    "members": "member",
    "member": "member",
    "viewers": "viewer",
    "viewer": "viewer",
    "auditors": "auditor",
    "auditor": "auditor",
}
DEFAULT_PAGE_LIMIT = 50
MAX_PAGE_LIMIT = 200
UNIT_COST_USD_MICROS = 100

repo = Batch1Repository(OpenNotionF27EnterpriseScimSyncState)


def _canonical_json(payload: dict[str, Any]) -> str:
    """Serialize a dictionary into deterministic compact JSON."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def _sign_audit_envelope(payload: dict[str, Any]) -> str:
    """Compute an HMAC-SHA256 hex digest using the validated signing secret."""
    secret: bytes = get_validated_signing_secret()
    message = _canonical_json(payload).encode("utf-8")
    return hmac.new(secret, message, hashlib.sha256).hexdigest()


def map_scim_groups_to_rebac_tuples(
    *,
    tenant_id: str,
    user_id: str,
    groups: list[str],
    role_map: dict[str, str] | None = None,
) -> list[dict[str, str]]:
    """Atomically map SCIM group names to OWN-19 ReBAC relationship tuples."""
    clean_tenant = tenant_id.strip()
    clean_user = user_id.strip()
    if not clean_tenant:
        raise ValueError("tenant_id must be a non-empty string.")
    if not clean_user:
        raise ValueError("user_id must be a non-empty string.")

    source_map = role_map if role_map is not None else DEFAULT_SCIM_ROLE_MAP
    normalized_role_map: dict[str, str] = {
        key.strip().lower(): value.strip().lower() for key, value in source_map.items() if key.strip() and value.strip()
    }

    tuples: list[dict[str, str]] = []
    seen_groups: set[str] = set()
    for raw_group in groups:
        clean_group = raw_group.strip()
        if not clean_group:
            continue
        group_key = clean_group.lower()
        if group_key in seen_groups:
            continue
        seen_groups.add(group_key)
        relation = normalized_role_map.get(group_key, "member")
        tuples.append(
            {
                "resource": f"tenant:{clean_tenant}/group:{group_key}",
                "relation": relation,
                "subject": f"user:{clean_user}",
            }
        )
    return tuples


def build_audit_hash_chain_entry(prev_hash: str, event_payload: dict[str, Any]) -> str:
    """Compute the next SHA-256 hash-chain link for an immutable audit event."""
    clean_prev = prev_hash.strip()
    if not clean_prev:
        raise ValueError("prev_hash must be a non-empty string.")
    canonical_json = _canonical_json(event_payload)
    return sha256_hex(f"{clean_prev}|{canonical_json}")


def process_sso_scim_sync(
    *,
    tenant_id: str,
    protocol: str,
    idp_issuer: str,
    external_user_id: str,
    groups: list[str],
    prev_audit_hash: str = GENESIS_HASH,
    role_map: dict[str, str] | None = None,
    fallback_used: bool = False,
) -> tuple[dict[str, Any], str]:
    """Validate SSO/SCIM sync input, build ReBAC tuples, and emit a chained audit entry."""
    started = time.perf_counter()

    clean_tenant = tenant_id.strip()
    clean_protocol = protocol.strip().lower()
    clean_issuer = idp_issuer.strip()
    clean_user = external_user_id.strip()
    clean_prev_hash = prev_audit_hash.strip() or GENESIS_HASH

    if not clean_tenant:
        raise ValueError("tenant_id must be a non-empty string.")
    if clean_protocol not in SUPPORTED_PROTOCOLS:
        raise ValueError(f"Unsupported SSO protocol '{protocol}'. Expected one of: oidc, saml2.")
    if not clean_issuer:
        raise ValueError("idp_issuer must be a non-empty string.")
    if not clean_user:
        raise ValueError("external_user_id must be a non-empty string.")

    clean_groups = [group.strip() for group in groups if group.strip()]
    rebac_tuples = map_scim_groups_to_rebac_tuples(
        tenant_id=clean_tenant,
        user_id=clean_user,
        groups=clean_groups,
        role_map=role_map,
    )

    synced_at = datetime.now(UTC).isoformat()
    audit_event: dict[str, Any] = {
        "event_type": EVENT_TYPE,
        "contract_id": CONTRACT_ID,
        "schema_version": SCHEMA_VERSION,
        "owner": OWNER_ID,
        "tenant_id": clean_tenant,
        "protocol": clean_protocol,
        "idp_issuer": clean_issuer,
        "external_user_id": clean_user,
        "groups": clean_groups,
        "rebac_tuples": rebac_tuples,
        "fallback_used": fallback_used,
        "synced_at": synced_at,
    }
    audit_hash = build_audit_hash_chain_entry(clean_prev_hash, audit_event)
    audit_signature = _sign_audit_envelope(
        {
            "prev_audit_hash": clean_prev_hash,
            "audit_hash": audit_hash,
            "event": audit_event,
        }
    )

    propagation_ms = round((time.perf_counter() - started) * 1000.0, 3)
    sla_met = propagation_ms < SLA_SCIM_PROPAGATION_MS

    result: dict[str, Any] = {
        "feature_id": FEATURE_ID,
        "owner": OWNER_ID,
        "event_type": EVENT_TYPE,
        "contract_id": CONTRACT_ID,
        "schema_version": SCHEMA_VERSION,
        "tenant_id": clean_tenant,
        "protocol": clean_protocol,
        "idp_issuer": clean_issuer,
        "external_user_id": clean_user,
        "groups": clean_groups,
        "rebac_tuples": rebac_tuples,
        "tuple_count": len(rebac_tuples),
        "prev_audit_hash": clean_prev_hash,
        "audit_hash": audit_hash,
        "audit_signature": audit_signature,
        "propagation_ms": propagation_ms,
        "sla_target_ms": SLA_SCIM_PROPAGATION_MS,
        "sla_met": sla_met,
        "fallback_used": fallback_used,
        "synced_at": synced_at,
    }
    checksum_sha256 = sha256_hex(_canonical_json(result))
    return result, checksum_sha256


def _serialize_record(record: Any) -> dict[str, Any]:
    """Convert a repository record (model instance or mapping) into a JSON-safe dict."""
    if isinstance(record, dict):
        return dict(record)

    created_at = getattr(record, "created_at", None)
    updated_at = getattr(record, "updated_at", None)
    return {
        "id": str(getattr(record, "id", "")),
        "tenant_id": str(getattr(record, "tenant_id", "")),
        "version": int(getattr(record, "version", 1)),
        "checksum_sha256": str(getattr(record, "checksum_sha256", "")),
        "payload": getattr(record, "payload", {}),
        "is_deleted": bool(getattr(record, "is_deleted", False)),
        "created_at": created_at.isoformat() if isinstance(created_at, datetime) else created_at,
        "updated_at": updated_at.isoformat() if isinstance(updated_at, datetime) else updated_at,
    }


def _extract_record_id(record: Any) -> str:
    """Extract a string identifier from a persisted record."""
    if isinstance(record, dict):
        return str(record.get("id", ""))
    return str(getattr(record, "id", ""))


def _extract_version(record: Any) -> int:
    """Extract the optimistic-locking version integer from a persisted record."""
    raw_version = record.get("version", 1) if isinstance(record, dict) else getattr(record, "version", 1)
    if isinstance(raw_version, bool) or not isinstance(raw_version, int):
        return 1
    return raw_version


def _extract_payload(record: Any) -> dict[str, Any]:
    """Extract the stored JSON payload dictionary from a persisted record."""
    raw_payload = record.get("payload", {}) if isinstance(record, dict) else getattr(record, "payload", {})
    return dict(raw_payload) if isinstance(raw_payload, dict) else {}


def _parse_groups(raw_groups: Any) -> list[str]:
    """Validate and coerce SCIM groups list from request payload."""
    if not isinstance(raw_groups, list):
        raise ValueError("groups must be a list of strings.")
    parsed: list[str] = []
    for item in raw_groups:
        if not isinstance(item, str):
            raise ValueError("Each entry in groups must be a string.")
        parsed.append(item)
    return parsed


def _parse_role_map(raw_role_map: Any) -> dict[str, str] | None:
    """Validate optional SCIM group-to-ReBAC role mapping."""
    if raw_role_map is None:
        return None
    if not isinstance(raw_role_map, dict):
        raise ValueError("role_map must be an object mapping group names to role strings.")
    parsed: dict[str, str] = {}
    for key, value in raw_role_map.items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise ValueError("role_map keys and values must be strings.")
        parsed[key] = value
    return parsed


def _parse_expected_version(request: Request, body: dict[str, Any]) -> int | None:
    """Parse expected_version from body or If-Match header for optimistic locking."""
    raw_version = body.get("expected_version", body.get("version"))
    if raw_version is None:
        if_match = request.headers.get("If-Match", "").strip().strip('"')
        if if_match.isdigit():
            return int(if_match)
        return None
    if isinstance(raw_version, bool) or not isinstance(raw_version, int) or raw_version < 1:
        return None
    return raw_version


def _parse_limit(request: Request) -> int:
    """Parse and clamp cursor pagination limit query parameter."""
    raw_limit = request.query_params.get("limit")
    if raw_limit is None:
        return DEFAULT_PAGE_LIMIT
    try:
        parsed = int(raw_limit)
    except ValueError as exc:
        raise ValueError("limit must be a positive integer.") from exc
    if parsed < 1:
        raise ValueError("limit must be at least 1.")
    return min(parsed, MAX_PAGE_LIMIT)


def _is_sse_request(request: Request) -> bool:
    """Return True when the caller requested Server-Sent Events streaming."""
    stream_param = request.query_params.get("stream", "").strip().lower()
    accept_header = request.headers.get("Accept", "").lower()
    return stream_param in {"1", "true", "yes"} or "text/event-stream" in accept_header


def _sse_stream(events: list[dict[str, Any]], circuit_breaker_state: str) -> Iterator[str]:
    """Yield formatted SSE frames for SSO/SCIM audit log records."""
    for item in events:
        frame_payload = {
            "event_type": EVENT_TYPE,
            "contract_id": CONTRACT_ID,
            "schema_version": SCHEMA_VERSION,
            "data": item,
        }
        yield f"event: sso_scim_audit\ndata: {_canonical_json(frame_payload)}\n\n"
    done_payload = {
        "event_type": EVENT_TYPE,
        "count": len(events),
        "circuit_breaker_state": circuit_breaker_state,
    }
    yield f"event: complete\ndata: {_canonical_json(done_payload)}\n\n"


class SsoScimAuditLogView(APIView):
    """Tenant-scoped API view for R07-F27 SSO (SAML/OIDC), SCIM & Immutable Audit Log."""

    authentication_classes: list[Any] = []
    permission_classes: list[Any] = []

    def get(self, request: Request, record_id: str | None = None) -> HttpResponseBase:
        """Return a single record, cursor-paginated list, or SSE stream for the tenant."""
        try:
            principal: AuthenticatedPrincipal = authenticate_request(
                request,
                required_permission="open_notion:read",
            )
            enforce_rate_limit(principal.tenant_id, FEATURE_KEY)
            cb_state = check_circuit_breaker(principal.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

        if record_id is not None:
            record = repo.get_for_tenant(principal.tenant_id, record_id)
            if record is None:
                return no_store_response(
                    {"error": "not_found", "message": f"Record '{record_id}' not found."},
                    status=404,
                )
            serialized = _serialize_record(record)
            if _is_sse_request(request):
                response = StreamingHttpResponse(
                    _sse_stream([serialized], cb_state),
                    content_type="text/event-stream",
                )
                response["Cache-Control"] = "no-store"
                response["X-Accel-Buffering"] = "no"
                return response
            return no_store_response(
                {
                    "data": serialized,
                    "circuit_breaker_state": cb_state,
                    "event_type": EVENT_TYPE,
                    "contract_id": CONTRACT_ID,
                    "schema_version": SCHEMA_VERSION,
                },
                status=200,
            )

        try:
            limit = _parse_limit(request)
        except ValueError as exc:
            return no_store_response(
                {"error": "validation_error", "message": str(exc)},
                status=400,
            )

        cursor = request.query_params.get("cursor")
        page = repo.list_for_tenant_cursor(principal.tenant_id, cursor=cursor, limit=limit)
        if isinstance(page, tuple):
            raw_items, next_cursor = page
        elif isinstance(page, dict):
            raw_items = page.get("items", [])
            next_cursor = page.get("next_cursor")
        else:
            raw_items = list(page)
            next_cursor = None

        serialized_items = [_serialize_record(item) for item in raw_items]
        if _is_sse_request(request):
            response = StreamingHttpResponse(
                _sse_stream(serialized_items, cb_state),
                content_type="text/event-stream",
            )
            response["Cache-Control"] = "no-store"
            response["X-Accel-Buffering"] = "no"
            return response

        return no_store_response(
            {
                "items": serialized_items,
                "count": len(serialized_items),
                "next_cursor": next_cursor,
                "circuit_breaker_state": cb_state,
                "event_type": EVENT_TYPE,
                "contract_id": CONTRACT_ID,
                "schema_version": SCHEMA_VERSION,
            },
            status=200,
        )

    def post(self, request: Request) -> Response:
        """Execute an idempotent SSO/SCIM sync and persist its immutable audit entry."""
        try:
            principal: AuthenticatedPrincipal = authenticate_request(
                request,
                required_permission="open_notion:write",
            )
            enforce_rate_limit(principal.tenant_id, FEATURE_KEY)
            cb_state = check_circuit_breaker(principal.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

        if not isinstance(request.data, dict):
            return no_store_response(
                {"error": "validation_error", "message": "Request body must be a JSON object."},
                status=400,
            )
        body: dict[str, Any] = dict(request.data)

        idem_key = (request.headers.get("Idempotency-Key") or request.headers.get("X-Idempotency-Key") or "").strip()
        if idem_key:
            cached = check_idempotency(principal.tenant_id, FEATURE_KEY, idem_key, body)
            if cached is not None:
                cached_status, cached_body = cached
                return no_store_response(cached_body, status=cached_status)

        try:
            protocol = str(body.get("protocol", ""))
            idp_issuer = str(body.get("idp_issuer", ""))
            external_user_id = str(body.get("external_user_id", ""))
            groups = _parse_groups(body.get("groups", []))
            prev_audit_hash = str(body.get("prev_audit_hash", GENESIS_HASH))
            role_map = _parse_role_map(body.get("role_map"))
            fallback_used = bool(body.get("fallback_used", False)) or cb_state != "closed"

            result, checksum_sha256 = process_sso_scim_sync(
                tenant_id=principal.tenant_id,
                protocol=protocol,
                idp_issuer=idp_issuer,
                external_user_id=external_user_id,
                groups=groups,
                prev_audit_hash=prev_audit_hash,
                role_map=role_map,
                fallback_used=fallback_used,
            )
        except ValueError as exc:
            return no_store_response(
                {"error": "validation_error", "message": str(exc)},
                status=400,
            )

        created = repo.create_record(
            tenant_id=principal.tenant_id,
            idempotency_key=idem_key,
            status="active",
            payload_json=result,
            audit_checksum=checksum_sha256,
            latency_ms=0.0,
        )
        resource_id = _extract_record_id(created)
        version = _extract_version(created)

        append_usage_ledger(
            tenant_id=principal.tenant_id,
            feature_id=FEATURE_ID,
            actor_id=principal.actor_id,
            resource_id=resource_id,
            units_consumed=1,
            cost_usd_micros=UNIT_COST_USD_MICROS,
        )

        item_out = {
            **(created if isinstance(created, dict) else {"id": resource_id, "version": version}),
            "id": resource_id,
            "version": version,
            "result_json": {**result, "contract_id": CONTRACT_ID},
            "checksum_sha256": checksum_sha256,
        }
        response_body: dict[str, Any] = {
            "item": item_out,
            "id": resource_id,
            "version": version,
            "checksum_sha256": checksum_sha256,
            "data": result,
            "circuit_breaker_state": cb_state,
            "event_type": EVENT_TYPE,
            "contract_id": CONTRACT_ID,
            "schema_version": SCHEMA_VERSION,
        }
        if idem_key:
            save_idempotency(
                principal.tenant_id,
                FEATURE_KEY,
                idem_key,
                body,
                201,
                response_body,
            )
        return no_store_response(response_body, status=201)

    def patch(self, request: Request, record_id: str) -> Response:
        """Update an existing SCIM sync record with optimistic locking (HTTP 409 on conflict)."""
        try:
            principal: AuthenticatedPrincipal = authenticate_request(
                request,
                required_permission="open_notion:write",
            )
            enforce_rate_limit(principal.tenant_id, FEATURE_KEY)
            cb_state = check_circuit_breaker(principal.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

        if not isinstance(request.data, dict):
            return no_store_response(
                {"error": "validation_error", "message": "Request body must be a JSON object."},
                status=400,
            )
        body: dict[str, Any] = dict(request.data)

        expected_version = _parse_expected_version(request, body)
        if expected_version is None:
            return no_store_response(
                {
                    "error": "validation_error",
                    "message": "expected_version (positive integer) or If-Match header is required.",
                },
                status=400,
            )

        existing = repo.get_for_tenant(principal.tenant_id, record_id)
        if existing is None:
            return no_store_response(
                {"error": "not_found", "message": f"Record '{record_id}' not found."},
                status=404,
            )

        current_version = _extract_version(existing)
        if current_version != expected_version:
            return no_store_response(
                {
                    "error": "version_conflict",
                    "message": "Optimistic locking conflict: record version has changed.",
                    "expected_version": expected_version,
                    "current_version": current_version,
                },
                status=409,
            )

        existing_payload = _extract_payload(existing)
        try:
            protocol = str(body.get("protocol", existing_payload.get("protocol", "")))
            idp_issuer = str(body.get("idp_issuer", existing_payload.get("idp_issuer", "")))
            external_user_id = str(body.get("external_user_id", existing_payload.get("external_user_id", "")))
            groups = _parse_groups(body.get("groups", existing_payload.get("groups", [])))
            prev_audit_hash = str(body.get("prev_audit_hash", existing_payload.get("audit_hash", GENESIS_HASH)))
            role_map = _parse_role_map(body.get("role_map"))
            fallback_used = (
                bool(body.get("fallback_used", existing_payload.get("fallback_used", False))) or cb_state != "closed"
            )

            result, checksum_sha256 = process_sso_scim_sync(
                tenant_id=principal.tenant_id,
                protocol=protocol,
                idp_issuer=idp_issuer,
                external_user_id=external_user_id,
                groups=groups,
                prev_audit_hash=prev_audit_hash,
                role_map=role_map,
                fallback_used=fallback_used,
            )
        except ValueError as exc:
            return no_store_response(
                {"error": "validation_error", "message": str(exc)},
                status=400,
            )

        updated = repo.update_record(
            tenant_id=principal.tenant_id,
            record_id=record_id,
            expected_version=expected_version,
            status="active",
            payload_json=result,
            audit_checksum=checksum_sha256,
            latency_ms=0.0,
        )
        if updated is None:
            return no_store_response(
                {
                    "error": "version_conflict",
                    "message": "Optimistic locking conflict: concurrent modification detected.",
                    "expected_version": expected_version,
                },
                status=409,
            )

        append_usage_ledger(
            tenant_id=principal.tenant_id,
            feature_id=FEATURE_ID,
            actor_id=principal.actor_id,
            resource_id=record_id,
            units_consumed=1,
            cost_usd_micros=UNIT_COST_USD_MICROS,
        )

        return no_store_response(
            {
                "id": record_id,
                "version": _extract_version(updated),
                "checksum_sha256": checksum_sha256,
                "data": result,
                "circuit_breaker_state": cb_state,
                "event_type": EVENT_TYPE,
                "contract_id": CONTRACT_ID,
                "schema_version": SCHEMA_VERSION,
            },
            status=200,
        )

    def delete(self, request: Request, record_id: str) -> Response:
        """Soft-delete a tenant SCIM sync record without refunding usage ledger entries."""
        try:
            principal: AuthenticatedPrincipal = authenticate_request(
                request,
                required_permission="open_notion:write",
            )
            enforce_rate_limit(principal.tenant_id, FEATURE_KEY)
            cb_state = check_circuit_breaker(principal.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

        deleted = repo.soft_delete(principal.tenant_id, record_id)
        if not deleted:
            return no_store_response(
                {"error": "not_found", "message": f"Record '{record_id}' not found."},
                status=404,
            )

        return no_store_response(
            {
                "id": record_id,
                "deleted": True,
                "soft_deleted": True,
                "ledger_refunded": False,
                "circuit_breaker_state": cb_state,
                "event_type": EVENT_TYPE,
                "contract_id": CONTRACT_ID,
                "schema_version": SCHEMA_VERSION,
            },
            status=200,
        )
