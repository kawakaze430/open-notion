from __future__ import annotations

import hmac
import json
import time
import uuid
import hashlib
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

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
from posthog.open_notion_core.feature_models.f12_models import OpenNotionF12McpInvocationState

FEATURE_ID = "R07-F12"
SERVICE_KEY = "r07_f12_mcp_tool_contract"
ROUTE_KEY_POST = "r07_f12_mcp_tool_contract:post"
ROUTE_KEY_PATCH = "r07_f12_mcp_tool_contract:patch"
CLOUDEVENT_SPECVERSION = "1.0"
CLOUDEVENT_TYPE = "com.strataiq.r07.typed_mcp_server_tool_schema_contract.v1"


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def _extract_body(request: Request) -> dict[str, Any]:
    raw: Any = request.data
    if isinstance(raw, dict):
        return {str(k): v for k, v in raw.items()}
    if isinstance(raw, Mapping):
        return {str(k): v for k, v in raw.items()}
    return {}


def _extract_idempotency_key(request: Request) -> str | None:
    key = request.headers.get("Idempotency-Key") or request.headers.get("X-Idempotency-Key")
    if key is None:
        return None
    stripped = key.strip()
    return stripped if stripped else None


def _as_optional_str(value: Any) -> str | None:
    if isinstance(value, str):
        stripped = value.strip()
        return stripped if stripped else None
    return None


def _parse_limit(raw_limit: str | None, default: int = 50) -> int:
    if raw_limit is None:
        return default
    try:
        parsed = int(raw_limit)
    except ValueError:
        return default
    return max(1, min(parsed, 200))


def _parse_string_list(value: Any, field_name: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError(f"'{field_name}' must be a list of strings.")
    return [str(item) for item in value]


def _parse_arguments_dict(value: Any) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError("'arguments' must be a JSON object.")
    return {str(k): v for k, v in value.items()}


def _parse_bool(value: Any, default: bool, field_name: str) -> bool:
    if value is None:
        return default
    if not isinstance(value, bool):
        raise ValueError(f"'{field_name}' must be a boolean.")
    return value


def validate_and_invoke_mcp_tool(
    *,
    tenant_id: str,
    tool_name: str,
    schema_required_fields: list[str],
    arguments: dict[str, Any],
    requires_human_approval: bool = False,
    approved: bool = False,
    fallback_used: bool = False,
) -> tuple[dict[str, Any], str]:
    """Validate MCP tool arguments against required schema fields and sign the invocation receipt."""
    normalized_tenant_id = tenant_id.strip()
    normalized_tool_name = tool_name.strip()
    if not normalized_tenant_id:
        raise ValueError("tenant_id must be a non-empty string.")
    if not normalized_tool_name:
        raise ValueError("tool_name must be a non-empty string.")

    missing_fields = [field for field in schema_required_fields if field not in arguments]
    if missing_fields:
        raise ValueError(f"Missing required MCP tool arguments: {', '.join(missing_fields)}")

    approval_state = "awaiting_approval" if (requires_human_approval and not approved) else "executed"
    validated_keys = sorted(str(key) for key in arguments.keys())

    signing_material = _canonical_json(
        {
            "tenant_id": normalized_tenant_id,
            "tool_name": normalized_tool_name,
            "approval_state": approval_state,
            "validated_keys": validated_keys,
            "arguments": arguments,
            "fallback_used": fallback_used,
        }
    ).encode("utf-8")
    invocation_receipt_hmac_sha256 = hmac.new(
        get_validated_signing_secret(),
        signing_material,
        hashlib.sha256,
    ).hexdigest()

    event_id = str(uuid.uuid4())
    event_time = datetime.now(UTC).isoformat()
    event_source = f"/tenants/{normalized_tenant_id}/mcp/tools/{normalized_tool_name}"

    cloudevent: dict[str, Any] = {
        "specversion": CLOUDEVENT_SPECVERSION,
        "id": event_id,
        "source": event_source,
        "type": CLOUDEVENT_TYPE,
        "time": event_time,
        "datacontenttype": "application/json",
        "subject": normalized_tool_name,
        "data": {
            "tenant_id": normalized_tenant_id,
            "tool_name": normalized_tool_name,
            "approval_state": approval_state,
            "validated_keys": validated_keys,
            "invocation_receipt_hmac_sha256": invocation_receipt_hmac_sha256,
            "fallback_used": fallback_used,
        },
    }

    payload: dict[str, Any] = {
        "feature_id": FEATURE_ID,
        "tenant_id": normalized_tenant_id,
        "tool_name": normalized_tool_name,
        "schema_required_fields": list(schema_required_fields),
        "arguments": dict(arguments),
        "requires_human_approval": requires_human_approval,
        "approved": approved,
        "approval_state": approval_state,
        "validated_keys": validated_keys,
        "invocation_receipt_hmac_sha256": invocation_receipt_hmac_sha256,
        "fallback_used": fallback_used,
        "specversion": CLOUDEVENT_SPECVERSION,
        "id": event_id,
        "source": event_source,
        "type": CLOUDEVENT_TYPE,
        "time": event_time,
        "datacontenttype": "application/json",
        "cloudevent": cloudevent,
    }

    audit_checksum = sha256_hex(_canonical_json(payload))
    payload["audit_checksum"] = audit_checksum
    return payload, audit_checksum


def build_sse_stream(record: dict[str, Any]) -> str:
    """Serialize a persisted MCP invocation record into a text/event-stream frame."""
    record_id = str(record.get("id", ""))
    data_json = json.dumps(record, sort_keys=True, default=str)
    lines = [
        f"id: {record_id}",
        f"event: {CLOUDEVENT_TYPE}",
        f"data: {data_json}",
        "",
        "",
    ]
    return "\n".join(lines)


class TypedMcpServerToolSchemaContractView(APIView):
    """DRF endpoint for R07-F12 Typed MCP Server & Tool-Schema Contract."""

    def get(self, request: Request, record_id: str | None = None) -> Response:
        try:
            target_tenant_id = _as_optional_str(request.query_params.get("tenant_id"))
            principal = authenticate_request(
                request,
                required_permission="r07:read",
                target_tenant_id=target_tenant_id,
            )
            enforce_rate_limit(principal.tenant_id, f"{SERVICE_KEY}:read")
            circuit_state = check_circuit_breaker(principal.tenant_id, SERVICE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

        repo = Batch1Repository(OpenNotionF12McpInvocationState)
        resolved_record_id = record_id or _as_optional_str(request.query_params.get("record_id"))

        if resolved_record_id is not None:
            record = repo.get_for_tenant(principal.tenant_id, resolved_record_id)
            if record is None:
                return no_store_response(
                    {"error": "not_found", "record_id": resolved_record_id},
                    status=404,
                )
            response_body: dict[str, Any] = {
                "feature_id": FEATURE_ID,
                "circuit_state": circuit_state,
                "record": record,
            }
            if request.query_params.get("stream") == "true":
                response_body["content_type"] = "text/event-stream"
                response_body["sse"] = build_sse_stream(record)
            return no_store_response(response_body, status=200)

        limit = _parse_limit(request.query_params.get("limit"))
        records = repo.list_for_tenant(principal.tenant_id, limit=limit)
        return no_store_response(
            {
                "feature_id": FEATURE_ID,
                "circuit_state": circuit_state,
                "records": records,
                "count": len(records),
            },
            status=200,
        )

    def post(self, request: Request) -> Response:
        started = time.perf_counter()
        body = _extract_body(request)
        idempotency_key = _extract_idempotency_key(request)

        try:
            target_tenant_id = _as_optional_str(body.get("tenant_id")) or _as_optional_str(
                request.query_params.get("tenant_id")
            )
            principal = authenticate_request(
                request,
                required_permission="r07:write",
                target_tenant_id=target_tenant_id,
            )
            enforce_rate_limit(principal.tenant_id, f"{SERVICE_KEY}:write")
            circuit_state = check_circuit_breaker(principal.tenant_id, SERVICE_KEY)
            cached = check_idempotency(principal.tenant_id, ROUTE_KEY_POST, idempotency_key, body)
        except AuthGuardError as exc:
            return error_response(exc)

        if cached is not None:
            cached_status, cached_body = cached
            return no_store_response(cached_body, status=cached_status)

        try:
            tool_name = _as_optional_str(body.get("tool_name"))
            if tool_name is None:
                raise ValueError("'tool_name' must be a non-empty string.")
            schema_required_fields = _parse_string_list(
                body.get("schema_required_fields", []),
                "schema_required_fields",
            )
            arguments = _parse_arguments_dict(body.get("arguments", {}))
            requires_human_approval = _parse_bool(
                body.get("requires_human_approval"),
                False,
                "requires_human_approval",
            )
            approved = _parse_bool(body.get("approved"), False, "approved")
            fallback_used = _parse_bool(body.get("fallback_used"), False, "fallback_used")

            payload, audit_checksum = validate_and_invoke_mcp_tool(
                tenant_id=principal.tenant_id,
                tool_name=tool_name,
                schema_required_fields=schema_required_fields,
                arguments=arguments,
                requires_human_approval=requires_human_approval,
                approved=approved,
                fallback_used=fallback_used,
            )
        except ValueError as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
        repo = Batch1Repository(OpenNotionF12McpInvocationState)
        record = repo.create_record(
            tenant_id=principal.tenant_id,
            idempotency_key=idempotency_key,
            status=str(payload["approval_state"]),
            payload_json=payload,
            audit_checksum=audit_checksum,
            latency_ms=latency_ms,
        )

        append_usage_ledger(
            tenant_id=principal.tenant_id,
            feature_id=FEATURE_ID,
            actor_id=principal.actor_id,
            resource_id=str(record.get("id", "")),
            units_consumed=1,
            cost_usd_micros=100,
        )

        response_body: dict[str, Any] = {
            "feature_id": FEATURE_ID,
            "circuit_state": circuit_state,
            "record": record,
            "sse": build_sse_stream(record),
        }
        save_idempotency(
            principal.tenant_id,
            ROUTE_KEY_POST,
            idempotency_key,
            body,
            201,
            response_body,
        )
        return no_store_response(response_body, status=201)

    def patch(self, request: Request, record_id: str | None = None) -> Response:
        started = time.perf_counter()
        body = _extract_body(request)
        idempotency_key = _extract_idempotency_key(request)

        try:
            target_tenant_id = _as_optional_str(body.get("tenant_id")) or _as_optional_str(
                request.query_params.get("tenant_id")
            )
            principal = authenticate_request(
                request,
                required_permission="r07:write",
                target_tenant_id=target_tenant_id,
            )
            enforce_rate_limit(principal.tenant_id, f"{SERVICE_KEY}:write")
            circuit_state = check_circuit_breaker(principal.tenant_id, SERVICE_KEY)
            cached = check_idempotency(principal.tenant_id, ROUTE_KEY_PATCH, idempotency_key, body)
        except AuthGuardError as exc:
            return error_response(exc)

        if cached is not None:
            cached_status, cached_body = cached
            return no_store_response(cached_body, status=cached_status)

        resolved_record_id = (
            record_id
            or _as_optional_str(body.get("record_id"))
            or _as_optional_str(request.query_params.get("record_id"))
        )
        if resolved_record_id is None:
            return no_store_response(
                {"error": "validation_error", "detail": "'record_id' is required."},
                status=400,
            )

        repo = Batch1Repository(OpenNotionF12McpInvocationState)
        existing = repo.get_for_tenant(principal.tenant_id, resolved_record_id)
        if existing is None:
            return no_store_response(
                {"error": "not_found", "record_id": resolved_record_id},
                status=404,
            )

        raw_expected_version = body.get("expected_version", existing.get("version"))
        if isinstance(raw_expected_version, bool) or not isinstance(raw_expected_version, int):
            return no_store_response(
                {"error": "validation_error", "detail": "'expected_version' must be an integer."},
                status=400,
            )

        raw_existing_payload = existing.get("payload_json")
        existing_payload: dict[str, Any] = (
            {str(k): v for k, v in raw_existing_payload.items()} if isinstance(raw_existing_payload, Mapping) else {}
        )

        try:
            tool_name = _as_optional_str(body.get("tool_name", existing_payload.get("tool_name")))
            if tool_name is None:
                raise ValueError("'tool_name' must be a non-empty string.")
            schema_required_fields = _parse_string_list(
                body.get("schema_required_fields", existing_payload.get("schema_required_fields", [])),
                "schema_required_fields",
            )
            arguments = _parse_arguments_dict(body.get("arguments", existing_payload.get("arguments", {})))
            requires_human_approval = _parse_bool(
                body.get("requires_human_approval", existing_payload.get("requires_human_approval")),
                False,
                "requires_human_approval",
            )
            approved = _parse_bool(
                body.get("approved", existing_payload.get("approved")),
                False,
                "approved",
            )
            fallback_used = _parse_bool(
                body.get("fallback_used", existing_payload.get("fallback_used")),
                False,
                "fallback_used",
            )

            payload, audit_checksum = validate_and_invoke_mcp_tool(
                tenant_id=principal.tenant_id,
                tool_name=tool_name,
                schema_required_fields=schema_required_fields,
                arguments=arguments,
                requires_human_approval=requires_human_approval,
                approved=approved,
                fallback_used=fallback_used,
            )
        except ValueError as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
        try:
            record = repo.update_record(
                tenant_id=principal.tenant_id,
                record_id=resolved_record_id,
                expected_version=raw_expected_version,
                status=str(payload["approval_state"]),
                payload_json=payload,
                audit_checksum=audit_checksum,
                latency_ms=latency_ms,
            )
        except VersionConflictError as exc:
            return no_store_response({"error": "version_conflict", "detail": str(exc)}, status=409)

        append_usage_ledger(
            tenant_id=principal.tenant_id,
            feature_id=FEATURE_ID,
            actor_id=principal.actor_id,
            resource_id=str(record.get("id", resolved_record_id)),
            units_consumed=1,
            cost_usd_micros=50,
        )

        response_body: dict[str, Any] = {
            "feature_id": FEATURE_ID,
            "circuit_state": circuit_state,
            "record": record,
            "sse": build_sse_stream(record),
        }
        save_idempotency(
            principal.tenant_id,
            ROUTE_KEY_PATCH,
            idempotency_key,
            body,
            200,
            response_body,
        )
        return no_store_response(response_body, status=200)

    def delete(self, request: Request, record_id: str | None = None) -> Response:
        try:
            target_tenant_id = _as_optional_str(request.query_params.get("tenant_id"))
            principal = authenticate_request(
                request,
                required_permission="r07:write",
                target_tenant_id=target_tenant_id,
            )
            enforce_rate_limit(principal.tenant_id, f"{SERVICE_KEY}:write")
            circuit_state = check_circuit_breaker(principal.tenant_id, SERVICE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

        resolved_record_id = record_id or _as_optional_str(request.query_params.get("record_id"))
        if resolved_record_id is None:
            return no_store_response(
                {"error": "validation_error", "detail": "'record_id' is required."},
                status=400,
            )

        repo = Batch1Repository(OpenNotionF12McpInvocationState)
        deleted = repo.soft_delete(principal.tenant_id, resolved_record_id)
        if not deleted:
            return no_store_response(
                {"error": "not_found", "record_id": resolved_record_id},
                status=404,
            )

        append_usage_ledger(
            tenant_id=principal.tenant_id,
            feature_id=FEATURE_ID,
            actor_id=principal.actor_id,
            resource_id=resolved_record_id,
            units_consumed=1,
            cost_usd_micros=10,
        )

        return no_store_response(
            {
                "feature_id": FEATURE_ID,
                "circuit_state": circuit_state,
                "record_id": resolved_record_id,
                "deleted": True,
            },
            status=200,
        )
