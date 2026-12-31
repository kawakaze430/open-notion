"""R22-authorized typed MCP calls with one-use approval and R38 receipts."""

from __future__ import annotations

import os
import hmac
import json
import time

from rest_framework import serializers
from rest_framework.request import Request

from posthog.open_notion_core.auth_guard import AuthenticatedPrincipal, AuthGuardError
from posthog.open_notion_core.batch1_repository import Batch1Repository
from posthog.open_notion_core.feature_api import FeatureView, Result, Row, record_key
from posthog.open_notion_core.feature_models.f12_models import OpenNotionF12McpInvocationState
from posthog.open_notion_core.features.f12_approval import binding, canonical, digest, transition, validate_tool
from posthog.open_notion_core.partner import partner_post

EVENT_TYPE = "com.strataiq.r07.typed_mcp_server_tool_schema_contract.v1"


def _authorize(who: AuthenticatedPrincipal, tool: str, scope: str) -> str:
    body = {
        "consistency": {"fullyConsistent": True},
        "resource": {"objectType": "tool", "objectId": f"{who.tenant_id}/{tool}"},
        "permission": scope,
        "subject": {"object": {"objectType": "user", "objectId": f"{who.tenant_id}/{who.actor_id}"}},
    }
    decision = partner_post("R22", "/v1/permissions/check", body)
    revision = decision.get("checkedAt")
    token = revision.get("token") if isinstance(revision, dict) else None
    if decision.get("permissionship") != "PERMISSIONSHIP_HAS_PERMISSION" or not isinstance(token, str) or not token:
        raise AuthGuardError(403, "mcp_denied", "A current tool permission is required.")
    return token


def _sign(payload: Row) -> Row:
    secret = os.environ.get("OPEN_NOTION_MCP_RECEIPT_KEY", "").encode()
    if len(secret) < 32:
        raise AuthGuardError(503, "receipt_unavailable", "Signing is unavailable.")
    data = {k: payload[k] for k in ("binding", "approval_state", "expires_at", "invocation_id", "tool_name")}
    signature = hmac.digest(secret, canonical(data), "sha256").hex()
    event = {
        "type": EVENT_TYPE,
        "specversion": "1.0",
        "source": f"/tenants/{payload['tenant_id']}/mcp/tools",
        "subject": payload["tool_name"],
        "id": digest(data),
        "data": {**data, "invocation_receipt_hmac_sha256": signature},
    }
    return {**payload, "cloudevent": event, "invocation_receipt_hmac_sha256": signature}


def _advance(payload: Row, state: str, fingerprint: str) -> Row:
    try:
        return _sign(transition(payload, state, fingerprint, int(time.time())))
    except ValueError as exc:
        raise AuthGuardError(409, "approval_conflict", "Invalid approval transition.") from exc


class TypedMcpServerToolSchemaContractView(FeatureView):
    feature = "R07-F12"
    repo = Batch1Repository(OpenNotionF12McpInvocationState)
    fields = frozenset({"tool_name", "arguments", "approval_id"})
    service = "r07-f12-mcp"
    policy: Row
    capability_revision: str

    def check_permissions(self, request: Request) -> None:
        super().check_permissions(request)
        who = request.auth
        if not isinstance(who, AuthenticatedPrincipal):
            raise AuthGuardError(403, "unauthorized", "Project access required.")
        data = request.data
        if request.method == "POST":
            if not isinstance(data, dict):
                raise serializers.ValidationError("Invalid MCP payload.")
            try:
                registry = json.loads(os.environ.get("OPEN_NOTION_MCP_TOOLS", "{}"))
                self.policy = validate_tool(registry, data)
            except (ValueError, RecursionError) as exc:
                raise serializers.ValidationError("Invalid tool or parameters.") from exc
            self.capability_revision = _authorize(who, data["tool_name"], self.policy["scope"])
        elif request.method == "PATCH" and isinstance(data, dict) and "decision" in data:
            target = record_key(self.kwargs.get("record_id"))
            row = self.repo.get_for_tenant(who.tenant_id, target) if target else None
            if not row:
                raise AuthGuardError(404, "not_found", "Unknown grant.")
            _authorize(who, row["payload_json"]["tool_name"], "approve")

    def edit(self, row: Row, data: Row) -> tuple[str, Row]:
        if "decision" not in data:
            return super().edit(row, data)
        if set(data) != {"expected_version", "decision"} or data["decision"] not in ("approved", "rejected"):
            raise ValueError("Unknown decision.")
        payload = row["payload_json"]
        updated = _advance(payload, data["decision"], payload["binding"])
        return "reviewed", updated

    def compute(self, who: AuthenticatedPrincipal, key: str, data: Row, degraded: bool) -> Result:
        fingerprint = binding(who.tenant_id, who.actor_id, data, self.policy)
        invocation = digest([who.tenant_id, who.actor_id, key])
        required = self.policy["requires_approval"]
        if "approval_id" in data and (not required or not isinstance(data["approval_id"], str)):
            raise ValueError("Unexpected grant.")
        pending = required and "approval_id" not in data
        payload: Row = {
            "tenant_id": who.tenant_id,
            "contract_id": "OWN-20",
            "schema_version": "contracts.mcp.gateway.v1",
            "tool_name": data["tool_name"],
            "binding": fingerprint,
            "validated_keys": sorted(data["arguments"]),
            "approval_state": "awaiting_approval" if pending else "executed",
            "expires_at": int(time.time()) + 300 if pending else 0,
            "invocation_id": invocation,
        }
        payload = _sign(payload)
        if pending:
            return Result(payload, digest(payload), 0, 0)
        if degraded:
            raise AuthGuardError(503, "mcp_unavailable", "Retry when the tool service recovers.")
        if required:
            grant_id = record_key(data.get("approval_id"))
            if grant_id is None:
                raise ValueError("Missing approval ID.")
            grant = (
                OpenNotionF12McpInvocationState.objects.select_for_update()
                .filter(tenant_id=who.tenant_id, id=grant_id, is_deleted=False)
                .first()
            )
            if not grant or grant.payload_json["binding"] != fingerprint:
                raise AuthGuardError(403, "invalid_approval", "Approval does not cover this request.")
            grant.payload_json = _advance(grant.payload_json, "executed", fingerprint)
            grant.version += 1
            grant.audit_checksum = digest(grant.payload_json)
            grant.save(update_fields=["payload_json", "version", "audit_checksum", "updated_at"])
            invocation = grant.payload_json["invocation_id"]
            payload = _sign({**payload, "invocation_id": invocation, "approval_id": str(grant.id)})
        request = {
            "tenant_id": who.tenant_id,
            "actor_id": who.actor_id,
            "tool_name": data["tool_name"],
            "arguments": data["arguments"],
            "schema_version": self.policy["version"],
            "scope": self.policy["scope"],
            "capability_revision": self.capability_revision,
            "receipt": payload["cloudevent"],
        }
        reply = partner_post("R38", "/v1/mcp/invoke", request, invocation)
        if reply.get("invocation_id") != invocation or reply.get("binding") != fingerprint:
            raise AuthGuardError(503, "receipt_mismatch", "Invalid tool response.")
        payload["result_digest"] = digest(reply["result"]) if "result" in reply else digest(reply)
        return Result(payload, digest(payload), 1, 0)
