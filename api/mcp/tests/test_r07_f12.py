from __future__ import annotations

import json
import time
import importlib
from collections.abc import Callable
from typing import Any

import pytest

from .. import (
    api as api_module,
    urls as urls_module,
)
from ..api import ASGIApp, ServerSentEventRenderer, get_default_service, map_exception_to_http, set_default_service
from ..auth import (
    AuthError,
    ForbiddenError,
    HMACBearerTokenCodec,
    LocalRBACPolicy,
    Permission,
    Role,
    extract_bearer_token,
)
from ..contracts import (
    ARCHITECTURE_PATTERN,
    CLOUDEVENT_TYPE,
    CONTRACT_ID,
    CONTRACT_METADATA,
    CONTRACT_VERSION,
    ENDPOINT_PATH,
    FEATURE_ID,
    OWNER_ID,
    PRIMARY_TABLE,
    SLA_PROXY_OVERHEAD_MS,
    MCPGatewayClientProtocol,
    StateStoreProtocol,
    is_semver_compatible,
    parse_semver,
)
from ..typed_mcp_server_tool_schema_contract_adapter import InProcessMCPGatewayClient, SQLiteFallbackStateStore
from ..typed_mcp_server_tool_schema_contract_schema import (
    GENESIS_HASH,
    ApprovalAction,
    ApprovalTransitionRequest,
    CapabilityDeniedError,
    DegradedReason,
    InvalidStateTransitionError,
    InvocationStatus,
    RecordNotFoundError,
    ToolInvocationRequest,
    ToolNotFoundError,
    ToolSchemaDefinition,
    ToolSensitivity,
    ValidationContractError,
    canonical_json,
    sha256_hex,
)
from ..typed_mcp_server_tool_schema_contract_service import (
    StrictJSONSchemaValidator,
    TypedMCPServerToolSchemaContractService,
)
from .conftest import run_asgi_request


class TestContractMetadataAndSemVer:
    def test_contract_metadata_constants(self) -> None:
        meta = CONTRACT_METADATA.to_dict()
        assert meta["feature_id"] == FEATURE_ID == "R07-F12"
        assert meta["architecture_pattern"] == ARCHITECTURE_PATTERN == "THIN-ADAPTER"
        assert meta["owner_id"] == OWNER_ID == "OWN-20"
        assert meta["contract_id"] == CONTRACT_ID == "contracts.mcp.gateway.v1"
        assert meta["endpoint_path"] == ENDPOINT_PATH
        assert meta["cloudevent_type"] == CLOUDEVENT_TYPE
        assert meta["primary_table"] == PRIMARY_TABLE == "open_notion_mcp_tool_invocations_f12"
        assert meta["sla_proxy_overhead_ms"] == SLA_PROXY_OVERHEAD_MS == 8.0

    def test_semver_parsing_and_compatibility(self) -> None:
        assert parse_semver("1.2.3") == (1, 2, 3)
        with pytest.raises(ValueError, match="Invalid SemVer"):
            parse_semver("1.2")
        assert is_semver_compatible("1.0.0", "1.0.0") is True
        assert is_semver_compatible("1.0.0", "1.2.0") is True
        assert is_semver_compatible("1.3.0", "1.2.0") is False
        assert is_semver_compatible("2.0.0", "1.2.0") is False
        assert is_semver_compatible("invalid", "1.0.0") is False

    def test_protocol_conformance(
        self,
        gateway_client: InProcessMCPGatewayClient,
        state_store: SQLiteFallbackStateStore,
    ) -> None:
        assert isinstance(gateway_client, MCPGatewayClientProtocol)
        assert isinstance(state_store, StateStoreProtocol)


class TestAuthRBACAndR22Tokens:
    def test_hmac_bearer_token_roundtrip_and_failures(
        self,
        token_codec: HMACBearerTokenCodec,
    ) -> None:
        token = token_codec.sign_token(
            subject="alice",
            tenant_id="tenant-a",
            roles=[Role.OPERATOR],
            capabilities=["mcp:notion:read"],
            ttl_seconds=60,
        )
        principal = token_codec.verify_token(token)
        assert principal.subject == "alice"
        assert principal.tenant_id == "tenant-a"
        assert principal.has_permission(Permission.MCP_TOOL_INVOKE) is True
        assert principal.has_permission(Permission.MCP_TOOL_APPROVE) is False

        with pytest.raises(AuthError, match="expired"):
            token_codec.verify_token(token, now=int(time.time()) + 120)

        with pytest.raises(AuthError, match="signature"):
            token_codec.verify_token(token[:-2] + "xx")

        with pytest.raises(AuthError, match="Malformed"):
            token_codec.verify_token("not-a-valid-token")

        with pytest.raises(ValueError, match="non-empty"):
            HMACBearerTokenCodec(secret="")

    def test_extract_bearer_token(self) -> None:
        assert extract_bearer_token("Bearer abc.def") == "abc.def"
        with pytest.raises(AuthError):
            extract_bearer_token(None)
        with pytest.raises(AuthError):
            extract_bearer_token("Basic xyz")

    def test_rbac_policy_enforces_permission_and_tenant(
        self,
        token_codec: HMACBearerTokenCodec,
    ) -> None:
        policy = LocalRBACPolicy()
        viewer_tok = token_codec.sign_token(subject="v", tenant_id="tenant-a", roles=[Role.VIEWER])
        viewer = token_codec.verify_token(viewer_tok)
        policy.authorize(viewer, Permission.MCP_TOOL_READ, target_tenant_id="tenant-a")
        with pytest.raises(ForbiddenError, match="Cross-tenant"):
            policy.authorize(viewer, Permission.MCP_TOOL_READ, target_tenant_id="tenant-b")
        with pytest.raises(ForbiddenError, match="lacks required permission"):
            policy.authorize(viewer, Permission.MCP_TOOL_INVOKE)

    def test_r22_capability_token_verification_fail_closed(
        self,
        token_codec: HMACBearerTokenCodec,
    ) -> None:
        cap_tok = token_codec.sign_r22_capability_token(
            subject="alice",
            tenant_id="tenant-a",
            tool_name="notion.page.read",
            capability="mcp:notion:read",
            ttl_seconds=60,
        )
        claims = token_codec.verify_r22_capability_token(
            cap_tok,
            expected_tenant_id="tenant-a",
            expected_tool="notion.page.read",
            required_capability="mcp:notion:read",
        )
        assert claims.tenant_id == "tenant-a"
        assert claims.capability == "mcp:notion:read"

        wildcard_tok = token_codec.sign_r22_capability_token(
            subject="admin",
            tenant_id="tenant-a",
            tool_name="*",
            capability="mcp:notion:read",
        )
        assert (
            token_codec.verify_r22_capability_token(
                wildcard_tok,
                expected_tenant_id="tenant-a",
                expected_tool="notion.database.query",
                required_capability="mcp:notion:read",
            ).tool_name
            == "*"
        )

        with pytest.raises(ForbiddenError, match="tenant mismatch"):
            token_codec.verify_r22_capability_token(
                cap_tok,
                expected_tenant_id="tenant-b",
                expected_tool="notion.page.read",
                required_capability="mcp:notion:read",
            )
        with pytest.raises(ForbiddenError, match="not scoped for tool"):
            token_codec.verify_r22_capability_token(
                cap_tok,
                expected_tenant_id="tenant-a",
                expected_tool="notion.page.delete",
                required_capability="mcp:notion:read",
            )
        with pytest.raises(ForbiddenError, match="required capability"):
            token_codec.verify_r22_capability_token(
                cap_tok,
                expected_tenant_id="tenant-a",
                expected_tool="notion.page.read",
                required_capability="mcp:notion:delete",
            )
        with pytest.raises(ForbiddenError, match="expired"):
            token_codec.verify_r22_capability_token(
                cap_tok,
                expected_tenant_id="tenant-a",
                expected_tool="notion.page.read",
                required_capability="mcp:notion:read",
                now=int(time.time()) + 120,
            )


class TestStrictJSONSchemaValidator:
    def test_validates_types_bounds_enums_arrays_and_additional_properties(self) -> None:
        validator = StrictJSONSchemaValidator()
        schema: dict[str, Any] = {
            "type": "object",
            "required": ["name", "count"],
            "additionalProperties": False,
            "properties": {
                "name": {"type": "string", "minLength": 2, "maxLength": 10},
                "count": {"type": "integer", "minimum": 1, "maximum": 50},
                "ratio": {"type": "number", "exclusiveMinimum": 0.0, "exclusiveMaximum": 1.0},
                "mode": {"type": "string", "enum": ["fast", "safe"]},
                "tags": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 3,
                    "items": {"type": "string", "minLength": 1},
                },
                "flag": {"type": "boolean"},
                "meta": {"type": "null"},
            },
        }
        validator.validate(
            {
                "name": "page1",
                "count": 5,
                "ratio": 0.5,
                "mode": "safe",
                "tags": ["a", "b"],
                "flag": True,
                "meta": None,
            },
            schema,
        )

        with pytest.raises(ValidationContractError) as missing_exc:
            validator.validate({"name": "ok"}, schema)
        assert "missing required property 'count'" in str(missing_exc.value.details["errors"])

        with pytest.raises(ValidationContractError) as bool_as_int_exc:
            validator.validate({"name": "ok", "count": True}, schema)
        assert "expected type 'integer'" in str(bool_as_int_exc.value.details["errors"])

        with pytest.raises(ValidationContractError) as extra_prop_exc:
            validator.validate({"name": "ok", "count": 2, "injected": 123}, schema)
        assert "additional property 'injected'" in str(extra_prop_exc.value.details["errors"])

        with pytest.raises(ValidationContractError) as bounds_exc:
            validator.validate(
                {"name": "x", "count": 99, "ratio": 1.0, "mode": "invalid", "tags": []},
                schema,
            )
        errs = bounds_exc.value.details["errors"]
        assert len(errs) >= 5


class TestServiceCoreFlows:
    def test_read_only_invocation_sla_and_dry_run(
        self,
        service: TypedMCPServerToolSchemaContractService,
        token_codec: HMACBearerTokenCodec,
        tenant_a_operator_token: str,
        make_r22_token: Callable[..., str],
    ) -> None:
        principal = token_codec.verify_token(tenant_a_operator_token)
        r22_tok = make_r22_token(tool_name="notion.database.query", capability="mcp:notion:read")
        record, is_replay = service.invoke_tool(
            principal,
            ToolInvocationRequest(
                tool_name="notion.database.query",
                arguments={"database_id": "db-123", "limit": 20, "sort_order": "asc"},
                r22_capability_token=r22_tok,
            ),
        )
        assert is_replay is False
        assert record.status == InvocationStatus.EXECUTED
        assert record.proxy_overhead_ms < SLA_PROXY_OVERHEAD_MS
        assert record.sla_met is True
        assert record.result is not None
        assert record.result["database_id"] == "db-123"

        dry_rec, _ = service.invoke_tool(
            principal,
            ToolInvocationRequest(
                tool_name="notion.database.query",
                arguments={"database_id": "db-123"},
                r22_capability_token=r22_tok,
                dry_run=True,
            ),
        )
        assert dry_rec.status == InvocationStatus.EXECUTED
        assert dry_rec.result is not None
        assert dry_rec.result["dry_run"] is True

    def test_r22_capability_denied_and_unknown_tool_and_bad_semver(
        self,
        service: TypedMCPServerToolSchemaContractService,
        token_codec: HMACBearerTokenCodec,
        tenant_a_operator_token: str,
        make_r22_token: Callable[..., str],
    ) -> None:
        principal = token_codec.verify_token(tenant_a_operator_token)
        wrong_cap = make_r22_token(tool_name="notion.page.read", capability="mcp:notion:wrong")
        with pytest.raises(CapabilityDeniedError):
            service.invoke_tool(
                principal,
                ToolInvocationRequest(
                    tool_name="notion.page.read",
                    arguments={"page_id": "p-1"},
                    r22_capability_token=wrong_cap,
                ),
            )

        with pytest.raises(ToolNotFoundError):
            service.invoke_tool(
                principal,
                ToolInvocationRequest(
                    tool_name="notion.nonexistent",
                    arguments={},
                    r22_capability_token=wrong_cap,
                ),
            )

        with pytest.raises(ValidationContractError, match="Incompatible contract_version"):
            service.invoke_tool(
                principal,
                ToolInvocationRequest(
                    tool_name="notion.page.read",
                    arguments={"page_id": "p-1"},
                    r22_capability_token=wrong_cap,
                    contract_version="2.0.0",
                ),
            )

        metrics = service.get_metrics()
        assert metrics.denied_count == 1
        assert metrics.validation_error_count == 1

    def test_hitl_approval_state_machine_and_invalid_transitions(
        self,
        service: TypedMCPServerToolSchemaContractService,
        token_codec: HMACBearerTokenCodec,
        tenant_a_operator_token: str,
        tenant_a_approver_token: str,
        make_r22_token: Callable[..., str],
    ) -> None:
        op = token_codec.verify_token(tenant_a_operator_token)
        approver = token_codec.verify_token(tenant_a_approver_token)

        r22_write = make_r22_token(tool_name="notion.page.update", capability="mcp:notion:write")
        staged, _ = service.invoke_tool(
            op,
            ToolInvocationRequest(
                tool_name="notion.page.update",
                arguments={"page_id": "p-42", "title": "Updated Title", "archived": False},
                r22_capability_token=r22_write,
            ),
        )
        assert staged.status == InvocationStatus.PENDING_APPROVAL
        assert staged.requires_hitl is True
        assert staged.result is None

        with pytest.raises(ForbiddenError):
            service.transition_approval(
                op,
                staged.record_id,
                ApprovalTransitionRequest(action=ApprovalAction.APPROVE),
            )

        executed = service.transition_approval(
            approver,
            staged.record_id,
            ApprovalTransitionRequest(action=ApprovalAction.APPROVE, reason="LGTM"),
        )
        assert executed.status == InvocationStatus.EXECUTED
        assert executed.approved_by == "user-a-approver"
        assert executed.result is not None
        assert executed.result["updated_title"] == "Updated Title"
        assert len(executed.audit_chain) == 3

        with pytest.raises(InvalidStateTransitionError):
            service.transition_approval(
                approver,
                staged.record_id,
                ApprovalTransitionRequest(action=ApprovalAction.REJECT, reason="too late"),
            )

        r22_del = make_r22_token(tool_name="notion.page.delete", capability="mcp:notion:delete")
        staged_del, _ = service.invoke_tool(
            op,
            ToolInvocationRequest(
                tool_name="notion.page.delete",
                arguments={"page_id": "p-99", "permanent": True},
                r22_capability_token=r22_del,
            ),
        )
        rejected = service.transition_approval(
            approver,
            staged_del.record_id,
            ApprovalTransitionRequest(action=ApprovalAction.REJECT, reason="High risk"),
        )
        assert rejected.status == InvocationStatus.REJECTED
        assert rejected.rejection_reason == "High risk"

        with pytest.raises(InvalidStateTransitionError):
            service.transition_approval(
                approver,
                staged_del.record_id,
                ApprovalTransitionRequest(action=ApprovalAction.APPROVE),
            )

    def test_custom_tool_registration_and_handler(
        self,
        service: TypedMCPServerToolSchemaContractService,
        gateway_client: InProcessMCPGatewayClient,
        token_codec: HMACBearerTokenCodec,
        tenant_a_operator_token: str,
        make_r22_token: Callable[..., str],
    ) -> None:
        service.registry.register(
            ToolSchemaDefinition(
                name="notion.comment.create",
                description="Add a comment",
                required_capability="mcp:notion:comment",
                sensitivity=ToolSensitivity.READ_ONLY,
                requires_hitl=False,
                input_schema={
                    "type": "object",
                    "required": ["text"],
                    "additionalProperties": False,
                    "properties": {"text": {"type": "string", "minLength": 1}},
                },
            )
        )
        gateway_client.register_handler(
            "notion.comment.create",
            lambda tenant_id, args, inv_id: {"tenant": tenant_id, "comment": args["text"], "id": inv_id},
        )
        op = token_codec.verify_token(tenant_a_operator_token)
        tok = make_r22_token(tool_name="notion.comment.create", capability="mcp:notion:comment")
        rec, _ = service.invoke_tool(
            op,
            ToolInvocationRequest(
                tool_name="notion.comment.create",
                arguments={"text": "hello"},
                r22_capability_token=tok,
            ),
        )
        assert rec.result is not None
        assert rec.result["comment"] == "hello"

    def test_audit_chain_verification_and_tamper_detection(
        self,
        service: TypedMCPServerToolSchemaContractService,
        state_store: SQLiteFallbackStateStore,
        token_codec: HMACBearerTokenCodec,
        tenant_a_operator_token: str,
        make_r22_token: Callable[..., str],
    ) -> None:
        op = token_codec.verify_token(tenant_a_operator_token)
        tok = make_r22_token(tool_name="notion.page.read", capability="mcp:notion:read")
        rec, _ = service.invoke_tool(
            op,
            ToolInvocationRequest(
                tool_name="notion.page.read",
                arguments={"page_id": "p-audit"},
                r22_capability_token=tok,
            ),
        )
        ok_res = service.verify_audit_chain(op, rec.record_id)
        assert ok_res.valid is True
        assert ok_res.entries_checked == 1
        assert ok_res.head_hash != GENESIS_HASH

        tampered = rec.model_dump(mode="json")
        tampered["audit_chain"][0]["actor"] = "attacker-tampered"
        state_store.overwrite_raw_payload(rec.record_id, json.dumps(tampered))

        bad_res = service.verify_audit_chain(op, rec.record_id)
        assert bad_res.valid is False
        assert bad_res.broken_at_seq == 1
        assert bad_res.reason is not None and "tampering" in bad_res.reason.lower()

        tampered_prev = rec.model_dump(mode="json")
        tampered_prev["audit_chain"][0]["prev_hash"] = "f" * 64
        state_store.overwrite_raw_payload(rec.record_id, json.dumps(tampered_prev))
        prev_res = service.verify_audit_chain(op, rec.record_id)
        assert prev_res.valid is False
        assert prev_res.broken_at_seq == 1

    def test_degraded_fallback_mode(
        self,
        service: TypedMCPServerToolSchemaContractService,
        gateway_client: InProcessMCPGatewayClient,
        token_codec: HMACBearerTokenCodec,
        tenant_a_operator_token: str,
        make_r22_token: Callable[..., str],
    ) -> None:
        gateway_client.available = False
        op = token_codec.verify_token(tenant_a_operator_token)
        tok = make_r22_token(tool_name="notion.page.read", capability="mcp:notion:read")
        rec, _ = service.invoke_tool(
            op,
            ToolInvocationRequest(
                tool_name="notion.page.read",
                arguments={"page_id": "p-down"},
                r22_capability_token=tok,
            ),
        )
        assert rec.status == InvocationStatus.DEGRADED_FALLBACK
        assert rec.degraded is True
        assert rec.degraded_reason == DegradedReason.DOWNSTREAM_UNAVAILABLE
        assert rec.result is not None
        assert rec.result["queued_in_sqlite"] is True
        assert rec.result["sqlite_table"] == PRIMARY_TABLE

        health = service.get_health()
        assert health.status == "degraded"
        assert health.downstream_healthy is False
        assert health.degraded_mode is True
        assert health.metrics.degraded_count == 1


class TestStandaloneASGIAndMultiTenancy:
    def test_asgi_full_lifecycle_idempotency_idor_and_sse(
        self,
        asgi_app: ASGIApp,
        tenant_a_operator_token: str,
        tenant_a_approver_token: str,
        tenant_b_operator_token: str,
        make_r22_token: Callable[..., str],
    ) -> None:
        status_h, _, body_h = run_asgi_request(
            asgi_app,
            method="GET",
            path=f"{ENDPOINT_PATH}/healthz/",
        )
        assert status_h == 200
        health_json = json.loads(body_h.decode("utf-8"))
        assert health_json["feature_id"] == FEATURE_ID
        assert health_json["contract_version"] == CONTRACT_VERSION

        status_unauth, _, _ = run_asgi_request(asgi_app, method="GET", path="/")
        assert status_unauth == 401

        r22_read = make_r22_token(tool_name="notion.page.read", capability="mcp:notion:read")
        headers_a = {
            "Authorization": f"Bearer {tenant_a_operator_token}",
            "Idempotency-Key": "idem-001",
        }
        s1, _, b1 = run_asgi_request(
            asgi_app,
            method="POST",
            path=f"{ENDPOINT_PATH}/",
            headers=headers_a,
            body={
                "tool_name": "notion.page.read",
                "arguments": {"page_id": "pg-100", "include_blocks": True},
                "r22_capability_token": r22_read,
            },
        )
        assert s1 == 201
        rec1 = json.loads(b1.decode("utf-8"))
        record_id = rec1["record_id"]
        assert rec1["sla_met"] is True

        s_replay, _, b_replay = run_asgi_request(
            asgi_app,
            method="POST",
            path="/",
            headers=headers_a,
            body={
                "tool_name": "notion.page.read",
                "arguments": {"page_id": "pg-100", "include_blocks": True},
                "r22_capability_token": r22_read,
            },
        )
        assert s_replay == 200
        assert json.loads(b_replay.decode("utf-8"))["record_id"] == record_id

        s_conflict, _, b_conflict = run_asgi_request(
            asgi_app,
            method="POST",
            path="/",
            headers=headers_a,
            body={
                "tool_name": "notion.page.read",
                "arguments": {"page_id": "pg-DIFFERENT"},
                "r22_capability_token": r22_read,
            },
        )
        assert s_conflict == 409
        assert json.loads(b_conflict.decode("utf-8"))["error_code"] == "IDEMPOTENCY_CONFLICT"

        headers_b = {"Authorization": f"Bearer {tenant_b_operator_token}"}
        s_idor_get, _, _ = run_asgi_request(
            asgi_app,
            method="GET",
            path=f"/{record_id}/",
            headers=headers_b,
        )
        assert s_idor_get == 403

        s_idor_verify, _, _ = run_asgi_request(
            asgi_app,
            method="GET",
            path=f"/{record_id}/verify/",
            headers=headers_b,
        )
        assert s_idor_verify == 403

        s_idor_patch, _, _ = run_asgi_request(
            asgi_app,
            method="PATCH",
            path=f"/{record_id}/",
            headers=headers_b,
            body={"action": "APPROVE"},
        )
        assert s_idor_patch == 403

        s_list_b, _, b_list_b = run_asgi_request(
            asgi_app,
            method="GET",
            path="/",
            headers=headers_b,
        )
        assert s_list_b == 200
        assert json.loads(b_list_b.decode("utf-8"))["count"] == 0

        s_verify_a, _, b_verify_a = run_asgi_request(
            asgi_app,
            method="GET",
            path=f"/{record_id}/verify/",
            headers={"Authorization": f"Bearer {tenant_a_operator_token}"},
        )
        assert s_verify_a == 200
        assert json.loads(b_verify_a.decode("utf-8"))["valid"] is True

        r22_write = make_r22_token(tool_name="notion.page.update", capability="mcp:notion:write")
        s_hitl, _, b_hitl = run_asgi_request(
            asgi_app,
            method="POST",
            path="/",
            headers={"Authorization": f"Bearer {tenant_a_operator_token}"},
            body={
                "tool_name": "notion.page.update",
                "arguments": {"page_id": "pg-200", "title": "New"},
                "r22_capability_token": r22_write,
            },
        )
        assert s_hitl == 202
        hitl_id = json.loads(b_hitl.decode("utf-8"))["record_id"]

        s_approve, _, b_approve = run_asgi_request(
            asgi_app,
            method="PATCH",
            path=f"/{hitl_id}/",
            headers={"Authorization": f"Bearer {tenant_a_approver_token}"},
            body={"action": "APPROVE", "reason": "Approved via ASGI"},
        )
        assert s_approve == 200
        assert json.loads(b_approve.decode("utf-8"))["status"] == "EXECUTED"

        s_sse, h_sse, b_sse = run_asgi_request(
            asgi_app,
            method="GET",
            path="/",
            headers={
                "Authorization": f"Bearer {tenant_a_operator_token}",
                "Accept": "text/event-stream",
            },
        )
        assert s_sse == 200
        assert "text/event-stream" in h_sse["content-type"]
        sse_text = b_sse.decode("utf-8")
        assert f"event: {CLOUDEVENT_TYPE}" in sse_text
        assert record_id in sse_text

        s_bad_json, _, _ = run_asgi_request(
            asgi_app,
            method="POST",
            path="/",
            headers={"Authorization": f"Bearer {tenant_a_operator_token}"},
            body=b"{not-json",
        )
        assert s_bad_json == 400

        s_404, _, _ = run_asgi_request(
            asgi_app,
            method="GET",
            path="/unknown/extra/path",
            headers={"Authorization": f"Bearer {tenant_a_operator_token}"},
        )
        assert s_404 == 404


class TestRendererAndHelpers:
    def test_sse_renderer_and_exception_mapper(self) -> None:
        renderer = ServerSentEventRenderer()
        assert renderer.render(None) == b""
        assert renderer.render(b"raw") == b"raw"
        assert renderer.render("data: ok\n\n") == b"data: ok\n\n"
        assert renderer.render(["a", "b"]) == b"ab"
        assert b"data:" in renderer.render({"k": "v"})

        code, body = map_exception_to_http(RuntimeError("boom"))
        assert code == 500
        assert body["error_code"] == "INTERNAL_SERVER_ERROR"

        code_404, _ = map_exception_to_http(RecordNotFoundError("missing"))
        assert code_404 == 404

        assert canonical_json({"b": 1, "a": 2}) == '{"a":2,"b":1}'
        assert len(sha256_hex("hello")) == 64

        original = get_default_service()
        set_default_service(None)
        recreated = get_default_service()
        assert recreated is not original
        set_default_service(None)


class TestDRFAndSpectacularIntegration:
    def test_drf_viewset_urls_and_spectacular_schema(
        self,
        service: TypedMCPServerToolSchemaContractService,
        tenant_a_operator_token: str,
        tenant_a_approver_token: str,
        make_r22_token: Callable[..., str],
    ) -> None:
        django = pytest.importorskip("django")
        pytest.importorskip("rest_framework")
        from django.conf import settings as django_settings  # noqa: PLC0415

        if not django_settings.configured:
            django_settings.configure(
                DEBUG=True,
                SECRET_KEY="test-r07-f12-django-secret",
                ROOT_URLCONF="api.mcp.urls",
                ALLOWED_HOSTS=["testserver", "localhost"],
                INSTALLED_APPS=[
                    "django.contrib.contenttypes",
                    "django.contrib.auth",
                    "rest_framework",
                ],
                REST_FRAMEWORK={
                    "DEFAULT_SCHEMA_CLASS": "drf_spectacular.openapi.AutoSchema",
                    "UNAUTHENTICATED_USER": None,
                },
                SPECTACULAR_SETTINGS={
                    "TITLE": "R07-F12 Typed MCP Gateway",
                    "VERSION": CONTRACT_VERSION,
                },
            )
            django.setup()

        reloaded_api = importlib.reload(api_module)
        reloaded_urls = importlib.reload(urls_module)
        assert reloaded_api.DRF_AVAILABLE is True
        patterns = reloaded_urls.get_urlpatterns()
        assert len(patterns) == 4

        from rest_framework.test import APIRequestFactory  # noqa: PLC0415

        reloaded_api.set_default_service(service)
        try:
            factory = APIRequestFactory()

            health_view = reloaded_api.TypedMCPServerViewSet.as_view({"get": "healthz"})
            health_req = factory.get("/healthz/")
            health_resp = health_view(health_req)
            assert health_resp.status_code == 200
            assert health_resp.data["feature_id"] == FEATURE_ID

            create_view = reloaded_api.TypedMCPServerViewSet.as_view({"post": "create", "get": "list"})
            r22_write = make_r22_token(tool_name="notion.page.update", capability="mcp:notion:write")
            post_req = factory.post(
                "/",
                data={
                    "tool_name": "notion.page.update",
                    "arguments": {"page_id": "drf-1", "title": "DRF Title"},
                    "r22_capability_token": r22_write,
                },
                format="json",
                HTTP_AUTHORIZATION=f"Bearer {tenant_a_operator_token}",
            )
            post_resp = create_view(post_req)
            assert post_resp.status_code == 202
            rec_id = post_resp.data["record_id"]

            detail_view = reloaded_api.TypedMCPServerViewSet.as_view({"get": "retrieve", "patch": "partial_update"})
            patch_req = factory.patch(
                f"/{rec_id}/",
                data={"action": "APPROVE", "reason": "DRF approved"},
                format="json",
                HTTP_AUTHORIZATION=f"Bearer {tenant_a_approver_token}",
            )
            patch_resp = detail_view(patch_req, pk=rec_id)
            assert patch_resp.status_code == 200
            assert patch_resp.data["status"] == "EXECUTED"

            verify_view = reloaded_api.TypedMCPServerViewSet.as_view({"get": "verify"})
            verify_req = factory.get(
                f"/{rec_id}/verify/",
                HTTP_AUTHORIZATION=f"Bearer {tenant_a_operator_token}",
            )
            verify_resp = verify_view(verify_req, pk=rec_id)
            assert verify_resp.status_code == 200
            assert verify_resp.data["valid"] is True

            list_req = factory.get("/", HTTP_AUTHORIZATION=f"Bearer {tenant_a_operator_token}")
            list_resp = create_view(list_req)
            assert list_resp.status_code == 200
            assert list_resp.data["count"] >= 1

            sse_req = factory.get(
                "/?stream=1",
                HTTP_AUTHORIZATION=f"Bearer {tenant_a_operator_token}",
                HTTP_ACCEPT="text/event-stream",
            )
            sse_resp = create_view(sse_req)
            assert sse_resp.status_code == 200

            if reloaded_api.SPECTACULAR_AVAILABLE:
                from drf_spectacular.generators import SchemaGenerator  # noqa: PLC0415

                generator = SchemaGenerator(patterns=patterns)
                schema = generator.get_schema(request=None, public=True)
                assert schema is not None
                assert "paths" in schema
                assert "/healthz/" in schema["paths"]
        finally:
            reloaded_api.set_default_service(None)
