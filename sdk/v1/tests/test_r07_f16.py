"""Comprehensive test suite for R07-F16 Frozen v1.0 OpenAPI/gRPC & Typed Client SDKs."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest

from ..api import (
    DRF_AVAILABLE,
    SPECTACULAR_AVAILABLE,
    ASGIApp,
    FrozenSDKViewSet,
    ServerSentEventRenderer,
    map_exception_to_http,
)
from ..auth import (
    ForbiddenError,
    HMACTokenSigner,
    LocalRBACPolicy,
    Permission,
    Principal,
    Role,
    TenantIsolationError,
    UnauthenticatedError,
)
from ..contracts import (
    CANONICAL_OWNER,
    CLOUDEVENT_TYPE,
    CONTRACT_NAMESPACE,
    CONTRACT_VERSION,
    ENDPOINT_PATH,
    FEATURE_ID,
    GATEWAY_AUTH_SLA_MS,
    PRIMARY_TABLE,
    SemVer,
    get_contract_metadata,
    is_semver_compatible,
)
from ..frozen_v1_0_openapi_grpc_typed_client_sdks_adapter import (
    FROZEN_V1_0_GRPC_DIGEST,
    FROZEN_V1_0_OPENAPI_DIGEST,
    GatewayRegistryAdapter,
    SQLiteFallbackStateStore,
)
from ..frozen_v1_0_openapi_grpc_typed_client_sdks_schema import (
    FrozenSchemaMutationError,
    GatewayValidationRequest,
    GrantRevokedError,
    GrantStatus,
    IdempotencyConflictError,
    MintAPIKeyGrantRequest,
    NotFoundDomainError,
    ProtocolKind,
    RevokeAPIKeyGrantRequest,
    RotateAPIKeyGrantRequest,
    SDKLanguage,
    StoreMode,
    canonical_json,
    canonical_sha256,
)
from ..frozen_v1_0_openapi_grpc_typed_client_sdks_service import FrozenSDKService
from ..urls import get_urlpatterns
from .conftest import invoke_asgi


class _FailingRemoteBackend:
    """Stub remote backend that simulates gateway/registry outages."""

    def get_frozen_openapi_spec(self) -> Any:
        raise ConnectionError("Remote schema registry unreachable")

    def get_frozen_grpc_descriptor(self) -> Any:
        raise TimeoutError("Remote gRPC descriptor registry timed out")

    def save_grant(self, grant: Any) -> None:
        raise ConnectionError("Remote gateway store unavailable")

    def get_grant(self, record_id: str) -> Any:
        raise OSError("Remote store read failure")

    def get_grant_by_key_hash(self, key_hash: str) -> Any:
        raise RuntimeError("Remote key index down")

    def list_grants(self, tenant_id: str) -> Any:
        raise ConnectionError("Remote list failure")

    def update_grant(self, grant: Any) -> None:
        raise ConnectionError("Remote update failure")

    def get_idempotency(self, tenant_id: str, idempotency_key: str) -> Any:
        raise TimeoutError("Remote idempotency cache down")

    def save_idempotency(self, *args: Any, **kwargs: Any) -> None:
        raise ConnectionError("Remote idempotency write failed")

    def append_audit(self, *args: Any, **kwargs: Any) -> None:
        raise ConnectionError("Remote audit sink unavailable")


def test_contract_metadata_and_semver_compatibility() -> None:
    meta = get_contract_metadata()
    as_dict = meta.to_dict()
    assert meta.feature_id == FEATURE_ID == "R07-F16"
    assert meta.canonical_owner == CANONICAL_OWNER == "R07"
    assert meta.contract_namespace == CONTRACT_NAMESPACE == "internal.core.v1"
    assert meta.primary_table == PRIMARY_TABLE == "open_notion_api_key_grants_f16"
    assert meta.cloudevent_type == CLOUDEVENT_TYPE
    assert as_dict["endpoint_path"] == ENDPOINT_PATH

    assert str(SemVer.parse("v1.0.0")) == "1.0.0"
    assert is_semver_compatible("1.0.0", "1.0.0") is True
    assert is_semver_compatible("1.0.0", "1.2.3") is True
    assert is_semver_compatible("1.3.0", "1.2.3") is False
    assert is_semver_compatible("2.0.0", "1.0.0") is False
    assert is_semver_compatible("0.1.0", "0.1.2") is True
    assert is_semver_compatible("0.2.0", "0.1.2") is False
    with pytest.raises(ValueError, match="Invalid semantic version"):
        SemVer.parse("1.0")


def test_hmac_token_signer_and_rbac_policy(
    signer: HMACTokenSigner,
    admin_principal: Principal,
    viewer_principal: Principal,
) -> None:
    token = signer.sign(admin_principal, ttl_seconds=120, now=1_700_000_000)
    verified = signer.verify(token, now=1_700_000_050)
    assert verified.subject == admin_principal.subject
    assert verified.tenant_id == admin_principal.tenant_id
    assert verified.roles == (Role.ADMIN,)

    header_verified = signer.authenticate_authorization_header(f"Bearer {token}", now=1_700_000_050)
    assert header_verified.subject == admin_principal.subject

    with pytest.raises(UnauthenticatedError):
        signer.verify(token, now=1_700_000_500)
    with pytest.raises(UnauthenticatedError):
        signer.verify(token + "tampered", now=1_700_000_050)
    with pytest.raises(UnauthenticatedError):
        signer.verify("not-a-jwt")
    with pytest.raises(UnauthenticatedError):
        signer.authenticate_authorization_header(None)
    with pytest.raises(UnauthenticatedError):
        signer.authenticate_authorization_header("Basic abc123")
    with pytest.raises(ValueError, match="at least 16"):
        HMACTokenSigner("short")

    rbac = LocalRBACPolicy()
    rbac.require_permission(admin_principal, Permission.GRANTS_WRITE)
    rbac.enforce_tenant_isolation(admin_principal, "tenant-alpha")
    with pytest.raises(ForbiddenError):
        rbac.require_permission(viewer_principal, Permission.GRANTS_WRITE)
    with pytest.raises(TenantIsolationError):
        rbac.enforce_tenant_isolation(admin_principal, "tenant-beta")


def test_frozen_schema_digest_immutability_and_sdk_manifest(
    service: FrozenSDKService,
    admin_principal: Principal,
) -> None:
    schemas = service.get_frozen_schemas(admin_principal)
    openapi = schemas[ProtocolKind.OPENAPI_3_1.value]
    grpc = schemas[ProtocolKind.GRPC_PROTO3.value]
    assert openapi.frozen is True
    assert grpc.frozen is True
    assert openapi.sha256_digest == FROZEN_V1_0_OPENAPI_DIGEST
    assert grpc.sha256_digest == FROZEN_V1_0_GRPC_DIGEST

    ok_oa = service.verify_frozen_schema_immutability(
        admin_principal,
        protocol=ProtocolKind.OPENAPI_3_1,
        expected_digest=FROZEN_V1_0_OPENAPI_DIGEST,
    )
    ok_grpc = service.verify_frozen_schema_immutability(
        admin_principal,
        protocol=ProtocolKind.GRPC_PROTO3,
        expected_digest=FROZEN_V1_0_GRPC_DIGEST,
    )
    assert ok_oa["valid"] is True
    assert ok_grpc["valid"] is True

    with pytest.raises(FrozenSchemaMutationError) as exc_info:
        service.verify_frozen_schema_immutability(
            admin_principal,
            protocol=ProtocolKind.OPENAPI_3_1,
            expected_digest="0" * 64,
        )
    assert exc_info.value.status_code == 409

    manifest_a = service.generate_sdk_manifest(
        admin_principal,
        languages=[SDKLanguage.PYTHON, SDKLanguage.TYPESCRIPT, SDKLanguage.GO],
    )
    manifest_b = service.generate_sdk_manifest(
        admin_principal,
        languages=[SDKLanguage.PYTHON, SDKLanguage.TYPESCRIPT, SDKLanguage.GO],
    )
    assert manifest_a.lockfile_sha256 == manifest_b.lockfile_sha256
    assert len(manifest_a.artifacts) == 3
    assert {a.language for a in manifest_a.artifacts} == {
        SDKLanguage.PYTHON,
        SDKLanguage.TYPESCRIPT,
        SDKLanguage.GO,
    }
    assert canonical_sha256({"b": 1, "a": 2}) == canonical_sha256({"a": 2, "b": 1})
    assert canonical_json({"b": 1, "a": 2}) == '{"a":2,"b":1}'


def test_grant_lifecycle_scope_checks_and_sla(
    service: FrozenSDKService,
    admin_principal: Principal,
) -> None:
    mint_res = service.mint_grant(
        admin_principal,
        MintAPIKeyGrantRequest(
            name="prod-sdk-client",
            scopes=["pages:read", "databases:read"],
            sdk_languages=[SDKLanguage.PYTHON, SDKLanguage.TYPESCRIPT],
        ),
    )
    assert mint_res.plaintext_api_key is not None
    assert mint_res.grant.status == GrantStatus.ACTIVE
    assert mint_res.cloudevent.type == CLOUDEVENT_TYPE
    old_key = mint_res.plaintext_api_key
    record_id = mint_res.grant.record_id

    for _ in range(10):
        val = service.validate_gateway_request(
            admin_principal,
            GatewayValidationRequest(
                api_key=old_key,
                required_scope="pages:read",
                method="GET",
                path="/v1/pages",
                schema_digest=FROZEN_V1_0_OPENAPI_DIGEST,
            ),
        )
        assert val.allowed is True
        assert val.schema_valid is True
        assert val.matched_scope == "pages:read"
        assert val.within_sla is True
        assert val.latency_ms < GATEWAY_AUTH_SLA_MS

    denied_scope = service.validate_gateway_request(
        admin_principal,
        GatewayValidationRequest(
            api_key=old_key,
            required_scope="pages:write",
            method="POST",
            path="/v1/pages",
        ),
    )
    assert denied_scope.allowed is False
    assert denied_scope.reason == "insufficient_scope"

    denied_schema = service.validate_gateway_request(
        admin_principal,
        GatewayValidationRequest(
            api_key=old_key,
            required_scope="pages:read",
            method="GET",
            path="/v2/nonexistent",
        ),
    )
    assert denied_schema.allowed is False
    assert denied_schema.schema_valid is False
    assert denied_schema.reason == "frozen_schema_validation_failed"

    rot_res = service.rotate_grant(
        admin_principal,
        record_id,
        RotateAPIKeyGrantRequest(ttl_days=60, reason="quarterly_rotation"),
    )
    assert rot_res.plaintext_api_key is not None
    assert rot_res.grant.version == 2
    new_key = rot_res.plaintext_api_key

    old_check = service.validate_gateway_request(
        admin_principal,
        GatewayValidationRequest(api_key=old_key, required_scope="pages:read"),
    )
    assert old_check.allowed is False
    assert old_check.reason == "unknown_api_key"

    new_check = service.validate_gateway_request(
        admin_principal,
        GatewayValidationRequest(api_key=new_key, required_scope="pages:read"),
    )
    assert new_check.allowed is True

    rev_res = service.revoke_grant(
        admin_principal,
        record_id,
        RevokeAPIKeyGrantRequest(reason="compromised_key"),
    )
    assert rev_res.grant.status == GrantStatus.REVOKED
    assert rev_res.grant.revocation_reason == "compromised_key"

    revoked_check = service.validate_gateway_request(
        admin_principal,
        GatewayValidationRequest(api_key=new_key, required_scope="pages:read"),
    )
    assert revoked_check.allowed is False
    assert revoked_check.reason == "grant_status_revoked"

    with pytest.raises(GrantRevokedError):
        service.rotate_grant(admin_principal, record_id, RotateAPIKeyGrantRequest())


def test_idempotency_replay_and_409_conflict(
    service: FrozenSDKService,
    admin_principal: Principal,
) -> None:
    req = MintAPIKeyGrantRequest(name="idem-client", scopes=["pages:read"])
    first = service.mint_grant(admin_principal, req, idempotency_key="idem-key-001")
    replay = service.mint_grant(admin_principal, req, idempotency_key="idem-key-001")
    assert first.idempotent_replay is False
    assert replay.idempotent_replay is True
    assert replay.grant.record_id == first.grant.record_id
    assert len(service.list_grants(admin_principal)) == 1

    conflicting_req = MintAPIKeyGrantRequest(name="idem-client-different", scopes=["pages:read"])
    with pytest.raises(IdempotencyConflictError) as exc_info:
        service.mint_grant(admin_principal, conflicting_req, idempotency_key="idem-key-001")
    assert exc_info.value.status_code == 409

    rot_req = RotateAPIKeyGrantRequest(ttl_days=30, reason="rot-1")
    rot_1 = service.rotate_grant(admin_principal, first.grant.record_id, rot_req, idempotency_key="rot-key-1")
    rot_2 = service.rotate_grant(admin_principal, first.grant.record_id, rot_req, idempotency_key="rot-key-1")
    assert rot_1.idempotent_replay is False
    assert rot_2.idempotent_replay is True
    assert rot_2.grant.version == rot_1.grant.version
    with pytest.raises(IdempotencyConflictError):
        service.rotate_grant(
            admin_principal,
            first.grant.record_id,
            RotateAPIKeyGrantRequest(ttl_days=45, reason="different"),
            idempotency_key="rot-key-1",
        )


def test_tenant_isolation_idor_403(
    service: FrozenSDKService,
    admin_principal: Principal,
    other_tenant_principal: Principal,
) -> None:
    mint_res = service.mint_grant(
        admin_principal,
        MintAPIKeyGrantRequest(name="alpha-secret", scopes=["*"]),
    )
    record_id = mint_res.grant.record_id
    assert mint_res.plaintext_api_key is not None

    with pytest.raises(TenantIsolationError) as get_err:
        service.get_grant(other_tenant_principal, record_id)
    assert get_err.value.status_code == 403

    with pytest.raises(TenantIsolationError):
        service.rotate_grant(other_tenant_principal, record_id, RotateAPIKeyGrantRequest())

    with pytest.raises(TenantIsolationError):
        service.revoke_grant(other_tenant_principal, record_id, RevokeAPIKeyGrantRequest())

    with pytest.raises(TenantIsolationError):
        service.verify_audit_trail(other_tenant_principal, record_id)

    with pytest.raises(TenantIsolationError):
        service.validate_gateway_request(
            other_tenant_principal,
            GatewayValidationRequest(api_key=mint_res.plaintext_api_key, required_scope="pages:read"),
        )

    assert service.list_grants(other_tenant_principal) == []
    with pytest.raises(NotFoundDomainError):
        service.get_grant(admin_principal, "grant_missing")


def test_audit_chain_integrity_and_tamper_detection(
    service: FrozenSDKService,
    store: SQLiteFallbackStateStore,
    admin_principal: Principal,
    auditor_principal: Principal,
) -> None:
    mint_res = service.mint_grant(admin_principal, MintAPIKeyGrantRequest(name="audited", scopes=["pages:read"]))
    record_id = mint_res.grant.record_id
    service.rotate_grant(admin_principal, record_id, RotateAPIKeyGrantRequest(reason="rot-audit"))
    service.revoke_grant(admin_principal, record_id, RevokeAPIKeyGrantRequest(reason="rev-audit"))

    clean = service.verify_audit_trail(auditor_principal, record_id)
    assert clean.valid is True
    assert clean.entries_checked == 3
    assert clean.head_hash is not None
    assert clean.broken_at_sequence is None

    rows = store.list_audit(admin_principal.tenant_id, record_id=record_id)
    target_seq = rows[1].sequence_id
    store.connection.execute(
        "UPDATE open_notion_audit_chain_f16 SET action = 'tampered.action' WHERE sequence_id = ?",
        (target_seq,),
    )
    store.connection.commit()

    tampered = service.verify_audit_trail(auditor_principal, record_id)
    assert tampered.valid is False
    assert tampered.broken_at_sequence == target_seq
    assert tampered.reason == "entry_hash_tampered"


def test_degraded_fallback_mode_and_otel_metrics(admin_principal: Principal) -> None:
    fallback_store = SQLiteFallbackStateStore(":memory:")
    adapter = GatewayRegistryAdapter(
        fallback_store=fallback_store,
        remote_backend=_FailingRemoteBackend(),
    )
    svc = FrozenSDKService(adapter=adapter)

    res = svc.mint_grant(admin_principal, MintAPIKeyGrantRequest(name="degraded-grant", scopes=["pages:read"]))
    assert res.degraded_mode is True
    assert adapter.degraded_mode is True
    assert adapter.store_mode == StoreMode.DEGRADED_SQLITE
    assert res.grant.openapi_digest == FROZEN_V1_0_OPENAPI_DIGEST

    health = svc.health_check()
    assert health.status == "degraded"
    assert health.degraded_mode is True
    assert health.store_mode == StoreMode.DEGRADED_SQLITE
    assert health.grants_count == 1

    snapshot = svc.metrics_snapshot(admin_principal)
    assert snapshot["resource"]["feature.id"] == FEATURE_ID
    assert snapshot["counters"]["degraded_fallbacks_total"] >= 1
    assert snapshot["counters"]["grants_minted_total"] == 1
    fallback_store.close()


def test_sse_streaming_and_standalone_asgi_end_to_end(
    asgi_app: ASGIApp,
    admin_token: str,
    other_tenant_token: str,
) -> None:
    status_h, headers_h, body_h = invoke_asgi(asgi_app, "GET", f"{ENDPOINT_PATH}/healthz")
    assert status_h == 200
    assert headers_h["x-feature-id"] == FEATURE_ID
    assert headers_h["x-contract-version"] == CONTRACT_VERSION
    assert json.loads(body_h)["status"] == "ok"

    status_401, _, _ = invoke_asgi(asgi_app, "GET", ENDPOINT_PATH)
    assert status_401 == 401

    auth_headers = {"Authorization": f"Bearer {admin_token}"}
    other_headers = {"Authorization": f"Bearer {other_tenant_token}"}

    mint_payload = {"name": "asgi-client", "scopes": ["pages:read", "grants:read"]}
    status_c, _, body_c = invoke_asgi(
        asgi_app,
        "POST",
        ENDPOINT_PATH,
        headers={**auth_headers, "Idempotency-Key": "asgi-idem-1"},
        body=mint_payload,
    )
    assert status_c == 201
    minted = json.loads(body_c)
    record_id = minted["grant"]["record_id"]
    api_key = minted["plaintext_api_key"]

    status_rep, _, body_rep = invoke_asgi(
        asgi_app,
        "POST",
        ENDPOINT_PATH,
        headers={**auth_headers, "Idempotency-Key": "asgi-idem-1"},
        body=mint_payload,
    )
    assert status_rep == 200
    assert json.loads(body_rep)["idempotent_replay"] is True

    status_409, _, _ = invoke_asgi(
        asgi_app,
        "POST",
        ENDPOINT_PATH,
        headers={**auth_headers, "Idempotency-Key": "asgi-idem-1"},
        body={"name": "different-name", "scopes": ["pages:read"]},
    )
    assert status_409 == 409

    status_403, _, _ = invoke_asgi(asgi_app, "GET", f"{ENDPOINT_PATH}/{record_id}", headers=other_headers)
    assert status_403 == 403

    status_val, _, body_val = invoke_asgi(
        asgi_app,
        "POST",
        f"{ENDPOINT_PATH}/validate",
        headers=auth_headers,
        body={"api_key": api_key, "required_scope": "pages:read", "method": "GET", "path": "/v1/pages"},
    )
    assert status_val == 200
    val_json = json.loads(body_val)
    assert val_json["allowed"] is True
    assert val_json["within_sla"] is True

    status_s, _, body_s = invoke_asgi(asgi_app, "GET", ENDPOINT_PATH, headers=auth_headers, query_string="view=schemas")
    assert status_s == 200
    assert ProtocolKind.OPENAPI_3_1.value in json.loads(body_s)

    status_m, _, body_m = invoke_asgi(asgi_app, "GET", ENDPOINT_PATH, headers=auth_headers, query_string="view=metrics")
    assert status_m == 200
    assert "counters" in json.loads(body_m)

    status_rot, _, body_rot = invoke_asgi(
        asgi_app,
        "PATCH",
        f"{ENDPOINT_PATH}/{record_id}",
        headers=auth_headers,
        body={"ttl_days": 45, "reason": "asgi-rotate"},
    )
    assert status_rot == 200
    assert json.loads(body_rot)["grant"]["version"] == 2

    status_ver, _, body_ver = invoke_asgi(
        asgi_app,
        "GET",
        f"{ENDPOINT_PATH}/{record_id}/verify",
        headers=auth_headers,
    )
    assert status_ver == 200
    assert json.loads(body_ver)["valid"] is True

    status_sse, headers_sse, body_sse = invoke_asgi(
        asgi_app,
        "GET",
        ENDPOINT_PATH,
        headers=auth_headers,
        query_string="stream=sse",
    )
    assert status_sse == 200
    assert "text/event-stream" in headers_sse["content-type"]
    sse_text = body_sse.decode("utf-8")
    assert f"event: {CLOUDEVENT_TYPE}" in sse_text
    assert record_id in sse_text

    status_del, _, body_del = invoke_asgi(
        asgi_app,
        "DELETE",
        f"{ENDPOINT_PATH}/{record_id}",
        headers=auth_headers,
        body={"reason": "asgi-revoke"},
    )
    assert status_del == 200
    assert json.loads(body_del)["grant"]["status"] == GrantStatus.REVOKED.value

    status_bad_json, _, _ = invoke_asgi(
        asgi_app,
        "POST",
        ENDPOINT_PATH,
        headers=auth_headers,
        body=b"{not-json",
    )
    assert status_bad_json == 400
    status_404, _, _ = invoke_asgi(asgi_app, "GET", "/unknown/route")
    assert status_404 == 404
    status_405, _, _ = invoke_asgi(asgi_app, "PUT", ENDPOINT_PATH, headers=auth_headers)
    assert status_405 == 405


def test_drf_viewset_renderer_urls_and_error_mapping(
    service: FrozenSDKService,
    signer: HMACTokenSigner,
    admin_token: str,
) -> None:
    renderer = ServerSentEventRenderer()
    assert renderer.media_type == "text/event-stream"
    assert renderer.render("id: 1\n\n") == b"id: 1\n\n"
    assert renderer.render(b"raw") == b"raw"
    assert renderer.render({"ok": True}).startswith(b"data: ")
    assert renderer.render(None) == b""

    code_500, payload_500 = map_exception_to_http(RuntimeError("boom"))
    assert code_500 == 500
    assert payload_500["error"]["code"] == "INTERNAL_ERROR"

    viewset = FrozenSDKViewSet(service=service, signer=signer)
    auth_req = SimpleNamespace(
        headers={"Authorization": f"Bearer {admin_token}", "Idempotency-Key": "vs-idem-1"},
        query_params={},
        data={"name": "viewset-client", "scopes": ["pages:read"]},
    )
    create_resp = viewset.create(auth_req)
    assert create_resp.status_code == 201
    record_id = create_resp.data["grant"]["record_id"]

    list_resp = viewset.list(SimpleNamespace(headers={"Authorization": f"Bearer {admin_token}"}, query_params={}))
    assert list_resp.status_code == 200
    assert list_resp.data["count"] == 1

    ret_resp = viewset.retrieve(
        SimpleNamespace(headers={"Authorization": f"Bearer {admin_token}"}),
        record_id=record_id,
    )
    assert ret_resp.status_code == 200

    ver_resp = viewset.verify(
        SimpleNamespace(headers={"Authorization": f"Bearer {admin_token}"}),
        record_id=record_id,
    )
    assert ver_resp.status_code == 200
    assert ver_resp.data["valid"] is True

    sse_resp = viewset.list(
        SimpleNamespace(headers={"Authorization": f"Bearer {admin_token}"}, query_params={"stream": "sse"})
    )
    assert sse_resp.status_code == 200

    health_resp = viewset.healthz(SimpleNamespace())
    assert health_resp.status_code == 200
    assert health_resp.data["feature_id"] == FEATURE_ID

    patterns = get_urlpatterns(FrozenSDKViewSet)
    if DRF_AVAILABLE:
        assert len(patterns) == 4
    else:
        assert isinstance(patterns, list)

    assert isinstance(SPECTACULAR_AVAILABLE, bool)
