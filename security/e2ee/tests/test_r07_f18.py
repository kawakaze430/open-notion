from __future__ import annotations

import json
import base64
import asyncio
import secrets
import sqlite3
import importlib
from pathlib import Path
from typing import Any

import pytest

from ..api import ASGIApp, ServerSentEventRenderer, create_standalone_asgi_app
from ..auth import HmacBearerAuthenticator
from ..contracts import (
    API_ENDPOINT,
    AUDIT_LEDGER_TABLE,
    CLOUDEVENT_TYPE,
    CONTRACT_ID,
    FEATURE_ID,
    REBAC_CACHED_P99_SLA_MS,
    AuthenticationError,
    BackendHealthState,
    CipherAlgorithm,
    IdempotencyConflictError,
    KeyWrapAlgorithm,
    RebacCheckRequest,
    RebacDecision,
    RebacPermission,
    RebacPermissionDeniedError,
    RebacUnavailableFailClosedError,
    TenantIsolationError,
    VaultEntryStatus,
    ZeroKnowledgeViolationError,
)
from ..r08_zero_knowledge_e2ee_sensitive_vault_mode_adapter import SQLiteFallbackStateStore, ZanzibarRebacThinAdapter
from ..r08_zero_knowledge_e2ee_sensitive_vault_mode_schema import (
    RebacRelationshipTuple,
    VaultRotateKeyRequest,
    VaultSealRequest,
)
from ..r08_zero_knowledge_e2ee_sensitive_vault_mode_service import ZeroKnowledgeVaultService
from .conftest import build_valid_seal_payload


def _asgi_request(
    app: ASGIApp,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: dict[str, Any] | bytes | None = None,
    query_string: str = "",
) -> tuple[int, dict[str, str], bytes]:
    raw_body = b""
    if isinstance(body, dict):
        raw_body = json.dumps(body).encode("utf-8")
    elif isinstance(body, bytes):
        raw_body = body

    encoded_headers = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in (headers or {}).items()]
    scope: dict[str, Any] = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "path": path,
        "query_string": query_string.encode("utf-8"),
        "headers": encoded_headers,
    }
    sent = False
    response_status = 500
    response_headers: dict[str, str] = {}
    response_chunks: list[bytes] = []

    async def receive() -> dict[str, Any]:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": raw_body, "more_body": False}
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: dict[str, Any]) -> None:
        nonlocal response_status
        if message["type"] == "http.response.start":
            response_status = int(message["status"])
            for k, v in message.get("headers", []):
                response_headers[k.decode("latin-1").lower()] = v.decode("latin-1")
        elif message["type"] == "http.response.body":
            chunk = message.get("body", b"")
            if isinstance(chunk, bytes):
                response_chunks.append(chunk)

    async def _invoke() -> None:
        await app(scope, receive, send)

    asyncio.run(_invoke())
    return response_status, response_headers, b"".join(response_chunks)


def test_contract_constants_match_specification() -> None:
    assert FEATURE_ID == "R07-F18"
    assert CONTRACT_ID == "contracts.auth.rebac.grpc.v1"
    assert API_ENDPOINT == "/api/v2/open_notion/r08-zero-knowledge-e2ee-sensitive-vault-mode"
    assert CLOUDEVENT_TYPE == "com.strataiq.r07.r08_zero_knowledge_e2ee_sensitive_vault_mode.v1"
    assert AUDIT_LEDGER_TABLE == "open_notion_security_audit_ledger_f18"
    assert REBAC_CACHED_P99_SLA_MS == 6.0


def test_hmac_bearer_authentication_validation(authenticator: HmacBearerAuthenticator) -> None:
    token = authenticator.issue_token(
        subject_id="user:alice",
        tenant_id="tenant-alpha",
        roles=("vault_writer",),
        scopes=("vault:audit",),
    )
    principal = authenticator.verify_token(f"Bearer {token}")
    assert principal.subject_id == "user:alice"
    assert principal.tenant_id == "tenant-alpha"
    assert authenticator.has_rbac_permission(principal, RebacPermission.VAULT_WRITE)
    assert authenticator.has_rbac_permission(principal, RebacPermission.VAULT_AUDIT)

    # Tampered signature fails
    tampered = f"{token[:-4]}AAAA"
    with pytest.raises(AuthenticationError):
        authenticator.verify_token(tampered)

    # Expired token fails
    expired = authenticator.issue_token(subject_id="user:alice", tenant_id="tenant-alpha", ttl_seconds=-30)
    with pytest.raises(AuthenticationError):
        authenticator.verify_token(expired)

    # Wrong issuer fails
    other_auth = HmacBearerAuthenticator(secret_key="test-r07-f18-hmac-signing-secret", issuer="untrusted")
    wrong_iss_token = other_auth.issue_token(subject_id="user:alice", tenant_id="tenant-alpha")
    with pytest.raises(AuthenticationError):
        authenticator.verify_token(wrong_iss_token)

    # Missing Authorization header fails
    with pytest.raises(AuthenticationError):
        authenticator.authenticate_headers({})


def test_zero_knowledge_rejects_plaintext_fields_and_payloads() -> None:
    # 1. Reject forbidden plaintext keys
    bad_payload = build_valid_seal_payload()
    bad_payload["plaintext"] = "super-secret-api-key"
    with pytest.raises(ZeroKnowledgeViolationError):
        VaultSealRequest.model_validate(bad_payload)

    # 2. Reject nested forbidden key in wrapped_dek
    bad_nested = build_valid_seal_payload()
    bad_nested["wrapped_dek"]["raw_dek"] = "unencrypted-dek"
    with pytest.raises(ZeroKnowledgeViolationError):
        VaultSealRequest.model_validate(bad_nested)

    # 3. Reject server_key_custody=True or client_side_encrypted=False
    bad_custody = build_valid_seal_payload()
    bad_custody["server_key_custody"] = True
    with pytest.raises(ZeroKnowledgeViolationError):
        VaultSealRequest.model_validate(bad_custody)

    bad_cse = build_valid_seal_payload()
    bad_cse["client_side_encrypted"] = False
    with pytest.raises(ZeroKnowledgeViolationError):
        VaultSealRequest.model_validate(bad_cse)

    # 4. Reject base64-encoded ASCII plaintext disguised as ciphertext
    plaintext_b64 = base64.b64encode(b'{"password": "my super secret plaintext value"}').decode("ascii")
    bad_ct = build_valid_seal_payload()
    bad_ct["ciphertext_b64"] = plaintext_b64
    bad_ct["ciphertext_sha256"] = None
    with pytest.raises(ZeroKnowledgeViolationError):
        VaultSealRequest.model_validate(bad_ct)

    # 5. Reject PEM private key disguised as wrapped_dek
    pem_b64 = base64.b64encode(b"-----BEGIN PRIVATE KEY-----MIIEvQIBADANBgkqhkiG9w0B").decode("ascii")
    bad_dek = build_valid_seal_payload()
    bad_dek["wrapped_dek"]["wrapped_dek_b64"] = pem_b64
    with pytest.raises(ZeroKnowledgeViolationError):
        VaultSealRequest.model_validate(bad_dek)

    # 6. Reject wrong IV length for XChaCha20-Poly1305 (requires 24 bytes, not 12)
    bad_iv = build_valid_seal_payload(cipher_algorithm=CipherAlgorithm.XCHACHA20_POLY1305)
    bad_iv["iv_nonce_b64"] = base64.b64encode(secrets.token_bytes(12)).decode("ascii")
    with pytest.raises(ZeroKnowledgeViolationError):
        VaultSealRequest.model_validate(bad_iv)

    # 7. Reject mismatched ciphertext_sha256
    bad_digest = build_valid_seal_payload()
    bad_digest["ciphertext_sha256"] = "a" * 64
    with pytest.raises(ZeroKnowledgeViolationError):
        VaultSealRequest.model_validate(bad_digest)

    # 8. Valid XChaCha20-Poly1305 passes
    valid_xchacha = VaultSealRequest.model_validate(
        build_valid_seal_payload(cipher_algorithm=CipherAlgorithm.XCHACHA20_POLY1305)
    )
    assert valid_xchacha.client_side_encrypted is True
    assert valid_xchacha.server_key_custody is False


def test_zanzibar_rebac_graph_and_sub_6ms_p99_cached_sla(rebac_adapter: ZanzibarRebacThinAdapter) -> None:
    # Direct owner permission (cache miss first, then cached hits)
    req = RebacCheckRequest(
        tenant_id="tenant-alpha",
        subject_id="user:alice",
        object_type="e2ee_vault",
        object_id="vault-prod-01",
        permission=RebacPermission.VAULT_WRITE,
    )
    first = rebac_adapter.check_permission(req)
    assert first.allowed is True
    assert first.decision == RebacDecision.ALLOW
    assert first.cached is False
    assert first.contract_id == CONTRACT_ID

    # Group indirection (carol -> group:secops#member -> vault-prod-01#editor)
    group_req = RebacCheckRequest(
        tenant_id="tenant-alpha",
        subject_id="user:carol",
        object_type="e2ee_vault",
        object_id="vault-prod-01",
        permission=RebacPermission.VAULT_WRITE,
    )
    group_res = rebac_adapter.check_permission(group_req)
    assert group_res.allowed is True
    assert "group:group:secops:editor" in group_res.reason

    # 250 cached ReBAC lookups to verify <6ms P99 SLA
    for _ in range(250):
        cached_res = rebac_adapter.check_permission(req)
        assert cached_res.allowed is True
        assert cached_res.cached is True

    p50_ms, p99_ms = rebac_adapter.get_cached_latency_percentiles()
    assert p50_ms >= 0.0
    assert p99_ms < REBAC_CACHED_P99_SLA_MS

    # Tuple revocation invalidates cache immediately
    rebac_adapter.delete_tuple(
        RebacRelationshipTuple(
            tenant_id="tenant-alpha",
            subject_id="user:carol",
            relation="member",
            object_type="group",
            object_id="secops",
        )
    )
    revoked_res = rebac_adapter.check_permission(group_req)
    assert revoked_res.allowed is False
    assert revoked_res.cached is False


def test_idempotency_replay_and_409_conflict(
    vault_service: ZeroKnowledgeVaultService,
    alpha_admin_token: str,
) -> None:
    principal = vault_service.authenticator.verify_token(alpha_admin_token)
    payload_1 = build_valid_seal_payload()
    req_1 = VaultSealRequest.model_validate(payload_1)

    first_record, first_event = vault_service.seal_vault_entry(principal, req_1, idempotency_key="idem-001")
    assert first_record.replayed is False
    assert first_record.zero_knowledge_verified is True
    assert first_record.server_key_custody is False
    assert first_event.type == CLOUDEVENT_TYPE

    # Exact replay returns cached record with replayed=True
    replay_record, _ = vault_service.seal_vault_entry(principal, req_1, idempotency_key="idem-001")
    assert replay_record.replayed is True
    assert replay_record.entry_id == first_record.entry_id

    # Conflicting payload with same idempotency key raises HTTP 409
    payload_2 = build_valid_seal_payload(resource_id="doc-different-99")
    req_2 = VaultSealRequest.model_validate(payload_2)
    with pytest.raises(IdempotencyConflictError) as exc_info:
        vault_service.seal_vault_entry(principal, req_2, idempotency_key="idem-001")
    assert exc_info.value.status_code == 409


def test_cross_tenant_idor_403_and_rbac_enforcement(
    vault_service: ZeroKnowledgeVaultService,
    alpha_admin_token: str,
    alpha_reader_token: str,
    beta_attacker_token: str,
) -> None:
    alice = vault_service.authenticator.verify_token(alpha_admin_token)
    bob_reader = vault_service.authenticator.verify_token(alpha_reader_token)
    mallory = vault_service.authenticator.verify_token(beta_attacker_token)

    seal_req = VaultSealRequest.model_validate(build_valid_seal_payload())
    record, _ = vault_service.seal_vault_entry(alice, seal_req)

    # Tenant Beta attempting to read Tenant Alpha's entry -> 403 IDOR
    with pytest.raises(TenantIsolationError) as exc_idor:
        vault_service.get_vault_entry(mallory, record.entry_id)
    assert exc_idor.value.status_code == 403

    # Tenant Beta attempting to seal under Tenant Alpha -> 403 IDOR
    with pytest.raises(TenantIsolationError):
        vault_service.seal_vault_entry(mallory, seal_req)

    # Same-tenant reader can read, but cannot write or audit
    fetched = vault_service.get_vault_entry(bob_reader, record.entry_id)
    assert fetched.entry_id == record.entry_id

    with pytest.raises(RebacPermissionDeniedError) as exc_rbac:
        vault_service.seal_vault_entry(bob_reader, seal_req)
    assert exc_rbac.value.status_code == 403

    with pytest.raises(RebacPermissionDeniedError):
        vault_service.verify_audit_ledger(bob_reader)


def test_audit_ledger_hash_chain_and_tamper_detection(
    vault_service: ZeroKnowledgeVaultService,
    alpha_admin_token: str,
) -> None:
    alice = vault_service.authenticator.verify_token(alpha_admin_token)
    for idx in range(3):
        req = VaultSealRequest.model_validate(build_valid_seal_payload(resource_id=f"doc-{idx}"))
        vault_service.seal_vault_entry(alice, req)

    clean_report = vault_service.verify_audit_ledger(alice)
    assert clean_report.valid is True
    assert clean_report.table_name == AUDIT_LEDGER_TABLE
    assert clean_report.total_entries == 3
    assert clean_report.first_corrupted_seq_id is None

    # Directly mutate row #2 in SQLite to simulate audit ledger tampering
    conn = sqlite3.connect(vault_service.state_store.db_path)
    try:
        conn.execute(
            f"UPDATE {AUDIT_LEDGER_TABLE} SET decision = 'tampered' WHERE seq_id = 2",
        )
        conn.commit()
    finally:
        conn.close()

    tampered_report = vault_service.verify_audit_ledger(alice)
    assert tampered_report.valid is False
    assert tampered_report.first_corrupted_seq_id == 2
    assert tampered_report.failure_reason is not None


def test_degraded_fail_closed_and_sqlite_persistence(
    authenticator: HmacBearerAuthenticator,
    rebac_adapter: ZanzibarRebacThinAdapter,
    tmp_path: Path,
    alpha_admin_token: str,
) -> None:
    db_path = str(tmp_path / "persistent_vault.sqlite3")
    store_1 = SQLiteFallbackStateStore(db_path)
    svc_1 = ZeroKnowledgeVaultService(
        authenticator=authenticator,
        rebac_adapter=rebac_adapter,
        state_store=store_1,
    )
    alice = authenticator.verify_token(alpha_admin_token)
    record, _ = svc_1.seal_vault_entry(alice, VaultSealRequest.model_validate(build_valid_seal_payload()))
    store_1.close()

    # Reopen from SQLite file to verify durable persistence
    store_2 = SQLiteFallbackStateStore(db_path)
    try:
        svc_2 = ZeroKnowledgeVaultService(
            authenticator=authenticator,
            rebac_adapter=rebac_adapter,
            state_store=store_2,
        )
        loaded = svc_2.get_vault_entry(alice, record.entry_id)
        assert loaded.entry_id == record.entry_id

        # Simulate ReBAC backend outage -> fail-closed HTTP 503
        rebac_adapter.set_backend_available(False)
        assert rebac_adapter.backend_state == BackendHealthState.DEGRADED_FAIL_CLOSED

        with pytest.raises(RebacUnavailableFailClosedError) as exc_fc:
            svc_2.get_vault_entry(alice, record.entry_id)
        assert exc_fc.value.status_code == 503

        with pytest.raises(RebacUnavailableFailClosedError):
            svc_2.seal_vault_entry(alice, VaultSealRequest.model_validate(build_valid_seal_payload()))

        # Audit ledger still persists fail-closed events & verifies cleanly
        report = svc_2.verify_audit_ledger(alice)
        assert report.valid is True
        assert report.total_entries >= 4

        metrics = svc_2.get_metrics_snapshot()
        assert metrics.backend_state == BackendHealthState.DEGRADED_FAIL_CLOSED
        assert metrics.rebac_fail_closed_denials >= 2
    finally:
        rebac_adapter.set_backend_available(True)
        store_2.close()


def test_key_rotation_and_revocation_lifecycle(
    vault_service: ZeroKnowledgeVaultService,
    alpha_admin_token: str,
) -> None:
    alice = vault_service.authenticator.verify_token(alpha_admin_token)
    record, _ = vault_service.seal_vault_entry(
        alice, VaultSealRequest.model_validate(build_valid_seal_payload(key_version=1))
    )

    # Version regression rejected with 422
    bad_rot = VaultRotateKeyRequest.model_validate(
        {
            "tenant_id": "tenant-alpha",
            "wrapped_dek": {
                "key_id": "kek-tenant-alpha-v1",
                "key_version": 1,
                "wrap_algorithm": KeyWrapAlgorithm.X25519_HKDF_SHA256.value,
                "wrapped_dek_b64": base64.b64encode(secrets.token_bytes(48)).decode("ascii"),
            },
        }
    )
    with pytest.raises(ZeroKnowledgeViolationError):
        vault_service.rotate_vault_key(alice, record.entry_id, bad_rot)

    # Valid rotation to key_version=2
    good_rot = VaultRotateKeyRequest.model_validate(
        {
            "tenant_id": "tenant-alpha",
            "wrapped_dek": {
                "key_id": "kek-tenant-alpha-v2",
                "key_version": 2,
                "wrap_algorithm": KeyWrapAlgorithm.RSA_OAEP_256.value,
                "wrapped_dek_b64": base64.b64encode(secrets.token_bytes(64)).decode("ascii"),
            },
            "new_ciphertext_b64": base64.b64encode(secrets.token_bytes(64)).decode("ascii"),
            "new_iv_nonce_b64": base64.b64encode(secrets.token_bytes(12)).decode("ascii"),
            "rotation_reason": "quarterly_rekey",
        }
    )
    rotated, rot_event = vault_service.rotate_vault_key(alice, record.entry_id, good_rot)
    assert rotated.status == VaultEntryStatus.ROTATED
    assert rotated.wrapped_dek.key_version == 2
    assert rot_event.type == CLOUDEVENT_TYPE

    revoked, rev_event = vault_service.revoke_vault_entry(alice, record.entry_id)
    assert revoked.status == VaultEntryStatus.REVOKED
    assert rev_event.data["action"] == "vault.revoked"


def test_standalone_asgi_app_full_lifecycle_and_sse(
    vault_service: ZeroKnowledgeVaultService,
    alpha_admin_token: str,
    beta_attacker_token: str,
) -> None:
    app = create_standalone_asgi_app(vault_service)
    auth_alpha = {"Authorization": f"Bearer {alpha_admin_token}"}
    auth_beta = {"Authorization": f"Bearer {beta_attacker_token}"}

    # Health probe
    st, _, body = _asgi_request(app, "GET", f"{API_ENDPOINT}/health")
    assert st == 200
    health = json.loads(body.decode("utf-8"))
    assert health["feature_id"] == FEATURE_ID
    assert health["status"] == "healthy"

    # Unauthenticated request -> 401
    st, _, _ = _asgi_request(app, "GET", API_ENDPOINT)
    assert st == 401

    # Seal new ciphertext envelope -> 201
    payload = build_valid_seal_payload()
    st, resp_headers, body = _asgi_request(
        app,
        "POST",
        API_ENDPOINT,
        headers={**auth_alpha, "Idempotency-Key": "asgi-idem-1"},
        body=payload,
    )
    assert st == 201
    assert resp_headers["x-cloudevent-type"] == CLOUDEVENT_TYPE
    created = json.loads(body.decode("utf-8"))
    entry_id = created["record"]["entry_id"]

    # Idempotent replay -> 200
    st, _, body = _asgi_request(
        app,
        "POST",
        API_ENDPOINT,
        headers={**auth_alpha, "Idempotency-Key": "asgi-idem-1"},
        body=payload,
    )
    assert st == 200
    assert json.loads(body.decode("utf-8"))["record"]["replayed"] is True

    # Conflicting idempotency key -> 409
    st, _, _ = _asgi_request(
        app,
        "POST",
        API_ENDPOINT,
        headers={**auth_alpha, "Idempotency-Key": "asgi-idem-1"},
        body=build_valid_seal_payload(resource_id="conflict-res"),
    )
    assert st == 409

    # Zero-knowledge plaintext violation -> 422
    bad_plain = build_valid_seal_payload()
    bad_plain["secret"] = "leak-me"
    st, _, _ = _asgi_request(app, "POST", API_ENDPOINT, headers=auth_alpha, body=bad_plain)
    assert st == 422

    # Invalid JSON -> 400
    st, _, _ = _asgi_request(app, "POST", API_ENDPOINT, headers=auth_alpha, body=b"{not-json")
    assert st == 400

    # Cross-tenant IDOR -> 403
    st, _, _ = _asgi_request(app, "GET", f"{API_ENDPOINT}/{entry_id}", headers=auth_beta)
    assert st == 403

    # Retrieve -> 200, List -> 200
    st, _, body = _asgi_request(app, "GET", f"{API_ENDPOINT}/{entry_id}", headers=auth_alpha)
    assert st == 200
    assert json.loads(body.decode("utf-8"))["entry_id"] == entry_id

    st, _, body = _asgi_request(app, "GET", API_ENDPOINT, headers=auth_alpha, query_string="vault_id=vault-prod-01")
    assert st == 200
    assert json.loads(body.decode("utf-8"))["count"] == 1

    # ReBAC check -> 200
    st, _, body = _asgi_request(
        app,
        "POST",
        f"{API_ENDPOINT}/rebac-check",
        headers=auth_alpha,
        body={
            "tenant_id": "tenant-alpha",
            "subject_id": "user:alice",
            "object_type": "e2ee_vault",
            "object_id": "vault-prod-01",
            "permission": "vault:read",
        },
    )
    assert st == 200
    assert json.loads(body.decode("utf-8"))["allowed"] is True

    # Rotate key -> 200
    st, _, body = _asgi_request(
        app,
        "POST",
        f"{API_ENDPOINT}/{entry_id}/rotate-key",
        headers=auth_alpha,
        body={
            "tenant_id": "tenant-alpha",
            "wrapped_dek": {
                "key_id": "kek-v2",
                "key_version": 2,
                "wrap_algorithm": KeyWrapAlgorithm.RSA_OAEP_256.value,
                "wrapped_dek_b64": base64.b64encode(secrets.token_bytes(64)).decode("ascii"),
            },
        },
    )
    assert st == 200
    assert json.loads(body.decode("utf-8"))["record"]["status"] == "rotated"

    # Audit verify -> 200
    st, _, body = _asgi_request(app, "GET", f"{API_ENDPOINT}/audit/verify", headers=auth_alpha)
    assert st == 200
    assert json.loads(body.decode("utf-8"))["valid"] is True

    # Metrics snapshot -> 200
    st, _, body = _asgi_request(app, "GET", f"{API_ENDPOINT}/metrics", headers=auth_alpha)
    assert st == 200
    metrics = json.loads(body.decode("utf-8"))
    assert metrics["plaintext_rejections"] >= 1
    assert metrics["tenant_idor_blocks"] >= 1
    assert metrics["rebac_sla_compliant"] is True

    # SSE stream -> 200 text/event-stream containing CloudEvent 1.0 frames
    st, sse_headers, sse_body = _asgi_request(app, "GET", f"{API_ENDPOINT}/events", headers=auth_alpha)
    assert st == 200
    assert "text/event-stream" in sse_headers["content-type"]
    sse_text = sse_body.decode("utf-8")
    assert f"event: {CLOUDEVENT_TYPE}" in sse_text

    # Revoke -> 200
    st, _, body = _asgi_request(app, "DELETE", f"{API_ENDPOINT}/{entry_id}", headers=auth_alpha)
    assert st == 200
    assert json.loads(body.decode("utf-8"))["record"]["status"] == "revoked"

    # Unknown route -> 404
    st, _, _ = _asgi_request(app, "GET", "/api/v2/unknown")
    assert st == 404

    # ServerSentEventRenderer direct rendering check
    renderer = ServerSentEventRenderer()
    rendered = renderer.render(["event: test\ndata: {}\n\n"])
    assert rendered == b"event: test\ndata: {}\n\n"


def test_drf_viewset_and_spectacular_schema(
    vault_service: ZeroKnowledgeVaultService,
    alpha_admin_token: str,
) -> None:
    django = pytest.importorskip("django")
    pytest.importorskip("rest_framework")

    from django.conf import settings as django_settings  # noqa: PLC0415

    if not django_settings.configured:
        django_settings.configure(
            DEBUG=True,
            SECRET_KEY="r07-f18-test-secret",
            ROOT_URLCONF="security.e2ee.urls",
            INSTALLED_APPS=[
                "django.contrib.contenttypes",
                "django.contrib.auth",
                "rest_framework",
            ],
            REST_FRAMEWORK={
                "DEFAULT_SCHEMA_CLASS": "drf_spectacular.openapi.AutoSchema",
                "UNAUTHENTICATED_USER": None,
            },
            MIDDLEWARE=[],
            ALLOWED_HOSTS=["*"],
        )
        django.setup()

    api_mod: Any = importlib.import_module("security.e2ee.api")
    urls_mod: Any = importlib.import_module("security.e2ee.urls")

    importlib.reload(api_mod)
    importlib.reload(urls_mod)

    assert api_mod.DRF_AVAILABLE is True
    assert api_mod.ZeroKnowledgeE2EEVaultViewSet is not None
    assert len(urls_mod.urlpatterns) > 0

    from rest_framework.test import APIRequestFactory  # noqa: PLC0415

    factory = APIRequestFactory()
    view_create = api_mod.ZeroKnowledgeE2EEVaultViewSet.as_view(
        {"post": "create"},
        vault_service=vault_service,
    )
    req = factory.post(
        API_ENDPOINT,
        data=build_valid_seal_payload(),
        format="json",
        HTTP_AUTHORIZATION=f"Bearer {alpha_admin_token}",
        HTTP_IDEMPOTENCY_KEY="drf-idem-01",
    )
    resp = view_create(req)
    assert resp.status_code == 201
    assert resp.data["record"]["zero_knowledge_verified"] is True

    view_metrics = api_mod.ZeroKnowledgeE2EEVaultViewSet.as_view(
        {"get": "metrics"},
        vault_service=vault_service,
    )
    metrics_req = factory.get(f"{API_ENDPOINT}/metrics/", HTTP_AUTHORIZATION=f"Bearer {alpha_admin_token}")
    metrics_resp = view_metrics(metrics_req)
    assert metrics_resp.status_code == 200
    assert metrics_resp.data["feature_id"] == FEATURE_ID

    if api_mod.SPECTACULAR_AVAILABLE:
        from drf_spectacular.generators import SchemaGenerator  # noqa: PLC0415

        generator = SchemaGenerator(patterns=urls_mod.urlpatterns)
        schema = generator.get_schema(request=None, public=True)
        assert schema is not None
        assert "paths" in schema
        assert any("r08-zero-knowledge-e2ee-sensitive-vault-mode" in p for p in schema["paths"])
