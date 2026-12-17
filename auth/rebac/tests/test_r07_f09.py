"""Comprehensive test suite for R07-F09 (R22 Authzed ReBAC & Tenant Isolation)."""

from __future__ import annotations

import json
import asyncio
from pathlib import Path
from typing import Any

import pytest

from auth.rebac.api import (
    DRF_AVAILABLE,
    SPECTACULAR_AVAILABLE,
    ASGIApp,
    R22AuthzedRebacViewSet,
    ServerSentEventRenderer,
    create_standalone_asgi_app,
    map_exception_to_http,
)
from auth.rebac.auth import (
    AuthenticationError,
    ForbiddenError,
    LocalRBACPolicy,
    Permission,
    Principal,
    TenantIsolationError,
    authenticate_bearer_header,
    sign_bearer_token,
    verify_bearer_token,
)
from auth.rebac.contracts import (
    CLOUDEVENT_TYPE,
    CONTRACT_METADATA,
    CONTRACT_NAME,
    ENDPOINT_PATH,
    FEATURE_ID,
    OWNER_ID,
    PRIMARY_TABLE_NAME,
    TARGET_AVAILABILITY_SLA,
    is_semver_compatible,
    parse_semver,
)
from auth.rebac.r22_authzed_rebac_tenant_isolation_adapter import (
    InMemoryAuthzedGrpcTransport,
    SlidingWindowCircuitBreaker,
    SQLiteFallbackStateStore,
)
from auth.rebac.r22_authzed_rebac_tenant_isolation_schema import (
    CheckPermissionRequest,
    CircuitBreakerState,
    CreateIncidentRequest,
    DeleteRelationshipsRequest,
    IdempotencyConflictError,
    IncidentSeverity,
    LookupResourcesRequest,
    RateLimitExceededError,
    RelationshipTuple,
    ResourceNotFoundError,
    UpstreamRebacError,
    WriteRelationshipsRequest,
)
from auth.rebac.r22_authzed_rebac_tenant_isolation_service import AdaptiveTokenBucketRateLimiter, R22AuthzedRebacService

from .conftest import FakeClock


async def _call_asgi(
    app: ASGIApp,
    method: str,
    path: str,
    headers: dict[str, str] | None = None,
    body: dict[str, Any] | bytes | None = None,
    query_string: str = "",
) -> tuple[int, dict[str, str], bytes]:
    raw_headers = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in (headers or {}).items()]
    if isinstance(body, dict):
        body_bytes = json.dumps(body).encode("utf-8")
        raw_headers.append((b"content-type", b"application/json"))
    elif isinstance(body, bytes):
        body_bytes = body
    else:
        body_bytes = b""

    sent = False

    async def receive() -> dict[str, Any]:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body_bytes, "more_body": False}
        return {"type": "http.request", "body": b"", "more_body": False}

    status_code = 500
    resp_headers: dict[str, str] = {}
    chunks: list[bytes] = []

    async def send(message: dict[str, Any]) -> None:
        nonlocal status_code
        if message["type"] == "http.response.start":
            status_code = int(message["status"])
            for k, v in message.get("headers", []):
                resp_headers[k.decode("latin-1").lower()] = v.decode("latin-1")
        elif message["type"] == "http.response.body":
            chunks.append(bytes(message.get("body", b"")))

    scope: dict[str, Any] = {
        "type": "http",
        "method": method.upper(),
        "path": path,
        "query_string": query_string.encode("latin-1"),
        "headers": raw_headers,
    }
    await app(scope, receive, send)
    return status_code, resp_headers, b"".join(chunks)


def _asgi_request(
    app: ASGIApp,
    method: str,
    path: str,
    headers: dict[str, str] | None = None,
    body: dict[str, Any] | bytes | None = None,
    query_string: str = "",
) -> tuple[int, dict[str, str], bytes]:
    return asyncio.run(_call_asgi(app, method, path, headers=headers, body=body, query_string=query_string))


# ---------------------------------------------------------------------------
# 1. Contract metadata & SemVer tests
# ---------------------------------------------------------------------------


def test_contract_metadata_and_semver() -> None:
    meta = CONTRACT_METADATA.to_dict()
    assert meta["feature_id"] == FEATURE_ID == "R07-F09"
    assert meta["owner_id"] == OWNER_ID == "OWN-19"
    assert meta["contract_name"] == CONTRACT_NAME == "contracts.auth.rebac.grpc.v1"
    assert meta["endpoint_path"] == ENDPOINT_PATH
    assert meta["cloudevent_type"] == CLOUDEVENT_TYPE
    assert meta["primary_table"] == PRIMARY_TABLE_NAME
    assert meta["target_availability_sla"] == TARGET_AVAILABILITY_SLA == 0.9995

    assert parse_semver("1.2.3") == (1, 2, 3)
    assert is_semver_compatible("1.0.0", "1.2.0") is True
    assert is_semver_compatible("1.2.0", "1.0.0") is False
    assert is_semver_compatible("2.0.0", "1.5.0") is False
    assert is_semver_compatible("0.2.1", "0.2.5") is True
    assert is_semver_compatible("0.2.1", "0.3.0") is False

    for bad in ("1.0", "1.a.0", "-1.0.0"):
        with pytest.raises(ValueError):
            parse_semver(bad)


# ---------------------------------------------------------------------------
# 2. Auth, HMAC bearer tokens & RBAC policy tests
# ---------------------------------------------------------------------------


def test_hmac_bearer_token_lifecycle_and_errors(signing_secret: str) -> None:
    token = sign_bearer_token(
        subject_id="alice",
        tenant_id="tenant-a",
        roles=("operator",),
        permissions=[Permission.INCIDENT_DELETE.value],
        secret=signing_secret,
        ttl_seconds=60,
        issued_at=2000,
    )
    principal = verify_bearer_token(token, secret=signing_secret, now=2030)
    assert principal.subject_id == "alice"
    assert principal.tenant_id == "tenant-a"
    assert Permission.INCIDENT_DELETE in principal.effective_permissions()
    assert Permission.REBAC_WRITE in principal.effective_permissions()

    with pytest.raises(AuthenticationError):
        verify_bearer_token(token, secret=signing_secret, now=2061)

    with pytest.raises(AuthenticationError):
        verify_bearer_token(token, secret="wrong-secret", now=2030)

    with pytest.raises(AuthenticationError):
        verify_bearer_token("not-a-valid-token", secret=signing_secret)

    with pytest.raises(AuthenticationError):
        authenticate_bearer_header(None, secret=signing_secret)

    with pytest.raises(AuthenticationError):
        authenticate_bearer_header("Basic abcdef", secret=signing_secret)

    p2 = authenticate_bearer_header(f"Bearer {token}", secret=signing_secret, now=2030)
    assert p2.subject_id == "alice"


def test_rbac_policy_and_tenant_isolation(
    viewer_principal: Principal,
    tenant_a_principal: Principal,
) -> None:
    policy = LocalRBACPolicy()
    policy.authorize(viewer_principal, Permission.REBAC_CHECK)
    with pytest.raises(ForbiddenError):
        policy.authorize(viewer_principal, Permission.REBAC_WRITE)

    policy.assert_tenant_access(tenant_a_principal, "tenant-a")
    with pytest.raises(TenantIsolationError):
        policy.assert_tenant_access(tenant_a_principal, "tenant-b")


# ---------------------------------------------------------------------------
# 3. ReBAC tuple management, ZedToken tracking & tenant isolation / IDOR 403
# ---------------------------------------------------------------------------


def test_rebac_tuples_and_cross_tenant_isolation(
    service: R22AuthzedRebacService,
    tenant_a_principal: Principal,
    tenant_b_principal: Principal,
) -> None:
    write_resp = service.write_relationships(
        tenant_a_principal,
        WriteRelationshipsRequest(
            tuples=[
                RelationshipTuple(
                    resource_type="document",
                    resource_id="doc-100",
                    relation="owner",
                    subject_type="user",
                    subject_id="alice",
                ),
                RelationshipTuple(
                    resource_type="document",
                    resource_id="doc-200",
                    relation="viewer",
                    subject_type="user",
                    subject_id="alice",
                ),
            ]
        ),
    )
    assert write_resp["queued_in_outbox"] is False
    zed_token = write_resp["zed_token"]
    assert isinstance(zed_token, str) and zed_token.startswith("zt_")

    chk_ok = service.check_permission(
        tenant_a_principal,
        CheckPermissionRequest(
            resource_type="document",
            resource_id="doc-100",
            permission="editor",
            subject_id="alice",
            min_zed_token=zed_token,
        ),
    )
    assert chk_ok.allowed is True
    assert chk_ok.decision == "ALLOWED"
    assert chk_ok.fail_closed is False

    chk_deny = service.check_permission(
        tenant_a_principal,
        CheckPermissionRequest(
            resource_type="document",
            resource_id="doc-200",
            permission="delete",
            subject_id="alice",
        ),
    )
    assert chk_deny.allowed is False
    assert chk_deny.decision == "DENIED"

    lookup_a = service.lookup_resources(
        tenant_a_principal,
        LookupResourcesRequest(resource_type="document", permission="viewer", subject_id="alice"),
    )
    assert lookup_a.resource_ids == ["doc-100", "doc-200"]

    chk_b = service.check_permission(
        tenant_b_principal,
        CheckPermissionRequest(
            resource_type="document",
            resource_id="doc-100",
            permission="viewer",
            subject_id="alice",
        ),
    )
    assert chk_b.allowed is False

    lookup_b = service.lookup_resources(
        tenant_b_principal,
        LookupResourcesRequest(resource_type="document", permission="viewer", subject_id="alice"),
    )
    assert lookup_b.resource_ids == []

    with pytest.raises(TenantIsolationError):
        service.check_permission(
            tenant_b_principal,
            CheckPermissionRequest(
                tenant_id="tenant-a",
                resource_type="document",
                resource_id="doc-100",
                permission="viewer",
                subject_id="alice",
            ),
        )

    del_resp = service.delete_relationships(
        tenant_a_principal,
        DeleteRelationshipsRequest(
            tuples=[
                RelationshipTuple(
                    resource_type="document",
                    resource_id="doc-100",
                    relation="owner",
                    subject_type="user",
                    subject_id="alice",
                )
            ]
        ),
    )
    assert del_resp["queued_in_outbox"] is False
    chk_after_del = service.check_permission(
        tenant_a_principal,
        CheckPermissionRequest(
            resource_type="document",
            resource_id="doc-100",
            permission="viewer",
            subject_id="alice",
        ),
    )
    assert chk_after_del.allowed is False


def test_cross_tenant_incident_idor_returns_403(
    service: R22AuthzedRebacService,
    tenant_a_principal: Principal,
    tenant_b_principal: Principal,
) -> None:
    created = service.create_incident(
        tenant_a_principal,
        CreateIncidentRequest(title="Tenant A secret incident", severity=IncidentSeverity.CRITICAL),
    )
    record_id = created["record_id"]

    with pytest.raises(TenantIsolationError):
        service.get_incident(tenant_b_principal, record_id)

    with pytest.raises(TenantIsolationError):
        service.delete_incident(tenant_b_principal, record_id)

    with pytest.raises(TenantIsolationError):
        service.verify_record(tenant_b_principal, record_id)

    with pytest.raises(ResourceNotFoundError):
        service.get_incident(tenant_a_principal, "inc_does_not_exist")


# ---------------------------------------------------------------------------
# 4. Adaptive token-bucket rate limiter (429)
# ---------------------------------------------------------------------------


def test_adaptive_token_bucket_rate_limiting_and_recovery(fake_clock: FakeClock) -> None:
    limiter = AdaptiveTokenBucketRateLimiter(
        capacity=4.0,
        base_refill_rate=2.0,
        min_refill_rate=0.5,
        clock=fake_clock,
    )
    for _ in range(4):
        limiter.consume("tenant-a")

    with pytest.raises(RateLimitExceededError) as exc_info:
        limiter.consume("tenant-a")
    assert exc_info.value.status_code == 429
    assert exc_info.value.retry_after_seconds > 0
    throttled_rate = limiter.current_refill_rate("tenant-a")
    assert throttled_rate < 2.0

    assert limiter.consume("tenant-b") == 3.0

    fake_clock.advance(10.0)
    remaining = limiter.consume("tenant-a")
    assert remaining >= 2.0
    assert limiter.current_refill_rate("tenant-a") > throttled_rate


# ---------------------------------------------------------------------------
# 5. Sliding-window circuit breaker (5 fails / 30s) & fail-closed authz
# ---------------------------------------------------------------------------


def test_sliding_window_circuit_breaker_5_fails_in_30s_and_half_open_recovery(
    fake_clock: FakeClock,
) -> None:
    breaker = SlidingWindowCircuitBreaker(
        failure_threshold=5,
        window_seconds=30.0,
        recovery_timeout_seconds=30.0,
        clock=fake_clock,
    )
    assert breaker.state == CircuitBreakerState.CLOSED

    for _ in range(3):
        breaker.record_failure()
    assert breaker.failures_in_window() == 3
    fake_clock.advance(31.0)
    assert breaker.failures_in_window() == 0
    assert breaker.state == CircuitBreakerState.CLOSED

    for _ in range(4):
        breaker.record_failure()
        assert breaker.state == CircuitBreakerState.CLOSED
    breaker.record_failure()
    assert breaker.state == CircuitBreakerState.OPEN
    assert breaker.allow_request() is False

    fake_clock.advance(30.0)
    assert breaker.state == CircuitBreakerState.HALF_OPEN
    assert breaker.allow_request() is True

    breaker.record_failure()
    assert breaker.state == CircuitBreakerState.OPEN

    fake_clock.advance(30.0)
    assert breaker.state == CircuitBreakerState.HALF_OPEN
    breaker.record_success()
    assert breaker.state == CircuitBreakerState.CLOSED
    assert breaker.failures_in_window() == 0


def test_fail_closed_authz_and_circuit_breaker_incident_recording(
    service: R22AuthzedRebacService,
    transport: InMemoryAuthzedGrpcTransport,
    tenant_a_principal: Principal,
) -> None:
    service.write_relationships(
        tenant_a_principal,
        WriteRelationshipsRequest(
            tuples=[
                RelationshipTuple(
                    resource_type="document",
                    resource_id="doc-secret",
                    relation="owner",
                    subject_type="user",
                    subject_id="alice",
                )
            ]
        ),
    )

    transport.always_fail = True
    for _ in range(5):
        resp = service.check_permission(
            tenant_a_principal,
            CheckPermissionRequest(
                resource_type="document",
                resource_id="doc-secret",
                permission="owner",
                subject_id="alice",
            ),
        )
        assert resp.allowed is False
        assert resp.decision == "DENIED_FAIL_CLOSED"
        assert resp.fail_closed is True
        assert resp.incident_id is not None

    assert service.adapter.circuit_breaker.state == CircuitBreakerState.OPEN

    lookup = service.lookup_resources(
        tenant_a_principal,
        LookupResourcesRequest(resource_type="document", permission="owner", subject_id="alice"),
    )
    assert lookup.fail_closed is True
    assert lookup.resource_ids == []
    assert lookup.incident_id is not None

    health = service.healthz()
    assert health["status"] == "degraded"
    assert health["metrics"]["circuit_breaker_state"] == CircuitBreakerState.OPEN.value
    assert health["metrics"]["fail_closed_total"] >= 6


# ---------------------------------------------------------------------------
# 6. Transactional outbox replay & SQLite file persistence
# ---------------------------------------------------------------------------


def test_transactional_outbox_replay_after_outage(
    service: R22AuthzedRebacService,
    transport: InMemoryAuthzedGrpcTransport,
    tenant_a_principal: Principal,
    fake_clock: FakeClock,
) -> None:
    transport.always_fail = True
    mutation = service.write_relationships(
        tenant_a_principal,
        WriteRelationshipsRequest(
            tuples=[
                RelationshipTuple(
                    resource_type="workspace",
                    resource_id="ws-9",
                    relation="admin",
                    subject_type="user",
                    subject_id="alice",
                )
            ]
        ),
    )
    assert mutation["queued_in_outbox"] is True
    assert mutation["outbox_id"] is not None
    assert mutation["incident_id"] is not None

    failed_replay = service.replay_outbox(tenant_a_principal)
    assert failed_replay.failed >= 1
    assert failed_replay.remaining_pending >= 1

    transport.always_fail = False
    fake_clock.advance(35.0)
    ok_replay = service.replay_outbox(tenant_a_principal)
    assert ok_replay.delivered >= 1
    assert ok_replay.failed == 0
    assert ok_replay.remaining_pending == 0
    assert len(ok_replay.zed_tokens) >= 1

    chk = service.check_permission(
        tenant_a_principal,
        CheckPermissionRequest(
            resource_type="workspace",
            resource_id="ws-9",
            permission="admin",
            subject_id="alice",
        ),
    )
    assert chk.allowed is True


def test_sqlite_file_persistence_wal(tmp_path: Path, tenant_a_principal: Principal) -> None:
    db_file = str(tmp_path / "r07_f09_fallback.sqlite3")
    store1 = SQLiteFallbackStateStore(db_file)
    svc1 = R22AuthzedRebacService(store=store1)
    created = svc1.create_incident(
        tenant_a_principal,
        CreateIncidentRequest(title="Durable SQLite incident"),
    )
    store1.close()

    store2 = SQLiteFallbackStateStore(db_file)
    svc2 = R22AuthzedRebacService(store=store2)
    loaded = svc2.get_incident(tenant_a_principal, created["record_id"])
    assert loaded["title"] == "Durable SQLite incident"
    store2.close()


# ---------------------------------------------------------------------------
# 7. Idempotency replay & 409 conflict
# ---------------------------------------------------------------------------


def test_idempotency_replay_and_409_conflict(
    service: R22AuthzedRebacService,
    tenant_a_principal: Principal,
) -> None:
    req = CreateIncidentRequest(title="Idempotent outage", severity=IncidentSeverity.WARNING)
    first = service.create_incident(tenant_a_principal, req, idempotency_key="idem-001")
    second = service.create_incident(tenant_a_principal, req, idempotency_key="idem-001")
    assert first == second
    assert len(service.list_incidents(tenant_a_principal)) == 1

    with pytest.raises(IdempotencyConflictError) as exc_info:
        service.create_incident(
            tenant_a_principal,
            CreateIncidentRequest(title="Different payload", severity=IncidentSeverity.CRITICAL),
            idempotency_key="idem-001",
        )
    assert exc_info.value.status_code == 409


# ---------------------------------------------------------------------------
# 8. Tamper-evident SHA-256 hash chain verification
# ---------------------------------------------------------------------------


def test_audit_hash_chain_verification_and_tamper_detection(
    service: R22AuthzedRebacService,
    store: SQLiteFallbackStateStore,
    tenant_a_principal: Principal,
) -> None:
    inc1 = service.create_incident(tenant_a_principal, CreateIncidentRequest(title="Incident 1"))
    inc2 = service.create_incident(tenant_a_principal, CreateIncidentRequest(title="Incident 2"))

    ver_ok = service.verify_record(tenant_a_principal, inc2["record_id"])
    assert ver_ok.valid is True
    assert ver_ok.record_hash_valid is True
    assert ver_ok.audit_chain_valid is True
    assert ver_ok.checked_audit_entries >= 2

    store._conn.execute(  # noqa: SLF001
        f"UPDATE {PRIMARY_TABLE_NAME} SET title = ? WHERE record_id = ?",
        ("TAMPERED TITLE", inc2["record_id"]),
    )
    store._conn.commit()  # noqa: SLF001

    ver_tampered_rec = service.verify_record(tenant_a_principal, inc2["record_id"])
    assert ver_tampered_rec.valid is False
    assert ver_tampered_rec.record_hash_valid is False

    store._conn.execute(  # noqa: SLF001
        "UPDATE open_notion_audit_log_f09 SET payload_json = ? WHERE record_id = ?",
        ('{"tampered":true}', inc1["record_id"]),
    )
    store._conn.commit()  # noqa: SLF001

    ver_tampered_audit = service.verify_record(tenant_a_principal, inc1["record_id"])
    assert ver_tampered_audit.valid is False
    assert ver_tampered_audit.audit_chain_valid is False


# ---------------------------------------------------------------------------
# 9. Standalone ASGI app, SSE streaming & error mapping
# ---------------------------------------------------------------------------


def test_asgi_end_to_end_routes_and_sse(
    asgi_app: ASGIApp,
    tenant_a_token: str,
    tenant_b_token: str,
) -> None:
    code, _, raw = _asgi_request(asgi_app, "GET", f"{ENDPOINT_PATH}/healthz/")
    assert code == 200
    health = json.loads(raw.decode("utf-8"))
    assert health["status"] == "healthy"
    assert health["contract"]["feature_id"] == FEATURE_ID

    code_unauth, _, _ = _asgi_request(asgi_app, "GET", f"{ENDPOINT_PATH}/")
    assert code_unauth == 401

    auth_a = {"Authorization": f"Bearer {tenant_a_token}"}
    auth_b = {"Authorization": f"Bearer {tenant_b_token}"}

    code_c, _, raw_c = _asgi_request(
        asgi_app,
        "POST",
        f"{ENDPOINT_PATH}/",
        headers={**auth_a, "Idempotency-Key": "asgi-key-1"},
        body={"action": "create_incident", "title": "ASGI Incident"},
    )
    assert code_c == 201
    inc = json.loads(raw_c.decode("utf-8"))
    rec_id = inc["record_id"]

    code_409, _, _ = _asgi_request(
        asgi_app,
        "POST",
        f"{ENDPOINT_PATH}/",
        headers={**auth_a, "Idempotency-Key": "asgi-key-1"},
        body={"action": "create_incident", "title": "Mutated ASGI Incident"},
    )
    assert code_409 == 409

    code_idor, _, _ = _asgi_request(asgi_app, "GET", f"{ENDPOINT_PATH}/{rec_id}/", headers=auth_b)
    assert code_idor == 403

    code_v, _, raw_v = _asgi_request(asgi_app, "GET", f"{ENDPOINT_PATH}/{rec_id}/verify/", headers=auth_a)
    assert code_v == 200
    assert json.loads(raw_v.decode("utf-8"))["valid"] is True

    code_w, _, _ = _asgi_request(
        asgi_app,
        "POST",
        f"{ENDPOINT_PATH}/",
        headers=auth_a,
        body={
            "action": "write_relationships",
            "tuples": [
                {
                    "resource_type": "page",
                    "resource_id": "p-1",
                    "relation": "editor",
                    "subject_type": "user",
                    "subject_id": "alice",
                }
            ],
        },
    )
    assert code_w == 200

    code_chk, _, raw_chk = _asgi_request(
        asgi_app,
        "POST",
        f"{ENDPOINT_PATH}/",
        headers=auth_a,
        body={
            "action": "check_permission",
            "resource_type": "page",
            "resource_id": "p-1",
            "permission": "read",
            "subject_id": "alice",
        },
    )
    assert code_chk == 200
    assert json.loads(raw_chk.decode("utf-8"))["allowed"] is True

    code_sse, sse_headers, raw_sse = _asgi_request(
        asgi_app,
        "GET",
        f"{ENDPOINT_PATH}/",
        headers={**auth_a, "Accept": "text/event-stream"},
    )
    assert code_sse == 200
    assert "text/event-stream" in sse_headers["content-type"]
    sse_text = raw_sse.decode("utf-8")
    assert f"event: {CLOUDEVENT_TYPE}" in sse_text
    assert '"specversion":"1.0"' in sse_text

    code_del, _, raw_del = _asgi_request(asgi_app, "DELETE", f"{ENDPOINT_PATH}/{rec_id}/", headers=auth_a)
    assert code_del == 200
    assert json.loads(raw_del.decode("utf-8"))["deleted"] is True

    code_bad_json, _, _ = _asgi_request(asgi_app, "POST", f"{ENDPOINT_PATH}/", headers=auth_a, body=b"{bad")
    assert code_bad_json == 400
    code_404, _, _ = _asgi_request(asgi_app, "GET", f"{ENDPOINT_PATH}/a/b/c/", headers=auth_a)
    assert code_404 == 404
    code_405, _, _ = _asgi_request(asgi_app, "PUT", f"{ENDPOINT_PATH}/", headers=auth_a)
    assert code_405 == 405


def test_asgi_rate_limit_429_and_lifespan(tenant_a_token: str, fake_clock: FakeClock) -> None:
    tight_limiter = AdaptiveTokenBucketRateLimiter(capacity=1.0, base_refill_rate=0.5, clock=fake_clock)
    svc = R22AuthzedRebacService(rate_limiter=tight_limiter)
    app = create_standalone_asgi_app(service=svc)

    events = [{"type": "lifespan.startup"}, {"type": "lifespan.shutdown"}]
    sent_msgs: list[dict[str, Any]] = []

    async def _run_lifespan() -> None:
        idx = 0

        async def recv() -> dict[str, Any]:
            nonlocal idx
            msg = events[idx]
            idx += 1
            return msg

        async def snd(msg: dict[str, Any]) -> None:
            sent_msgs.append(msg)

        await app({"type": "lifespan"}, recv, snd)

    asyncio.run(_run_lifespan())
    assert [m["type"] for m in sent_msgs] == ["lifespan.startup.complete", "lifespan.shutdown.complete"]

    auth_a = {"Authorization": f"Bearer {tenant_a_token}"}
    code1, _, _ = _asgi_request(app, "GET", "/", headers=auth_a)
    assert code1 == 200
    code2, headers2, _ = _asgi_request(app, "GET", "/", headers=auth_a)
    assert code2 == 429
    assert "retry-after" in headers2


def test_sse_renderer_and_error_mapping() -> None:
    renderer = ServerSentEventRenderer()
    assert renderer.render(None) == b""
    assert renderer.render(b"raw") == b"raw"
    assert renderer.render("data: ok\n\n") == b"data: ok\n\n"
    assert renderer.render({"k": 1}) == b'{"k":1}'

    code_503, body_503 = map_exception_to_http(UpstreamRebacError("down"))
    assert code_503 == 503 and body_503["error"] == "AUTHZED_UPSTREAM_UNAVAILABLE"
    code_500, body_500 = map_exception_to_http(RuntimeError("boom"))
    assert code_500 == 500 and body_500["error"] == "INTERNAL_SERVER_ERROR"


# ---------------------------------------------------------------------------
# 10. DRF ViewSet, urls.py & drf-spectacular OpenAPI schema tests
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not DRF_AVAILABLE, reason="Django REST Framework is not installed")
def test_drf_viewset_and_urls(
    service: R22AuthzedRebacService,
    tenant_a_token: str,
    tenant_b_token: str,
) -> None:
    from rest_framework.test import APIRequestFactory  # noqa: PLC0415

    from auth.rebac import urls as rebac_urls  # noqa: PLC0415

    assert len(rebac_urls.urlpatterns) == 4

    factory = APIRequestFactory()
    list_create_view = R22AuthzedRebacViewSet.as_view({"get": "list", "post": "create"}, service=service)
    detail_view = R22AuthzedRebacViewSet.as_view({"get": "retrieve", "delete": "destroy"}, service=service)
    verify_view = R22AuthzedRebacViewSet.as_view({"get": "verify"}, service=service)
    healthz_view = R22AuthzedRebacViewSet.as_view({"get": "healthz"}, service=service)

    req_h = factory.get("/healthz/")
    resp_h = healthz_view(req_h)
    assert resp_h.status_code == 200
    assert resp_h.data["status"] == "healthy"

    req_c = factory.post(
        "/",
        data={"action": "create_incident", "title": "DRF Incident"},
        format="json",
        HTTP_AUTHORIZATION=f"Bearer {tenant_a_token}",
        HTTP_IDEMPOTENCY_KEY="drf-idem-1",
    )
    resp_c = list_create_view(req_c)
    assert resp_c.status_code == 201
    rec_id = resp_c.data["record_id"]

    req_r = factory.get(f"/{rec_id}/", HTTP_AUTHORIZATION=f"Bearer {tenant_a_token}")
    resp_r = detail_view(req_r, record_id=rec_id)
    assert resp_r.status_code == 200

    req_idor = factory.get(f"/{rec_id}/", HTTP_AUTHORIZATION=f"Bearer {tenant_b_token}")
    resp_idor = detail_view(req_idor, record_id=rec_id)
    assert resp_idor.status_code == 403

    req_v = factory.get(f"/{rec_id}/verify/", HTTP_AUTHORIZATION=f"Bearer {tenant_a_token}")
    resp_v = verify_view(req_v, record_id=rec_id)
    assert resp_v.status_code == 200
    assert resp_v.data["valid"] is True

    req_sse = factory.get("/?stream=1", HTTP_AUTHORIZATION=f"Bearer {tenant_a_token}")
    resp_sse = list_create_view(req_sse)
    assert resp_sse.status_code == 200
    assert "text/event-stream" in resp_sse["Content-Type"]

    req_d = factory.delete(f"/{rec_id}/", HTTP_AUTHORIZATION=f"Bearer {tenant_a_token}")
    resp_d = detail_view(req_d, record_id=rec_id)
    assert resp_d.status_code == 200
    assert resp_d.data["deleted"] is True


@pytest.mark.skipif(not (DRF_AVAILABLE and SPECTACULAR_AVAILABLE), reason="drf-spectacular not installed")
def test_drf_spectacular_schema_generation() -> None:
    from drf_spectacular.generators import SchemaGenerator  # noqa: PLC0415

    generator = SchemaGenerator()
    schema = generator.get_schema(request=None, public=True)
    assert isinstance(schema, dict)
    assert "paths" in schema
    assert len(schema["paths"]) >= 3
