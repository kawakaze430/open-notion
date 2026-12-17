"""Comprehensive test suite for R07-F13 CloudEvents & Durable Workflow Bridge."""

from __future__ import annotations

import json
import sqlite3
import importlib
from typing import Any

import pytest

from ..api import ASGIApp, BridgeAPIRuntime, ServerSentEventRenderer, map_exception_to_http
from ..auth import (
    AuthenticationError,
    AuthorizationError,
    HMACBearerTokenCodec,
    LocalRBACPolicy,
    Permission,
    Principal,
    Role,
    TenantIsolationError,
)
from ..contracts import (
    ADAPTER_PATTERN,
    CLOUDEVENT_TYPE,
    CONTRACT_ID,
    ENDPOINT_PATH,
    ENQUEUE_SLA_MS,
    FEATURE_ID,
    OUTBOX_TABLE_NAME,
    OWNER_ID,
    SIGNATURE_HEADER,
    CloudEventsBridgeServiceProtocol,
    OutboxStateStoreProtocol,
    WorkflowWebhookTransportProtocol,
    get_contract_metadata,
    is_semver_compatible,
    parse_semver,
)
from ..r03_cloudevents_durable_workflow_bridge_adapter import (
    AUDIT_TABLE_NAME,
    N8nCloudEventsThinAdapter,
    SQLiteFallbackStateStore,
)
from ..r03_cloudevents_durable_workflow_bridge_schema import (
    DegradedMode,
    DeliveryTransportError,
    DispatchBatchRequest,
    EnqueueWorkflowEventRequest,
    IdempotencyConflictError,
    InvalidStateTransitionError,
    OutboxStatus,
    RecordNotFoundError,
    canonical_json_bytes,
    compute_hmac_signature,
    verify_hmac_signature,
)
from ..r03_cloudevents_durable_workflow_bridge_service import CloudEventsWorkflowBridgeService
from .conftest import TEST_WEBHOOK_SECRET, FakeWebhookTransport, MutableClock, invoke_asgi


def _sample_request(
    *,
    idempotency_key: str = "idem-001",
    workflow_key: str = "notion-page-sync",
    target_url: str = "https://n8n.internal.test/webhook/r07-f13",
    payload: dict[str, Any] | None = None,
    max_retries: int = 3,
) -> EnqueueWorkflowEventRequest:
    return EnqueueWorkflowEventRequest(
        workflow_key=workflow_key,
        target_url=target_url,
        idempotency_key=idempotency_key,
        payload=payload if payload is not None else {"page_id": "pg_123", "action": "updated"},
        max_retries=max_retries,
    )


def test_contract_metadata_semver_and_protocols(
    sqlite_store: SQLiteFallbackStateStore,
    fake_transport: FakeWebhookTransport,
    bridge_service: CloudEventsWorkflowBridgeService,
) -> None:
    meta = get_contract_metadata()
    assert meta.feature_id == FEATURE_ID == "R07-F13"
    assert meta.owner_id == OWNER_ID == "OWN-05"
    assert meta.contract_id == CONTRACT_ID == "contracts.workflow.cloudevents.v1"
    assert meta.adapter_pattern == ADAPTER_PATTERN == "THIN-ADAPTER"
    assert meta.endpoint_path == ENDPOINT_PATH
    assert meta.cloudevent_type == CLOUDEVENT_TYPE
    assert meta.table_name == OUTBOX_TABLE_NAME
    assert meta.to_dict()["signature_header"] == SIGNATURE_HEADER

    assert parse_semver("1.2.3") == (1, 2, 3)
    assert is_semver_compatible("1.0.0", "1.0.0") is True
    assert is_semver_compatible("1.0.0", "1.2.0") is True
    assert is_semver_compatible("1.2.0", "1.1.9") is False
    assert is_semver_compatible("1.0.0", "2.0.0") is False
    assert is_semver_compatible("0.1.0", "0.1.5") is True
    assert is_semver_compatible("0.1.0", "0.2.0") is False
    with pytest.raises(ValueError, match="Invalid SemVer"):
        parse_semver("v1.0")

    assert isinstance(sqlite_store, OutboxStateStoreProtocol)
    assert isinstance(fake_transport, WorkflowWebhookTransportProtocol)
    assert isinstance(bridge_service, CloudEventsBridgeServiceProtocol)


def test_hmac_bearer_token_and_rbac(
    token_codec: HMACBearerTokenCodec,
    rbac_policy: LocalRBACPolicy,
    admin_principal: Principal,
    viewer_principal: Principal,
) -> None:
    token = token_codec.issue_token(admin_principal, ttl_seconds=60, now_ts=1_000_000)
    verified = token_codec.verify_token(f"Bearer {token}", now_ts=1_000_030)
    assert verified.subject == admin_principal.subject
    assert verified.tenant_id == admin_principal.tenant_id
    assert verified.has_role(Role.ADMIN)

    with pytest.raises(AuthenticationError, match="expired"):
        token_codec.verify_token(token, now_ts=1_000_061)

    tampered = token[:-4] + ("AAAA" if not token.endswith("AAAA") else "BBBB")
    with pytest.raises(AuthenticationError, match="signature"):
        token_codec.verify_token(tampered, now_ts=1_000_010)

    with pytest.raises(AuthenticationError, match="Malformed"):
        token_codec.verify_token("not-a-jwt")

    other_issuer = HMACBearerTokenCodec(secret="test-r07-f13-hmac-bearer-token-secret-key", issuer="wrong-issuer")
    with pytest.raises(AuthenticationError, match="issuer"):
        other_issuer.verify_token(token, now_ts=1_000_010)

    rbac_policy.authorize(viewer_principal, Permission.OUTBOX_READ, target_tenant_id="tenant-alpha")
    with pytest.raises(AuthorizationError):
        rbac_policy.authorize(viewer_principal, Permission.OUTBOX_ENQUEUE)
    with pytest.raises(TenantIsolationError):
        rbac_policy.authorize(viewer_principal, Permission.OUTBOX_READ, target_tenant_id="tenant-beta")

    scoped = Principal(
        subject="svc-scoped",
        tenant_id="tenant-alpha",
        roles=(Role.VIEWER,),
        scopes=(Permission.OUTBOX_ENQUEUE.value, "unknown.scope"),
    )
    rbac_policy.authorize(scoped, Permission.OUTBOX_ENQUEUE)


def test_transactional_outbox_enqueue_sla_and_audit(
    bridge_service: CloudEventsWorkflowBridgeService,
    admin_principal: Principal,
) -> None:
    response = bridge_service.enqueue_event(admin_principal, _sample_request())
    assert response.replayed is False
    assert response.sla_met is True
    assert response.record.enqueue_latency_ms < ENQUEUE_SLA_MS
    assert response.record.status == OutboxStatus.ENQUEUED
    assert response.record.cloudevent.specversion == "1.0"
    assert response.record.cloudevent.type == CLOUDEVENT_TYPE
    assert response.record.cloudevent.tenantid == admin_principal.tenant_id
    assert response.record.cloudevent.idempotencykey == "idem-001"

    verification = bridge_service.verify_audit_chain(admin_principal, response.record.record_id)
    assert verification.valid is True
    assert verification.checked_entries == 1
    assert verification.head_hash is not None


def test_idempotency_replay_and_409_conflict(
    bridge_service: CloudEventsWorkflowBridgeService,
    admin_principal: Principal,
    tenant_b_principal: Principal,
) -> None:
    req = _sample_request(idempotency_key="idem-dedupe-1", payload={"doc": "alpha", "rev": 1})
    first = bridge_service.enqueue_event(admin_principal, req)
    replay = bridge_service.enqueue_event(admin_principal, req)
    assert replay.replayed is True
    assert replay.record.record_id == first.record.record_id

    conflicting_req = _sample_request(idempotency_key="idem-dedupe-1", payload={"doc": "alpha", "rev": 2})
    with pytest.raises(IdempotencyConflictError) as exc_info:
        bridge_service.enqueue_event(admin_principal, conflicting_req)
    assert exc_info.value.status_code == 409

    # Same idempotency key in a different tenant must be completely isolated
    tenant_b_res = bridge_service.enqueue_event(tenant_b_principal, conflicting_req)
    assert tenant_b_res.replayed is False
    assert tenant_b_res.record.record_id != first.record.record_id
    assert tenant_b_res.record.tenant_id == tenant_b_principal.tenant_id


def test_outbox_polling_delivery_hmac_signature_and_zero_duplicates(
    bridge_service: CloudEventsWorkflowBridgeService,
    fake_transport: FakeWebhookTransport,
    admin_principal: Principal,
    clock: MutableClock,
) -> None:
    r1 = bridge_service.enqueue_event(admin_principal, _sample_request(idempotency_key="poll-1")).record
    r2 = bridge_service.enqueue_event(admin_principal, _sample_request(idempotency_key="poll-2")).record

    batch = bridge_service.poll_and_dispatch(admin_principal, DispatchBatchRequest(worker_id="worker-a", batch_size=10))
    assert batch.processed_count == 2
    assert batch.delivered_count == 2
    assert batch.retried_count == 0
    assert batch.dead_lettered_count == 0
    assert fake_transport.delivery_counts_by_ce_id[r1.record_id] == 1
    assert fake_transport.delivery_counts_by_ce_id[r2.record_id] == 1

    # Verify HMAC-SHA256 webhook signature on delivered CloudEvents
    for call in fake_transport.calls:
        sig = call.headers[SIGNATURE_HEADER]
        assert verify_hmac_signature(TEST_WEBHOOK_SECRET, call.payload, sig) is True
        assert verify_hmac_signature("wrong-secret-value-1234", call.payload, sig) is False
        assert verify_hmac_signature(TEST_WEBHOOK_SECRET, call.payload + b"tamper", sig) is False

    # Verify sha256= format helper as well
    raw_sig = compute_hmac_signature(TEST_WEBHOOK_SECRET, b'{"a":1}')
    assert raw_sig.startswith("sha256=")
    assert verify_hmac_signature(TEST_WEBHOOK_SECRET, b'{"a":1}', raw_sig) is True

    # Polling again must produce 0 duplicate deliveries
    second_batch = bridge_service.poll_and_dispatch(admin_principal, DispatchBatchRequest(worker_id="worker-b"))
    assert second_batch.processed_count == 0
    assert fake_transport.delivery_counts_by_ce_id[r1.record_id] == 1
    assert fake_transport.delivery_counts_by_ce_id[r2.record_id] == 1

    # Expired lease recovery + stale worker fencing
    r3 = bridge_service.enqueue_event(admin_principal, _sample_request(idempotency_key="lease-recovery")).record
    now_iso = clock().isoformat().replace("+00:00", "Z")
    expired_iso = clock().isoformat().replace("+00:00", "Z")
    leased = bridge_service.store.acquire_due_leases(
        tenant_id=admin_principal.tenant_id,
        worker_id="crashed-worker",
        now_iso=now_iso,
        lease_expires_iso=expired_iso,
        batch_size=1,
        actor=admin_principal.subject,
    )
    assert len(leased) == 1
    assert leased[0].record_id == r3.record_id

    clock.advance(5)
    recovered = bridge_service.poll_and_dispatch(admin_principal, DispatchBatchRequest(worker_id="healthy-worker"))
    assert recovered.delivered_count == 1
    assert fake_transport.delivery_counts_by_ce_id[r3.record_id] == 1

    # Stale crashed worker cannot overwrite delivered state
    stale_ok = bridge_service.store.mark_delivered(
        record_id=r3.record_id,
        worker_id="crashed-worker",
        http_status=200,
        now_iso=clock().isoformat().replace("+00:00", "Z"),
        actor=admin_principal.subject,
        degraded_mode=DegradedMode.NORMAL,
    )
    assert stale_ok is False


def test_retry_exponential_backoff_dlq_and_replay(
    bridge_service: CloudEventsWorkflowBridgeService,
    fake_transport: FakeWebhookTransport,
    thin_adapter: N8nCloudEventsThinAdapter,
    admin_principal: Principal,
    clock: MutableClock,
) -> None:
    record = bridge_service.enqueue_event(
        admin_principal,
        _sample_request(idempotency_key="retry-dlq-1", max_retries=2),
    ).record

    # Deterministic exponential backoff with jitter grows across attempts
    d1 = thin_adapter.compute_backoff_seconds(record.record_id, 1)
    d2 = thin_adapter.compute_backoff_seconds(record.record_id, 2)
    assert d1 == thin_adapter.compute_backoff_seconds(record.record_id, 1)
    assert d2 > d1

    fake_transport.scripted = [
        (500, "n8n internal error 1"),
        (503, "n8n unavailable 2"),
        (502, "n8n bad gateway 3"),
    ]

    # Attempt 1 -> ENQUEUED retry
    b1 = bridge_service.poll_and_dispatch(admin_principal)
    assert b1.retried_count == 1
    assert b1.items[0].status == OutboxStatus.ENQUEUED
    assert b1.items[0].attempt_count == 1

    # Immediately polling before backoff elapses processes 0 records
    early = bridge_service.poll_and_dispatch(admin_principal)
    assert early.processed_count == 0

    # Attempt 2 -> ENQUEUED retry
    clock.advance(d1 + 1.0)
    b2 = bridge_service.poll_and_dispatch(admin_principal)
    assert b2.retried_count == 1
    assert b2.items[0].attempt_count == 2

    # Attempt 3 exceeds max_retries=2 -> DEAD_LETTERED
    clock.advance(d2 + 1.0)
    b3 = bridge_service.poll_and_dispatch(admin_principal)
    assert b3.dead_lettered_count == 1
    assert b3.items[0].status == OutboxStatus.DEAD_LETTERED

    # Replay from DLQ -> ENQUEUED -> DELIVERED
    requeued = bridge_service.replay_dead_letter(admin_principal, record.record_id)
    assert requeued.status == OutboxStatus.ENQUEUED
    assert requeued.attempt_count == 0

    # Replaying a non-DLQ record must raise InvalidStateTransitionError (409)
    with pytest.raises(InvalidStateTransitionError) as exc_info:
        bridge_service.replay_dead_letter(admin_principal, record.record_id)
    assert exc_info.value.status_code == 409

    # Now default 200 succeeds with exactly 1 successful delivery
    b4 = bridge_service.poll_and_dispatch(admin_principal)
    assert b4.delivered_count == 1
    assert fake_transport.delivery_counts_by_ce_id[record.record_id] == 1


def test_cross_tenant_idor_protection_403(
    bridge_service: CloudEventsWorkflowBridgeService,
    admin_principal: Principal,
    tenant_b_principal: Principal,
) -> None:
    record = bridge_service.enqueue_event(admin_principal, _sample_request(idempotency_key="idor-1")).record

    with pytest.raises(TenantIsolationError) as exc_get:
        bridge_service.get_record(tenant_b_principal, record.record_id)
    assert exc_get.value.status_code == 403

    with pytest.raises(TenantIsolationError) as exc_verify:
        bridge_service.verify_audit_chain(tenant_b_principal, record.record_id)
    assert exc_verify.value.status_code == 403

    with pytest.raises(TenantIsolationError) as exc_replay:
        bridge_service.replay_dead_letter(tenant_b_principal, record.record_id)
    assert exc_replay.value.status_code == 403

    assert bridge_service.list_records(tenant_b_principal) == []

    with pytest.raises(RecordNotFoundError):
        bridge_service.get_record(admin_principal, "ce_does_not_exist")


def test_audit_chain_tamper_detection(
    bridge_service: CloudEventsWorkflowBridgeService,
    sqlite_store: SQLiteFallbackStateStore,
    admin_principal: Principal,
) -> None:
    record = bridge_service.enqueue_event(admin_principal, _sample_request(idempotency_key="audit-1")).record
    bridge_service.poll_and_dispatch(admin_principal)

    ok_result = bridge_service.verify_audit_chain(admin_principal, record.record_id)
    assert ok_result.valid is True
    assert ok_result.checked_entries == 3

    entries = sqlite_store.get_audit_entries(record.record_id)
    target_entry_id = entries[1].entry_id

    # Tamper directly with the SQLite audit row
    conn = sqlite3.connect(sqlite_store.db_path)
    try:
        conn.execute(
            f"UPDATE {AUDIT_TABLE_NAME} SET details_json = ? WHERE entry_id = ?",
            ('{"worker_id":"evil-tamper"}', target_entry_id),
        )
        conn.commit()
    finally:
        conn.close()

    tampered_result = bridge_service.verify_audit_chain(admin_principal, record.record_id)
    assert tampered_result.valid is False
    assert tampered_result.broken_at_entry_id == target_entry_id
    assert tampered_result.reason is not None and "Tampered" in tampered_result.reason


def test_degraded_fallback_sqlite_retention_and_recovery(
    bridge_service: CloudEventsWorkflowBridgeService,
    fake_transport: FakeWebhookTransport,
    admin_principal: Principal,
    clock: MutableClock,
) -> None:
    record = bridge_service.enqueue_event(admin_principal, _sample_request(idempotency_key="degraded-1")).record
    fake_transport.scripted = [DeliveryTransportError("n8n connection refused")]

    batch = bridge_service.poll_and_dispatch(admin_principal)
    assert batch.degraded_mode == DegradedMode.DEGRADED_SQLITE_RETENTION
    assert batch.retried_count == 1
    assert batch.items[0].degraded_mode == DegradedMode.DEGRADED_SQLITE_RETENTION

    health_degraded = bridge_service.health_check()
    assert health_degraded.status == "degraded"
    assert health_degraded.store_ok is True
    assert health_degraded.degraded_mode == DegradedMode.DEGRADED_SQLITE_RETENTION
    assert health_degraded.pending_outbox_count == 1

    # Advance past backoff and recover when n8n comes back online
    clock.advance(10.0)
    recovered = bridge_service.poll_and_dispatch(admin_principal)
    assert recovered.delivered_count == 1
    assert recovered.degraded_mode == DegradedMode.NORMAL
    assert fake_transport.delivery_counts_by_ce_id[record.record_id] == 1

    health_ok = bridge_service.health_check()
    assert health_ok.status == "ok"
    assert health_ok.pending_outbox_count == 0


def test_otel_metrics_and_sse_streaming(
    bridge_service: CloudEventsWorkflowBridgeService,
    admin_principal: Principal,
) -> None:
    rec = bridge_service.enqueue_event(admin_principal, _sample_request(idempotency_key="sse-1")).record
    bridge_service.enqueue_event(admin_principal, _sample_request(idempotency_key="sse-1"))
    bridge_service.poll_and_dispatch(admin_principal)

    metrics = bridge_service.get_metrics_snapshot(admin_principal)
    assert metrics.enqueued_total == 1
    assert metrics.idempotent_replays_total == 1
    assert metrics.delivered_total == 1
    assert metrics.enqueue_latency_ms_p50 >= 0.0
    assert metrics.enqueue_latency_ms_max < ENQUEUE_SLA_MS
    assert metrics.otel_attributes["feature.id"] == FEATURE_ID
    assert metrics.otel_attributes["tenant.id"] == admin_principal.tenant_id

    frames = list(bridge_service.stream_events(admin_principal))
    assert len(frames) == 2
    assert f"id: {rec.record_id}" in frames[0]
    assert f"event: {CLOUDEVENT_TYPE}" in frames[0]
    assert "event: cloudevents.stream.complete" in frames[1]


def test_standalone_asgi_app_end_to_end(
    asgi_app: ASGIApp,
    admin_token: str,
    tenant_b_token: str,
    viewer_token: str,
) -> None:
    # Unauthenticated healthz
    status, _, body = invoke_asgi(asgi_app, method="GET", path=f"{ENDPOINT_PATH}/healthz")
    assert status == 200
    assert json.loads(body)["status"] == "ok"

    # Missing auth -> 401
    status, _, _ = invoke_asgi(asgi_app, method="GET", path=ENDPOINT_PATH)
    assert status == 401

    # Viewer cannot enqueue -> 403
    status, _, _ = invoke_asgi(
        asgi_app,
        method="POST",
        path=ENDPOINT_PATH,
        headers={"Authorization": f"Bearer {viewer_token}"},
        json_body={
            "workflow_key": "wf-1",
            "target_url": "https://n8n.test/hook",
            "idempotency_key": "asgi-viewer-1",
            "payload": {"k": "v"},
        },
    )
    assert status == 403

    # Enqueue with Idempotency-Key header -> 201
    enqueue_body = {
        "workflow_key": "wf-asgi",
        "target_url": "https://n8n.test/hook",
        "payload": {"item": 42},
    }
    status, _, body = invoke_asgi(
        asgi_app,
        method="POST",
        path=f"{ENDPOINT_PATH}/",
        headers={"Authorization": f"Bearer {admin_token}", "Idempotency-Key": "asgi-key-1"},
        json_body=enqueue_body,
    )
    assert status == 201
    created = json.loads(body)
    record_id = created["record"]["record_id"]
    assert created["replayed"] is False

    # Replay -> 200
    status, _, body = invoke_asgi(
        asgi_app,
        method="POST",
        path=ENDPOINT_PATH,
        headers={"Authorization": f"Bearer {admin_token}", "Idempotency-Key": "asgi-key-1"},
        json_body=enqueue_body,
    )
    assert status == 200
    assert json.loads(body)["replayed"] is True

    # Conflict -> 409
    status, _, _ = invoke_asgi(
        asgi_app,
        method="POST",
        path=ENDPOINT_PATH,
        headers={"Authorization": f"Bearer {admin_token}", "Idempotency-Key": "asgi-key-1"},
        json_body={"workflow_key": "wf-asgi", "target_url": "https://n8n.test/hook", "payload": {"item": 99}},
    )
    assert status == 409

    # Cross-tenant IDOR -> 403
    status, _, _ = invoke_asgi(
        asgi_app,
        method="GET",
        path=f"{ENDPOINT_PATH}/{record_id}/",
        headers={"Authorization": f"Bearer {tenant_b_token}"},
    )
    assert status == 403

    # Retrieve, dispatch, verify, metrics, SSE stream
    status, _, body = invoke_asgi(
        asgi_app,
        method="GET",
        path=f"{ENDPOINT_PATH}/{record_id}/",
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert status == 200
    assert json.loads(body)["record_id"] == record_id

    status, _, body = invoke_asgi(
        asgi_app,
        method="POST",
        path=f"{ENDPOINT_PATH}/dispatch",
        headers={"Authorization": f"Bearer {admin_token}"},
        json_body={"worker_id": "asgi-poller", "batch_size": 10},
    )
    assert status == 200
    assert json.loads(body)["delivered_count"] == 1

    status, _, body = invoke_asgi(
        asgi_app,
        method="GET",
        path=f"{ENDPOINT_PATH}/{record_id}/verify/",
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert status == 200
    assert json.loads(body)["valid"] is True

    status, _, body = invoke_asgi(
        asgi_app,
        method="GET",
        path=f"{ENDPOINT_PATH}/metrics",
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert status == 200
    assert json.loads(body)["delivered_total"] == 1

    status, headers, body = invoke_asgi(
        asgi_app,
        method="GET",
        path=f"{ENDPOINT_PATH}/stream",
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert status == 200
    assert "text/event-stream" in headers["content-type"]
    assert f"id: {record_id}" in body.decode("utf-8")

    # 404 & 405 checks
    status, _, _ = invoke_asgi(asgi_app, method="GET", path="/unknown/path")
    assert status == 404
    status, _, _ = invoke_asgi(
        asgi_app,
        method="DELETE",
        path=ENDPOINT_PATH,
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert status == 405


def test_sse_renderer_and_error_mapper() -> None:
    renderer = ServerSentEventRenderer()
    assert renderer.media_type == "text/event-stream"
    assert renderer.render(None) == b""
    assert renderer.render(b"raw") == b"raw"
    assert renderer.render("event: ping\n\n") == b"event: ping\n\n"
    assert b"event: message" in renderer.render({"ok": True})

    code, body = map_exception_to_http(RuntimeError("boom"))
    assert code == 500
    assert body["error"] == "internal_server_error"
    assert canonical_json_bytes({"b": 1, "a": 2}) == b'{"a":2,"b":1}'


def test_drf_viewset_and_spectacular_schema(
    bridge_service: CloudEventsWorkflowBridgeService,
    sqlite_store: SQLiteFallbackStateStore,
    thin_adapter: N8nCloudEventsThinAdapter,
    rbac_policy: LocalRBACPolicy,
    token_codec: HMACBearerTokenCodec,
    admin_token: str,
) -> None:
    django = pytest.importorskip("django")
    pytest.importorskip("rest_framework")

    from django.conf import settings as django_settings  # noqa: PLC0415

    if not django_settings.configured:
        django_settings.configure(
            SECRET_KEY="test-r07-f13-django-secret",
            DEBUG=True,
            ALLOWED_HOSTS=["*"],
            INSTALLED_APPS=[
                "django.contrib.contenttypes",
                "django.contrib.auth",
                "rest_framework",
            ],
            REST_FRAMEWORK={
                "DEFAULT_SCHEMA_CLASS": "drf_spectacular.openapi.AutoSchema",
                "UNAUTHENTICATED_USER": None,
            },
            DATABASES={"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}},
            ROOT_URLCONF="integrations.n8n.urls",
        )
        django.setup()

    from rest_framework.test import APIRequestFactory  # noqa: PLC0415

    api_module: Any = importlib.import_module("integrations.n8n.api")
    urls_module: Any = importlib.import_module("integrations.n8n.urls")

    api_module = importlib.reload(api_module)
    urls_module = importlib.reload(urls_module)

    assert api_module.DRF_AVAILABLE is True
    runtime = BridgeAPIRuntime(
        store=sqlite_store,
        adapter=thin_adapter,
        rbac_policy=rbac_policy,
        token_codec=token_codec,
        service=bridge_service,
    )

    class _BoundViewSet(api_module.CloudEventsWorkflowBridgeViewSet):
        pass

    _BoundViewSet.runtime = runtime
    patterns = urls_module.get_urlpatterns(_BoundViewSet)
    assert len(patterns) == 8

    factory = APIRequestFactory()
    auth_headers = {"HTTP_AUTHORIZATION": f"Bearer {admin_token}"}

    # Healthz
    health_view = _BoundViewSet.as_view({"get": "healthz"})
    health_resp = health_view(factory.get("/healthz/"))
    assert health_resp.status_code == 200
    assert health_resp.data["feature_id"] == FEATURE_ID

    # Create
    create_view = _BoundViewSet.as_view({"post": "create"})
    create_req = factory.post(
        "/",
        data={
            "workflow_key": "drf-wf",
            "target_url": "https://n8n.test/drf",
            "idempotency_key": "drf-idem-1",
            "payload": {"source": "drf"},
        },
        format="json",
        **auth_headers,
    )
    create_resp = create_view(create_req)
    assert create_resp.status_code == 201
    record_id = create_resp.data["record"]["record_id"]

    # Retrieve & Verify
    retrieve_view = _BoundViewSet.as_view({"get": "retrieve"})
    ret_resp = retrieve_view(factory.get(f"/{record_id}/", **auth_headers), record_id=record_id)
    assert ret_resp.status_code == 200

    verify_view = _BoundViewSet.as_view({"get": "verify"})
    ver_resp = verify_view(factory.get(f"/{record_id}/verify/", **auth_headers), record_id=record_id)
    assert ver_resp.status_code == 200
    assert ver_resp.data["valid"] is True

    # Dispatch & Metrics & Stream
    dispatch_view = _BoundViewSet.as_view({"post": "dispatch_batch"})
    disp_resp = dispatch_view(factory.post("/dispatch/", data={}, format="json", **auth_headers))
    assert disp_resp.status_code == 200
    assert disp_resp.data["delivered_count"] == 1

    stream_view = _BoundViewSet.as_view({"get": "stream"})
    stream_resp = stream_view(factory.get("/stream/", **auth_headers))
    assert stream_resp.status_code == 200
    streamed_text = b"".join(
        chunk.encode("utf-8") if isinstance(chunk, str) else chunk for chunk in stream_resp.streaming_content
    ).decode("utf-8")
    assert f"id: {record_id}" in streamed_text

    # drf-spectacular OpenAPI schema generation when installed
    try:
        from drf_spectacular.generators import SchemaGenerator  # noqa: PLC0415
    except ImportError:
        return

    generator = SchemaGenerator(patterns=patterns)
    schema = generator.get_schema(request=None, public=True)
    assert schema is not None
    assert "paths" in schema
    assert len(schema["paths"]) >= 4
