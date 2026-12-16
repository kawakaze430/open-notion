from __future__ import annotations

import math
import time
from typing import Any

from fastapi.testclient import TestClient

from core.per_tenant.api import create_standalone_asgi_app
from core.per_tenant.auth import LocalRBACPolicy
from core.per_tenant.per_tenant_ai_cost_margin_finops_adapter import (
    FALLBACK_SWITCHOVER_BUDGET_MS,
    PerTenantFinOpsAdapter,
    PoolDegradedError,
    RealtimeSessionHub,
    SQLiteFallbackStateStore,
    decode_binary_frame,
    encode_binary_frame,
)
from core.per_tenant.per_tenant_ai_cost_margin_finops_schema import (
    BASE_ROUTE_PATH,
    BINARY_FRAME_VERSION,
    DOMAIN_EVENT_TYPE,
    BinaryFrameEnvelope,
    BinaryFrameType,
    ReconnectCatchupRequest,
    StateStatus,
)
from core.per_tenant.per_tenant_ai_cost_margin_finops_service import PerTenantFinOpsService
from core.per_tenant.tests.conftest import (
    TENANT_ALPHA,
    TOKEN_ALPHA_READER,
    TOKEN_ALPHA_WRITER,
    TOKEN_BETA_WRITER,
    InMemoryPersistence,
    make_delta_entry,
    make_pending_record,
    make_sync_request,
)


def _auth_headers(token: str, *, tenant_id: str | None = None, idempotency_key: str | None = None) -> dict[str, str]:
    headers = {"Authorization": f"Bearer {token}"}
    if tenant_id is not None:
        headers["X-Tenant-Id"] = tenant_id
    if idempotency_key is not None:
        headers["Idempotency-Key"] = idempotency_key
    return headers


def _build_api_client(
    finops_service: PerTenantFinOpsService,
    rbac_policy: LocalRBACPolicy,
    session_hub: RealtimeSessionHub,
) -> TestClient:
    app = create_standalone_asgi_app(
        service=finops_service,
        rbac_policy=rbac_policy,
        session_hub=session_hub,
    )
    return TestClient(app)


def test_asgi_http_crud_idempotency_sse_and_security(
    finops_service: PerTenantFinOpsService,
    in_memory_persistence: InMemoryPersistence,
    rbac_policy: LocalRBACPolicy,
    session_hub: RealtimeSessionHub,
) -> None:
    """Full FastAPI ASGI test: POST 201/200/409/422, SSE, snapshot, catchup, list/detail/stream, transition, healthz, 401/403."""
    client = _build_api_client(finops_service, rbac_policy, session_hub)
    base = BASE_ROUTE_PATH.rstrip("/")

    # Healthz is reachable without auth.
    hz = client.get(f"{base}/healthz")
    assert hz.status_code == 200
    assert "status" in hz.json()
    assert "active_ws_sessions" in hz.json()

    # Unauthenticated request -> 401.
    unauth = client.get(base)
    assert unauth.status_code == 401

    # Read-only principal denied POST -> 403.
    payload = make_sync_request(
        sync_batch_id="batch-asgi-1",
        deltas=[make_delta_entry(delta_id="d-asgi-1", node_id="node-api", lamport_clock=1)],
    ).model_dump(mode="json")
    ro_resp = client.post(
        base,
        json=payload,
        headers=_auth_headers(TOKEN_ALPHA_READER, tenant_id=TENANT_ALPHA, idempotency_key="idem-ro-1"),
    )
    assert ro_resp.status_code == 403

    # Cross-tenant IDOR -> 403.
    idor_resp = client.get(
        base,
        params={"tenant_id": TENANT_ALPHA},
        headers=_auth_headers(TOKEN_BETA_WRITER),
    )
    assert idor_resp.status_code == 403

    # Validation failure (invalid schema_version) -> 422.
    bad_payload = {**payload, "schema_version": "v1"}
    bad_resp = client.post(
        base,
        json=bad_payload,
        headers=_auth_headers(TOKEN_ALPHA_WRITER, tenant_id=TENANT_ALPHA, idempotency_key="idem-bad-ver"),
    )
    assert bad_resp.status_code == 422

    # First POST -> 201 Created.
    created = client.post(
        base,
        json=payload,
        headers=_auth_headers(TOKEN_ALPHA_WRITER, tenant_id=TENANT_ALPHA, idempotency_key="idem-asgi-1"),
    )
    assert created.status_code == 201
    created_body = created.json()
    record_id = created_body["id"]
    assert created_body["tenant_id"] == TENANT_ALPHA
    assert created_body["idempotent_replay"] is False

    # Replay POST -> 200 OK.
    replayed = client.post(
        base,
        json=payload,
        headers=_auth_headers(TOKEN_ALPHA_WRITER, tenant_id=TENANT_ALPHA, idempotency_key="idem-asgi-1"),
    )
    assert replayed.status_code == 200
    assert replayed.json()["id"] == record_id
    assert replayed.json()["idempotent_replay"] is True

    # Conflicting payload on same Idempotency-Key -> 409 Conflict.
    conflict_payload = make_sync_request(
        sync_batch_id="batch-asgi-conflict",
        deltas=[make_delta_entry(delta_id="d-asgi-conflict", node_id="node-api", lamport_clock=2, cost_usd=0.99)],
    ).model_dump(mode="json")
    conflict = client.post(
        base,
        json=conflict_payload,
        headers=_auth_headers(TOKEN_ALPHA_WRITER, tenant_id=TENANT_ALPHA, idempotency_key="idem-asgi-1"),
    )
    assert conflict.status_code == 409

    # SSE POST streaming emits domain event type.
    sse_payload = make_sync_request(
        sync_batch_id="batch-asgi-sse",
        deltas=[make_delta_entry(delta_id="d-asgi-sse", node_id="node-api", lamport_clock=3)],
    ).model_dump(mode="json")
    sse_headers = {
        **_auth_headers(TOKEN_ALPHA_WRITER, tenant_id=TENANT_ALPHA, idempotency_key="idem-asgi-sse"),
        "Accept": "text/event-stream",
    }
    sse_resp = client.post(base, json=sse_payload, headers=sse_headers)
    assert sse_resp.status_code == 200
    assert "text/event-stream" in sse_resp.headers["content-type"]
    assert DOMAIN_EVENT_TYPE in sse_resp.text

    # GET /snapshot.
    snap_resp = client.get(f"{base}/snapshot", headers=_auth_headers(TOKEN_ALPHA_READER))
    assert snap_resp.status_code == 200
    assert snap_resp.json()["tenant_id"] == TENANT_ALPHA

    # POST /catchup.
    catchup_resp = client.post(
        f"{base}/catchup",
        json={"since_lamport": 0, "client_vector_clock": {}, "limit": 100},
        headers=_auth_headers(TOKEN_ALPHA_READER, tenant_id=TENANT_ALPHA),
    )
    assert catchup_resp.status_code == 200
    assert catchup_resp.json()["tenant_id"] == TENANT_ALPHA

    # GET list & detail & record stream.
    list_resp = client.get(base, headers=_auth_headers(TOKEN_ALPHA_READER))
    assert list_resp.status_code == 200
    assert list_resp.json()["count"] >= 1

    detail_resp = client.get(f"{base}/{record_id}", headers=_auth_headers(TOKEN_ALPHA_READER))
    assert detail_resp.status_code == 200
    assert detail_resp.json()["id"] == record_id

    stream_resp = client.get(f"{base}/{record_id}/stream", headers=_auth_headers(TOKEN_ALPHA_READER))
    assert stream_resp.status_code == 200
    assert "text/event-stream" in stream_resp.headers["content-type"]

    # POST /{id}/transition on a synthetic PENDING record.
    pending = make_pending_record(tenant_id=TENANT_ALPHA, idempotency_key="idem-asgi-tr", record_id="rec-asgi-tr")
    in_memory_persistence.save_record(pending)
    tr_resp = client.post(
        f"{base}/{pending.id}/transition",
        json={"target_status": StateStatus.VALIDATED.value, "reason": "api_validated"},
        headers=_auth_headers(TOKEN_ALPHA_WRITER, tenant_id=TENANT_ALPHA),
    )
    assert tr_resp.status_code == 200
    assert tr_resp.json()["status"] == StateStatus.VALIDATED.value


def test_asgi_binary_websocket_protocol(
    finops_service: PerTenantFinOpsService,
    rbac_policy: LocalRBACPolicy,
    session_hub: RealtimeSessionHub,
) -> None:
    """Verify real ASGI WebSocket binary frame flow: SNAPSHOT_SYNC, DELTA_PUSH->DELTA_ACK, RECONNECT_CATCHUP, HEARTBEAT."""
    client = _build_api_client(finops_service, rbac_policy, session_hub)
    ws_url = f"{BASE_ROUTE_PATH.rstrip('/')}/ws?token={TOKEN_ALPHA_WRITER}&tenant_id={TENANT_ALPHA}&session_id=ws-s1"

    with client.websocket_connect(ws_url) as ws:
        # 1. Initial SNAPSHOT_SYNC frame on connect.
        initial_frame = decode_binary_frame(ws.receive_bytes())
        assert initial_frame.frame_type == BinaryFrameType.SNAPSHOT_SYNC
        assert initial_frame.tenant_id == TENANT_ALPHA

        # 2. Send DELTA_PUSH -> receive broadcasted frame + DELTA_ACK.
        push_envelope = BinaryFrameEnvelope(
            version=BINARY_FRAME_VERSION,
            frame_type=BinaryFrameType.DELTA_PUSH,
            tenant_id=TENANT_ALPHA,
            session_id="ws-s1",
            lamport_clock=5,
            vector_clock={"ws-s1": 5},
            payload={
                "delta_id": "ws-d1",
                "node_id": "ws-s1",
                "lamport_clock": 5,
                "vector_clock": {"ws-s1": 5},
                "model_id": "gpt-4o",
                "provider": "openai",
                "input_tokens": 100,
                "output_tokens": 50,
                "cost_usd": 0.05,
                "revenue_usd": 0.12,
            },
        )
        ws.send_bytes(encode_binary_frame(push_envelope))
        received_types: set[BinaryFrameType] = set()
        for _ in range(2):
            frame = decode_binary_frame(ws.receive_bytes())
            received_types.add(frame.frame_type)
            if BinaryFrameType.DELTA_ACK in received_types:
                break
        assert BinaryFrameType.DELTA_ACK in received_types

        # 3. Send HEARTBEAT -> receive HEARTBEAT.
        hb_envelope = BinaryFrameEnvelope(
            version=BINARY_FRAME_VERSION,
            frame_type=BinaryFrameType.HEARTBEAT,
            tenant_id=TENANT_ALPHA,
            session_id="ws-s1",
            lamport_clock=5,
            vector_clock={"ws-s1": 5},
            payload={"ping": True},
        )
        ws.send_bytes(encode_binary_frame(hb_envelope))
        hb_reply = decode_binary_frame(ws.receive_bytes())
        while hb_reply.frame_type == BinaryFrameType.DELTA_PUSH:
            hb_reply = decode_binary_frame(ws.receive_bytes())
        assert hb_reply.frame_type == BinaryFrameType.HEARTBEAT
        assert hb_reply.payload.get("status") == "alive"

        # 4. Send RECONNECT_CATCHUP -> receive RECONNECT_CATCHUP.
        catchup_envelope = BinaryFrameEnvelope(
            version=BINARY_FRAME_VERSION,
            frame_type=BinaryFrameType.RECONNECT_CATCHUP,
            tenant_id=TENANT_ALPHA,
            session_id="ws-s1",
            lamport_clock=0,
            vector_clock={},
            payload={"since_lamport": 0, "since_lamport_clock": 0},
        )
        ws.send_bytes(encode_binary_frame(catchup_envelope))
        catchup_reply = decode_binary_frame(ws.receive_bytes())
        assert catchup_reply.frame_type == BinaryFrameType.RECONNECT_CATCHUP
        assert catchup_reply.tenant_id == TENANT_ALPHA


def test_sla_p95_state_propagation_under_45ms_across_50_concurrent_sessions(
    in_memory_persistence: InMemoryPersistence,
) -> None:
    """SLA 1: P95 state propagation < 45ms across 50 concurrent sessions, all 50 receive every frame."""
    hub = RealtimeSessionHub(default_queue_size=64)
    svc = PerTenantFinOpsService(persistence=in_memory_persistence, session_hub=hub)

    session_queues = [hub.register_sync_session(TENANT_ALPHA, f"sla-sess-{i:02d}") for i in range(50)]
    assert hub.active_session_count(TENANT_ALPHA) == 50

    latencies_ms: list[float] = []
    iterations = 20
    for step in range(1, iterations + 1):
        req = make_sync_request(
            sync_batch_id=f"batch-sla-prop-{step}",
            deltas=[
                make_delta_entry(
                    delta_id=f"d-sla-prop-{step}",
                    node_id="node-sla",
                    lamport_clock=step,
                    vector_clock={"node-sla": step},
                )
            ],
        )
        start = time.perf_counter()
        svc.execute_sync(TENANT_ALPHA, f"idem-sla-prop-{step}", req)
        for q in session_queues:
            frame = decode_binary_frame(q.get(timeout=1.0))
            assert frame.frame_type == BinaryFrameType.SNAPSHOT_SYNC
            assert frame.lamport_clock == step
        latencies_ms.append((time.perf_counter() - start) * 1000.0)

    latencies_ms.sort()
    p95_index = min(len(latencies_ms) - 1, math.ceil(0.95 * len(latencies_ms)) - 1)
    p95_ms = latencies_ms[p95_index]
    assert p95_ms < 45.0, f"P95 propagation latency {p95_ms:.2f}ms exceeded 45ms SLA"


def test_sla_reconnect_delta_catchup_under_250ms_for_200_deltas(
    finops_service: PerTenantFinOpsService,
) -> None:
    """SLA 2: Reconnect delta catch-up for 200 deltas completes in < 250ms and returns all 200 deltas."""
    deltas = [
        make_delta_entry(
            delta_id=f"d-catchup-{i:03d}",
            node_id=f"node-{i % 4}",
            lamport_clock=i + 1,
            vector_clock={f"node-{i % 4}": (i // 4) + 1},
            cost_usd=0.002,
            revenue_usd=0.01,
        )
        for i in range(200)
    ]
    req = make_sync_request(sync_batch_id="batch-sla-200", deltas=deltas)
    finops_service.execute_sync(TENANT_ALPHA, "idem-sla-200", req)

    start = time.perf_counter()
    catchup = finops_service.reconnect_catchup(
        TENANT_ALPHA,
        ReconnectCatchupRequest(since_lamport=0, client_vector_clock={}, limit=500),
    )
    elapsed_ms = (time.perf_counter() - start) * 1000.0

    assert elapsed_ms < 250.0, f"Reconnect catch-up took {elapsed_ms:.2f}ms (SLA < 250ms)"
    assert len(catchup.missed_deltas) == 200
    assert catchup.catchup_complete is True


def test_sla_fallback_switchover_under_500ms_under_degraded_pool_failure(
    sqlite_store: SQLiteFallbackStateStore,
) -> None:
    """SLA 3: Fallback switchover under simulated degraded pool failure completes in < 500ms."""

    class _DegradedPool:
        def upsert_record(self, record: Any) -> Any:
            raise PoolDegradedError("Simulated primary pool outage")

        def get_record(self, tenant_id: str, record_id: str) -> Any:
            raise PoolDegradedError("Simulated primary pool outage")

        def get_by_idempotency_key(self, tenant_id: str, idempotency_key: str) -> Any:
            raise PoolDegradedError("Simulated primary pool outage")

        def list_records(self, tenant_id: str, limit: int = 50, offset: int = 0) -> Any:
            raise PoolDegradedError("Simulated primary pool outage")

        def get_latest_audit_checksum(self, tenant_id: str) -> str:
            raise PoolDegradedError("Simulated primary pool outage")

        def append_domain_event(self, event: Any) -> None:
            raise PoolDegradedError("Simulated primary pool outage")

        def list_domain_events(self, tenant_id: str, limit: int = 100) -> Any:
            raise PoolDegradedError("Simulated primary pool outage")

        def ping(self) -> bool:
            return False

    adapter = PerTenantFinOpsAdapter(primary_backend=_DegradedPool(), fallback_store=sqlite_store)
    record = make_pending_record(tenant_id=TENANT_ALPHA, idempotency_key="idem-sla-fallback")

    start = time.perf_counter()
    saved = adapter.upsert_record(record)
    elapsed_ms = (time.perf_counter() - start) * 1000.0

    assert saved.degraded_fallback_used is True
    assert elapsed_ms < FALLBACK_SWITCHOVER_BUDGET_MS
    assert adapter.last_switchover_ms < FALLBACK_SWITCHOVER_BUDGET_MS
