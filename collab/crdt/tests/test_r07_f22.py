from __future__ import annotations

import json
import importlib
from pathlib import Path
from typing import Any

import pytest

from .. import urls as crdt_urls
from ..api import (
    DRF_AVAILABLE,
    SPECTACULAR_AVAILABLE,
    R11CRDTMultiplayerViewSet,
    ServerSentEventRenderer,
    format_sse_events,
)
from ..auth import AuthPrincipal, HMACTokenAuth
from ..contracts import (
    CLOUDEVENT_TYPE,
    CONTRACT_ID,
    ENDPOINT_PATH,
    FEATURE_ID,
    OWNER_SERVICE,
    SLA_CONCURRENT_EDITORS,
    SLA_PROPAGATION_P95_MS,
    SQLITE_TABLE_NAME,
    AuthenticationError,
    CRDTOperationKind,
    IdempotencyConflictError,
    PermissionDeniedError,
    PresenceStatus,
    RelayMode,
    ResourceNotFoundError,
    Role,
    TenantIsolationError,
    build_cloud_event,
    get_contract_descriptor,
)
from ..r11_crdt_multiplayer_co_editing_presence_adapter import R11WebSocketRelayClient, SQLiteFallbackStateStore
from ..r11_crdt_multiplayer_co_editing_presence_schema import (
    CRDTCompactRequest,
    CRDTDeltaRequest,
    CRDTDeltaSyncRequest,
    CRDTOperation,
    CursorPosition,
    PresenceUpdateRequest,
    PropagationBenchmarkRequest,
)
from ..r11_crdt_multiplayer_co_editing_presence_service import (
    R11CRDTService,
    compute_state_hash,
    compute_state_vector,
    materialize_blocks,
    merge_operations,
)
from .conftest import ASGIInvoker


def _make_op(
    client_id: str,
    clock: int,
    *,
    kind: CRDTOperationKind = CRDTOperationKind.INSERT,
    block_id: str = "blk-1",
    position: int = 0,
    content: str = "hello",
    attributes: dict[str, Any] | None = None,
) -> CRDTOperation:
    return CRDTOperation(
        op_id=f"{client_id}:{clock}",
        client_id=client_id,
        clock=clock,
        kind=kind,
        block_id=block_id,
        position=position,
        content=content,
        attributes=attributes or {},
    )


def test_contract_descriptor_and_cloudevent() -> None:
    desc = get_contract_descriptor()
    assert desc.feature_id == FEATURE_ID == "R07-F22"
    assert desc.contract_id == CONTRACT_ID == "contracts.collab.yjs.ws.v1"
    assert desc.owner_service == OWNER_SERVICE == "R11"
    assert desc.endpoint == ENDPOINT_PATH
    assert desc.cloudevent_type == CLOUDEVENT_TYPE
    assert desc.sqlite_table == SQLITE_TABLE_NAME == "open_notion_collab_crdt_snapshots_f22"
    assert desc.sla_propagation_p95_ms == SLA_PROPAGATION_P95_MS == 40.0
    assert desc.sla_concurrent_editors == SLA_CONCURRENT_EDITORS == 25

    event = build_cloud_event(subject="document/doc-1", tenant_id="tenant-alpha", data={"version": 1})
    assert event.specversion == "1.0"
    assert event.type == CLOUDEVENT_TYPE
    assert event.tenant_id == "tenant-alpha"


def test_hmac_auth_validation_and_rbac(auth_handler: HMACTokenAuth) -> None:
    token = auth_handler.issue_token(
        subject="alice",
        tenant_id="tenant-a",
        workspace_id="ws-a",
        roles=(Role.VIEWER,),
        ttl_seconds=60,
        now_epoch=1_700_000_000,
    )
    principal = auth_handler.verify_token(token, now_epoch=1_700_000_030)
    assert principal.subject == "alice"
    assert principal.tenant_id == "tenant-a"

    with pytest.raises(AuthenticationError):
        auth_handler.verify_token(token, now_epoch=1_700_000_061)

    with pytest.raises(AuthenticationError):
        auth_handler.verify_token(f"{token}tampered")

    with pytest.raises(AuthenticationError):
        auth_handler.verify_token("not-a-valid-token")

    with pytest.raises(AuthenticationError):
        auth_handler.authenticate_header(None)

    with pytest.raises(AuthenticationError):
        auth_handler.authenticate_header("Basic abc123")

    with pytest.raises(TenantIsolationError):
        HMACTokenAuth.authorize_tenant(principal, "tenant-b")

    with pytest.raises(PermissionDeniedError):
        HMACTokenAuth.require_role(principal, (Role.EDITOR, Role.ADMIN))


def test_crdt_merge_commutative_associative_and_idempotent() -> None:
    op_a = _make_op("client-a", 1, content="Alpha ")
    op_b = _make_op("client-b", 1, content="Beta ")
    op_c = _make_op("client-a", 2, kind=CRDTOperationKind.UPDATE_ATTR, attributes={"bold": True})

    order_1 = merge_operations(merge_operations([op_a], [op_b]), [op_c])
    order_2 = merge_operations(merge_operations([op_c], [op_b]), [op_a])
    order_3 = merge_operations(order_1, [op_a, op_b, op_c])

    sv_1 = compute_state_vector(order_1)
    sv_2 = compute_state_vector(order_2)
    sv_3 = compute_state_vector(order_3)
    assert sv_1 == sv_2 == sv_3 == {"client-a": 2, "client-b": 1}

    blocks_1 = materialize_blocks(order_1)
    blocks_2 = materialize_blocks(order_2)
    blocks_3 = materialize_blocks(order_3)
    assert blocks_1 == blocks_2 == blocks_3
    hash_1 = compute_state_hash(blocks_1, sv_1)
    hash_2 = compute_state_hash(blocks_2, sv_2)
    hash_3 = compute_state_hash(blocks_3, sv_3)
    assert hash_1 == hash_2 == hash_3
    assert blocks_1["blk-1"]["attributes"] == {"bold": True}


def test_delta_sync_delete_and_compaction(
    crdt_service: R11CRDTService,
    principal_a: AuthPrincipal,
) -> None:
    req1 = CRDTDeltaRequest(
        tenant_id="tenant-alpha",
        workspace_id="ws-alpha",
        document_id="doc-sync-1",
        client_id="client-1",
        operations=[
            _make_op("client-1", 1, block_id="b1", position=0, content="Hello World"),
            _make_op("client-1", 2, block_id="b2", position=0, content="Temporary"),
        ],
    )
    snap1 = crdt_service.apply_delta(principal_a, req1)
    assert snap1.version == 1
    assert snap1.blocks["b1"]["content"] == "Hello World"

    req2 = CRDTDeltaRequest(
        tenant_id="tenant-alpha",
        workspace_id="ws-alpha",
        document_id="doc-sync-1",
        client_id="client-2",
        operations=[
            _make_op(
                "client-2",
                3,
                kind=CRDTOperationKind.DELETE,
                block_id="b1",
                position=5,
                content="",
                attributes={"length": 6},
            ),
            _make_op(
                "client-2",
                4,
                kind=CRDTOperationKind.DELETE,
                block_id="b2",
                position=0,
                content="",
                attributes={"delete_block": True},
            ),
        ],
    )
    snap2 = crdt_service.apply_delta(principal_a, req2)
    assert snap2.version == 2
    assert snap2.blocks["b1"]["content"] == "Hello"
    assert snap2.blocks["b2"]["deleted"] is True

    missing = crdt_service.compute_missing_delta(
        principal_a,
        CRDTDeltaSyncRequest(
            tenant_id="tenant-alpha",
            workspace_id="ws-alpha",
            document_id="doc-sync-1",
            client_state_vector={"client-1": 2},
        ),
    )
    assert missing.server_state_vector == {"client-1": 2, "client-2": 4}
    assert [op.op_id for op in missing.missing_operations] == ["client-2:3", "client-2:4"]

    compacted = crdt_service.compact_snapshot(
        principal_a,
        CRDTCompactRequest(
            tenant_id="tenant-alpha",
            workspace_id="ws-alpha",
            document_id="doc-sync-1",
            idempotency_key="compact-key-1",
        ),
    )
    assert compacted.compacted is True
    assert compacted.operation_count == 1
    assert "b2" not in compacted.blocks
    assert compacted.blocks["b1"]["content"] == "Hello"
    assert compacted.state_vector == {"client-1": 2, "client-2": 4}

    replayed_compact = crdt_service.compact_snapshot(
        principal_a,
        CRDTCompactRequest(
            tenant_id="tenant-alpha",
            workspace_id="ws-alpha",
            document_id="doc-sync-1",
            idempotency_key="compact-key-1",
        ),
    )
    assert replayed_compact.replayed is True
    assert replayed_compact.snapshot_id == compacted.snapshot_id


def test_idempotency_replay_and_409_conflict(
    crdt_service: R11CRDTService,
    principal_a: AuthPrincipal,
) -> None:
    req = CRDTDeltaRequest(
        tenant_id="tenant-alpha",
        workspace_id="ws-alpha",
        document_id="doc-idem",
        client_id="client-1",
        operations=[_make_op("client-1", 1, content="First")],
        idempotency_key="idem-001",
    )
    first = crdt_service.apply_delta(principal_a, req)
    assert first.replayed is False

    replay = crdt_service.apply_delta(principal_a, req)
    assert replay.replayed is True
    assert replay.snapshot_id == first.snapshot_id
    assert replay.state_hash == first.state_hash

    conflicting = CRDTDeltaRequest(
        tenant_id="tenant-alpha",
        workspace_id="ws-alpha",
        document_id="doc-idem",
        client_id="client-1",
        operations=[_make_op("client-1", 1, content="Different payload")],
        idempotency_key="idem-001",
    )
    with pytest.raises(IdempotencyConflictError) as exc_info:
        crdt_service.apply_delta(principal_a, conflicting)
    assert exc_info.value.status_code == 409


def test_cross_tenant_idor_returns_403(
    crdt_service: R11CRDTService,
    principal_a: AuthPrincipal,
    principal_b: AuthPrincipal,
    principal_viewer: AuthPrincipal,
) -> None:
    crdt_service.apply_delta(
        principal_a,
        CRDTDeltaRequest(
            tenant_id="tenant-alpha",
            workspace_id="ws-alpha",
            document_id="doc-secret",
            client_id="client-a",
            operations=[_make_op("client-a", 1, content="Confidential")],
        ),
    )
    with pytest.raises(TenantIsolationError) as exc_get:
        crdt_service.get_snapshot(principal_b, "tenant-alpha", "doc-secret")
    assert exc_get.value.status_code == 403

    with pytest.raises(TenantIsolationError) as exc_audit:
        crdt_service.verify_audit_chain(principal_b, "tenant-alpha")
    assert exc_audit.value.status_code == 403

    with pytest.raises(PermissionDeniedError) as exc_viewer:
        crdt_service.apply_delta(
            principal_viewer,
            CRDTDeltaRequest(
                tenant_id="tenant-alpha",
                workspace_id="ws-alpha",
                document_id="doc-secret",
                client_id="client-v",
                operations=[_make_op("client-v", 2, content="Unauthorized edit")],
            ),
        )
    assert exc_viewer.value.status_code == 403

    with pytest.raises(ResourceNotFoundError) as exc_nf:
        crdt_service.get_snapshot(principal_a, "tenant-alpha", "does-not-exist")
    assert exc_nf.value.status_code == 404


def test_presence_tracking_and_ttl_eviction(
    crdt_service: R11CRDTService,
    principal_a: AuthPrincipal,
) -> None:
    res1 = crdt_service.update_presence(
        principal_a,
        PresenceUpdateRequest(
            tenant_id="tenant-alpha",
            workspace_id="ws-alpha",
            document_id="doc-pres",
            client_id="c1",
            user_id="u1",
            display_name="Alice",
            cursor=CursorPosition(block_id="blk-1", offset=4, selection_end=9),
        ),
        now_ms=10_000,
    )
    assert res1.active_count == 1

    res2 = crdt_service.update_presence(
        principal_a,
        PresenceUpdateRequest(
            tenant_id="tenant-alpha",
            workspace_id="ws-alpha",
            document_id="doc-pres",
            client_id="c2",
            user_id="u2",
            display_name="Bob",
            status=PresenceStatus.IDLE,
        ),
        now_ms=12_000,
    )
    assert res2.active_count == 2

    res3 = crdt_service.get_presence(principal_a, "tenant-alpha", "doc-pres", now_ms=16_000)
    assert res3.active_count == 1
    assert res3.editors[0].client_id == "c2"

    res4 = crdt_service.remove_presence(principal_a, "tenant-alpha", "doc-pres", "c2", now_ms=16_100)
    assert res4.active_count == 0


def test_propagation_benchmark_25_editors_under_40ms_p95(
    crdt_service: R11CRDTService,
    principal_a: AuthPrincipal,
) -> None:
    result = crdt_service.run_propagation_benchmark(
        principal_a,
        PropagationBenchmarkRequest(
            tenant_id="tenant-alpha",
            workspace_id="ws-alpha",
            document_id="doc-bench-25",
            concurrent_editors=25,
            edits_per_editor=4,
        ),
    )
    assert result.concurrent_editors == 25
    assert result.total_edits == 100
    assert result.total_deliveries == 2400
    assert result.converged is True
    assert result.p95_ms < 40.0
    assert result.sla_met is True


def test_audit_hash_chain_and_tamper_detection(
    crdt_service: R11CRDTService,
    sqlite_store: SQLiteFallbackStateStore,
    principal_a: AuthPrincipal,
) -> None:
    for idx in range(1, 4):
        crdt_service.apply_delta(
            principal_a,
            CRDTDeltaRequest(
                tenant_id="tenant-alpha",
                workspace_id="ws-alpha",
                document_id="doc-audit",
                client_id="client-a",
                operations=[_make_op("client-a", idx, content=f"line-{idx}")],
            ),
        )
    entries = crdt_service.list_audit_entries(principal_a, "tenant-alpha")
    assert len(entries) >= 3

    valid_res = crdt_service.verify_audit_chain(principal_a, "tenant-alpha")
    assert valid_res.valid is True
    assert valid_res.checked_entries == len(entries)
    assert valid_res.broken_at_seq is None

    target_seq = entries[1].seq
    with sqlite_store._conn:
        sqlite_store._conn.execute(
            "UPDATE open_notion_collab_crdt_audit_f22 SET payload_hash = ? WHERE seq = ?",
            ("tampered-hash-value", target_seq),
        )

    tampered_res = crdt_service.verify_audit_chain(principal_a, "tenant-alpha")
    assert tampered_res.valid is False
    assert tampered_res.broken_at_seq == target_seq
    assert tampered_res.reason == "entry_hash_tampered"


def test_degraded_sqlite_fallback_and_persistence_reload(
    tmp_path: Path,
    principal_a: AuthPrincipal,
) -> None:
    db_file = str(tmp_path / "degraded_fallback.sqlite3")
    store_1 = SQLiteFallbackStateStore(db_path=db_file)
    relay_down = R11WebSocketRelayClient(available=False)
    service_1 = R11CRDTService(store=store_1, relay=relay_down)

    snap = service_1.apply_delta(
        principal_a,
        CRDTDeltaRequest(
            tenant_id="tenant-alpha",
            workspace_id="ws-alpha",
            document_id="doc-offline",
            client_id="client-offline",
            operations=[_make_op("client-offline", 1, content="Saved while relay down")],
        ),
    )
    assert snap.relay_mode == RelayMode.DEGRADED_SQLITE
    assert snap.blocks["blk-1"]["content"] == "Saved while relay down"
    store_1.close()

    store_2 = SQLiteFallbackStateStore(db_path=db_file)
    service_2 = R11CRDTService(store=store_2, relay=R11WebSocketRelayClient(available=True))
    reloaded = service_2.get_snapshot(principal_a, "tenant-alpha", "doc-offline")
    assert reloaded.state_hash == snap.state_hash
    assert reloaded.blocks["blk-1"]["content"] == "Saved while relay down"
    store_2.close()


def test_sse_renderer_and_cloudevents_formatting() -> None:
    renderer = ServerSentEventRenderer()
    assert renderer.media_type == "text/event-stream"
    assert renderer.format == "sse"

    ev = build_cloud_event(subject="document/doc-sse", tenant_id="tenant-alpha", data={"version": 1})
    rendered = renderer.render([ev]).decode("utf-8")
    assert f"event: {CLOUDEVENT_TYPE}" in rendered
    assert f"id: {ev.id}" in rendered
    assert '"version":1' in rendered

    empty_sse = format_sse_events([])
    assert FEATURE_ID in empty_sse
    assert renderer.render(b"raw-bytes") == b"raw-bytes"
    assert renderer.render("raw-str") == b"raw-str"
    assert b'"ok": true' in renderer.render({"ok": True})


def test_standalone_asgi_end_to_end(
    invoke_asgi: ASGIInvoker,
    tenant_a_token: str,
    tenant_b_token: str,
) -> None:
    auth_a = {"Authorization": f"Bearer {tenant_a_token}"}
    auth_b = {"Authorization": f"Bearer {tenant_b_token}"}

    status_h, _, body_h = invoke_asgi("GET", f"{ENDPOINT_PATH}/health")
    assert status_h == 200
    assert json.loads(body_h)["feature_id"] == FEATURE_ID

    status_c, _, body_c = invoke_asgi("GET", f"{ENDPOINT_PATH}/contract")
    assert status_c == 200
    assert json.loads(body_c)["contract_id"] == CONTRACT_ID

    status_unauth, _, _ = invoke_asgi("POST", f"{ENDPOINT_PATH}/delta", body={})
    assert status_unauth == 401

    delta_payload: dict[str, Any] = {
        "tenant_id": "tenant-alpha",
        "workspace_id": "ws-alpha",
        "document_id": "doc-asgi-1",
        "client_id": "cli-1",
        "operations": [
            {
                "op_id": "cli-1:1",
                "client_id": "cli-1",
                "clock": 1,
                "kind": "insert",
                "block_id": "b1",
                "position": 0,
                "content": "ASGI CRDT",
            }
        ],
    }
    status_d, _, body_d = invoke_asgi(
        "POST",
        f"{ENDPOINT_PATH}/delta",
        body=delta_payload,
        headers={**auth_a, "Idempotency-Key": "asgi-idem-1"},
    )
    assert status_d == 200
    assert json.loads(body_d)["blocks"]["b1"]["content"] == "ASGI CRDT"

    bad_delta = dict(delta_payload)
    bad_delta["operations"] = [
        {
            "op_id": "cli-1:1",
            "client_id": "cli-1",
            "clock": 1,
            "kind": "insert",
            "block_id": "b1",
            "position": 0,
            "content": "Conflict",
        }
    ]
    status_409, _, _ = invoke_asgi(
        "POST",
        f"{ENDPOINT_PATH}/delta",
        body=bad_delta,
        headers={**auth_a, "Idempotency-Key": "asgi-idem-1"},
    )
    assert status_409 == 409

    status_403, _, _ = invoke_asgi(
        "GET",
        f"{ENDPOINT_PATH}/snapshots/doc-asgi-1",
        headers=auth_b,
        query_string="tenant_id=tenant-alpha",
    )
    assert status_403 == 403

    status_list, _, body_list = invoke_asgi("GET", f"{ENDPOINT_PATH}/snapshots", headers=auth_a)
    assert status_list == 200
    assert len(json.loads(body_list)["snapshots"]) == 1

    status_get, _, body_get = invoke_asgi("GET", f"{ENDPOINT_PATH}/snapshots/doc-asgi-1", headers=auth_a)
    assert status_get == 200
    assert json.loads(body_get)["document_id"] == "doc-asgi-1"

    status_sync, _, body_sync = invoke_asgi(
        "POST",
        f"{ENDPOINT_PATH}/sync",
        body={
            "tenant_id": "tenant-alpha",
            "workspace_id": "ws-alpha",
            "document_id": "doc-asgi-1",
            "client_state_vector": {},
        },
        headers=auth_a,
    )
    assert status_sync == 200
    assert len(json.loads(body_sync)["missing_operations"]) == 1

    status_cmp, _, body_cmp = invoke_asgi(
        "POST",
        f"{ENDPOINT_PATH}/compact",
        body={
            "tenant_id": "tenant-alpha",
            "workspace_id": "ws-alpha",
            "document_id": "doc-asgi-1",
        },
        headers=auth_a,
    )
    assert status_cmp == 200
    assert json.loads(body_cmp)["compacted"] is True

    status_pp, _, body_pp = invoke_asgi(
        "POST",
        f"{ENDPOINT_PATH}/presence",
        body={
            "tenant_id": "tenant-alpha",
            "workspace_id": "ws-alpha",
            "document_id": "doc-asgi-1",
            "client_id": "cli-1",
            "user_id": "user-alice",
            "display_name": "Alice",
        },
        headers=auth_a,
    )
    assert status_pp == 200
    assert json.loads(body_pp)["active_count"] == 1

    status_pg, _, body_pg = invoke_asgi(
        "GET",
        f"{ENDPOINT_PATH}/presence",
        headers=auth_a,
        query_string="document_id=doc-asgi-1",
    )
    assert status_pg == 200
    assert json.loads(body_pg)["active_count"] == 1

    status_pd, _, body_pd = invoke_asgi(
        "DELETE",
        f"{ENDPOINT_PATH}/presence",
        headers=auth_a,
        query_string="document_id=doc-asgi-1&client_id=cli-1",
    )
    assert status_pd == 200
    assert json.loads(body_pd)["active_count"] == 0

    status_b, _, body_b = invoke_asgi(
        "POST",
        f"{ENDPOINT_PATH}/benchmark",
        body={
            "tenant_id": "tenant-alpha",
            "workspace_id": "ws-alpha",
            "document_id": "doc-bench-asgi",
            "concurrent_editors": 25,
            "edits_per_editor": 2,
        },
        headers=auth_a,
    )
    assert status_b == 200
    bench_json = json.loads(body_b)
    assert bench_json["sla_met"] is True
    assert bench_json["p95_ms"] < 40.0

    status_a, _, body_a = invoke_asgi("GET", f"{ENDPOINT_PATH}/audit", headers=auth_a)
    assert status_a == 200
    assert len(json.loads(body_a)["entries"]) >= 3

    status_av, _, body_av = invoke_asgi("GET", f"{ENDPOINT_PATH}/audit/verify", headers=auth_a)
    assert status_av == 200
    assert json.loads(body_av)["valid"] is True

    status_m, _, body_m = invoke_asgi("GET", f"{ENDPOINT_PATH}/metrics", headers=auth_a)
    assert status_m == 200
    assert json.loads(body_m)["counters"]["crdt.deltas.applied"] >= 1

    status_ev, headers_ev, body_ev = invoke_asgi("GET", f"{ENDPOINT_PATH}/events", headers=auth_a)
    assert status_ev == 200
    assert headers_ev["content-type"] == "text/event-stream"
    assert CLOUDEVENT_TYPE in body_ev.decode("utf-8")

    status_422, _, _ = invoke_asgi("POST", f"{ENDPOINT_PATH}/delta", body={"bad": "data"}, headers=auth_a)
    assert status_422 == 422

    status_404, _, _ = invoke_asgi("GET", f"{ENDPOINT_PATH}/unknown-route", headers=auth_a)
    assert status_404 == 404


class _StubRequest:
    def __init__(
        self,
        *,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        data: dict[str, Any] | None = None,
        query_params: dict[str, str] | None = None,
    ) -> None:
        self.method = method
        self.headers = headers or {}
        self.META: dict[str, str] = {}
        self.data = data or {}
        self.query_params = query_params or {}


def test_drf_viewset_and_urls_and_spectacular_compatibility(
    crdt_service: R11CRDTService,
    auth_handler: HMACTokenAuth,
    tenant_a_token: str,
) -> None:
    viewset = R11CRDTMultiplayerViewSet()
    viewset.service = crdt_service
    viewset.auth_handler = auth_handler

    def _extract_status(resp: Any) -> int:
        if isinstance(resp, dict):
            return int(resp["status"])
        return int(resp.status_code)

    headers = {"Authorization": f"Bearer {tenant_a_token}"}
    assert _extract_status(viewset.health(_StubRequest())) == 200
    assert _extract_status(viewset.contract(_StubRequest())) == 200
    assert (
        _extract_status(
            viewset.apply_delta(
                _StubRequest(
                    method="POST",
                    headers=headers,
                    data={
                        "tenant_id": "tenant-alpha",
                        "workspace_id": "ws-alpha",
                        "document_id": "doc-vs-1",
                        "client_id": "cli-vs",
                        "operations": [
                            {
                                "op_id": "cli-vs:1",
                                "client_id": "cli-vs",
                                "clock": 1,
                                "kind": "insert",
                                "block_id": "b1",
                                "position": 0,
                                "content": "ViewSet OK",
                            }
                        ],
                    },
                )
            )
        )
        == 200
    )
    assert _extract_status(viewset.list(_StubRequest(headers=headers))) == 200
    assert _extract_status(viewset.retrieve(_StubRequest(headers=headers), pk="doc-vs-1")) == 200
    assert (
        _extract_status(
            viewset.sync_delta(
                _StubRequest(
                    method="POST",
                    headers=headers,
                    data={
                        "tenant_id": "tenant-alpha",
                        "workspace_id": "ws-alpha",
                        "document_id": "doc-vs-1",
                        "client_state_vector": {},
                    },
                )
            )
        )
        == 200
    )
    assert (
        _extract_status(
            viewset.compact(
                _StubRequest(
                    method="POST",
                    headers=headers,
                    data={
                        "tenant_id": "tenant-alpha",
                        "workspace_id": "ws-alpha",
                        "document_id": "doc-vs-1",
                    },
                )
            )
        )
        == 200
    )
    assert (
        _extract_status(
            viewset.presence(
                _StubRequest(
                    method="POST",
                    headers=headers,
                    data={
                        "tenant_id": "tenant-alpha",
                        "workspace_id": "ws-alpha",
                        "document_id": "doc-vs-1",
                        "client_id": "cli-vs",
                        "user_id": "u1",
                        "display_name": "Alice",
                    },
                )
            )
        )
        == 200
    )
    assert (
        _extract_status(
            viewset.presence(_StubRequest(method="GET", headers=headers, query_params={"document_id": "doc-vs-1"}))
        )
        == 200
    )
    assert (
        _extract_status(
            viewset.presence(
                _StubRequest(
                    method="DELETE",
                    headers=headers,
                    query_params={"document_id": "doc-vs-1", "client_id": "cli-vs"},
                )
            )
        )
        == 200
    )
    assert (
        _extract_status(
            viewset.benchmark(
                _StubRequest(
                    method="POST",
                    headers=headers,
                    data={
                        "tenant_id": "tenant-alpha",
                        "workspace_id": "ws-alpha",
                        "document_id": "doc-vs-bench",
                        "concurrent_editors": 25,
                        "edits_per_editor": 2,
                    },
                )
            )
        )
        == 200
    )
    assert _extract_status(viewset.audit(_StubRequest(headers=headers))) == 200
    assert _extract_status(viewset.audit_verify(_StubRequest(headers=headers))) == 200
    assert _extract_status(viewset.metrics(_StubRequest(headers=headers))) == 200
    assert _extract_status(viewset.events(_StubRequest(headers=headers))) == 200
    assert _extract_status(viewset.list(_StubRequest())) == 401

    assert isinstance(crdt_urls.urlpatterns, list)
    assert crdt_urls.ENDPOINT_PREFIX == ENDPOINT_PATH.lstrip("/")
    if DRF_AVAILABLE and SPECTACULAR_AVAILABLE:
        spec_mod = importlib.import_module("drf_spectacular.generators")
        generator = spec_mod.SchemaGenerator(patterns=crdt_urls.urlpatterns)
        schema = generator.get_schema(request=None, public=True)
        assert isinstance(schema, dict)
