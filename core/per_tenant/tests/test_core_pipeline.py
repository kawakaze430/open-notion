from __future__ import annotations

import asyncio
from typing import Any

import pytest

from pydantic import ValidationError

from core.per_tenant.per_tenant_ai_cost_margin_finops_adapter import RealtimeSessionHub
from core.per_tenant.per_tenant_ai_cost_margin_finops_schema import (
    ALLOWED_STATE_TRANSITIONS,
    DOMAIN_EVENT_TYPE,
    GENESIS_AUDIT_CHECKSUM,
    ChecksumVerificationError,
    FinOpsDeltaEntry,
    FinOpsError,
    FinOpsSyncRequest,
    FlagEvalRequestV1,
    IdempotencyConflictError,
    InvalidStateTransitionError,
    ReconnectCatchupRequest,
    RecordNotFoundError,
    StateStatus,
    TenantAuthorizationError,
)
from core.per_tenant.per_tenant_ai_cost_margin_finops_service import (
    ConflictFreeDeltaReconciler,
    LocalFeatureFlagEvaluator,
    PerTenantFinOpsService,
    VectorClock,
    canonical_json,
    compute_payload_sha256,
    verify_audit_chain,
)
from core.per_tenant.tests.conftest import (
    TENANT_ALPHA,
    TENANT_BETA,
    InMemoryPersistence,
    make_delta_entry,
    make_pending_record,
    make_sync_request,
)


def test_fr01_idempotent_replay_conflict_and_cross_tenant_isolation(
    finops_service: PerTenantFinOpsService,
) -> None:
    """FR01: identical key+payload replays; differing payload -> 409; cross-tenant key is isolated."""
    delta = make_delta_entry(delta_id="d-fr01-1", node_id="node-a", lamport_clock=1)
    req = make_sync_request(sync_batch_id="batch-fr01-1", deltas=[delta])

    first = finops_service.execute_sync(TENANT_ALPHA, "idem-fr01-key", req, correlation_id="corr-1")
    assert first.idempotent_replay is False
    assert first.status == StateStatus.COMPLETED
    assert first.domain_event.event_type == DOMAIN_EVENT_TYPE

    # Identical key + identical payload replays deterministically.
    replay = finops_service.execute_sync(TENANT_ALPHA, "idem-fr01-key", req, correlation_id="corr-2")
    assert replay.idempotent_replay is True
    assert replay.id == first.id
    assert replay.audit_checksum == first.audit_checksum
    assert replay.snapshot.snapshot_checksum == first.snapshot.snapshot_checksum

    # Same key + differing payload -> 409 IdempotencyConflictError.
    different_req = make_sync_request(
        sync_batch_id="batch-fr01-different",
        deltas=[make_delta_entry(delta_id="d-fr01-2", node_id="node-a", lamport_clock=2, cost_usd=0.99)],
    )
    with pytest.raises(IdempotencyConflictError) as exc_info:
        finops_service.execute_sync(TENANT_ALPHA, "idem-fr01-key", different_req)
    assert exc_info.value.http_status == 409
    assert exc_info.value.code == "OWN14_IDEMPOTENCY_CONFLICT"

    # Same Idempotency-Key for a different tenant creates an isolated record.
    tenant_b_resp = finops_service.execute_sync(TENANT_BETA, "idem-fr01-key", different_req)
    assert tenant_b_resp.idempotent_replay is False
    assert tenant_b_resp.tenant_id == TENANT_BETA
    assert tenant_b_resp.id != first.id


@pytest.mark.parametrize("version", ["v2", "2.0", "2.0.0"])
def test_fr02_accepted_schema_versions(version: str) -> None:
    """FR02: accepted schema versions v2, 2.0, and 2.0.0 validate cleanly."""
    req = make_sync_request(schema_version=version, sync_batch_id=f"batch-ver-{version}")
    assert req.schema_version == version


@pytest.mark.parametrize("bad_version", ["v1", "v3", "", "1.0.0"])
def test_fr02_rejected_schema_versions(bad_version: str) -> None:
    """FR02: unsupported schema versions raise ValidationError."""
    with pytest.raises(ValidationError):
        make_sync_request(schema_version=bad_version)


def test_fr02_extra_forbid_on_request_models() -> None:
    """FR02: extra fields are forbidden on FinOpsSyncRequest, FinOpsDeltaEntry, and ReconnectCatchupRequest."""
    with pytest.raises(ValidationError):
        FinOpsDeltaEntry.model_validate(
            {
                "delta_id": "d-extra",
                "node_id": "n-1",
                "lamport_clock": 1,
                "model_id": "gpt-4o",
                "input_tokens": 10,
                "output_tokens": 5,
                "cost_usd": 0.01,
                "revenue_usd": 0.05,
                "unexpected_field": True,
            }
        )

    with pytest.raises(ValidationError):
        FinOpsSyncRequest.model_validate(
            {
                "schema_version": "v2",
                "sync_batch_id": "b-extra",
                "deltas": [make_delta_entry().model_dump(mode="json")],
                "unknown_flag": "nope",
            }
        )

    with pytest.raises(ValidationError):
        ReconnectCatchupRequest.model_validate({"since_lamport": 0, "bogus": 123})


def test_fr02_sync_and_async_sse_streaming_and_record_events(
    finops_service: PerTenantFinOpsService,
) -> None:
    """FR02: sync stream_sync, async astream_sync, and stream_record_events emit domain event type."""
    req = make_sync_request(
        sync_batch_id="batch-sse-1",
        deltas=[make_delta_entry(delta_id="d-sse-1", node_id="node-sse", lamport_clock=1)],
    )
    sync_events = list(finops_service.stream_sync(TENANT_ALPHA, "idem-sse-sync", req))
    event_names = [e.event for e in sync_events]
    assert "state_transition" in event_names
    assert "delta_reconciled" in event_names
    assert "domain_event" in event_names
    assert event_names[-1] == "completed"

    domain_sse = next(e for e in sync_events if e.event == "domain_event")
    assert domain_sse.data["event_type"] == DOMAIN_EVENT_TYPE
    formatted = domain_sse.format_sse()
    assert f"event: {domain_sse.event}\n" in formatted
    assert DOMAIN_EVENT_TYPE in formatted

    record_id = sync_events[-1].data["id"]
    record_events = list(finops_service.stream_record_events(TENANT_ALPHA, record_id))
    assert len(record_events) == len(sync_events)
    assert any(e.event == "domain_event" and e.data["event_type"] == DOMAIN_EVENT_TYPE for e in record_events)

    async def _collect_async() -> list[Any]:
        req_async = make_sync_request(
            sync_batch_id="batch-sse-async",
            deltas=[make_delta_entry(delta_id="d-sse-2", node_id="node-sse", lamport_clock=2)],
        )
        return [ev async for ev in finops_service.astream_sync(TENANT_ALPHA, "idem-sse-async", req_async)]

    async_events = asyncio.run(_collect_async())
    assert any(e.event == "domain_event" and e.data["event_type"] == DOMAIN_EVENT_TYPE for e in async_events)
    assert async_events[-1].event == "completed"


def test_fr03_audit_checksum_chaining_tamper_detection_and_transitions(
    finops_service: PerTenantFinOpsService,
    in_memory_persistence: InMemoryPersistence,
) -> None:
    """FR03: verify_audit_chain catches tampered checksum, request, and snapshot; transitions enforce state machine."""
    pending = make_pending_record(tenant_id=TENANT_ALPHA, idempotency_key="idem-trans-1", record_id="rec-trans-1")
    verify_audit_chain(pending)
    in_memory_persistence.save_record(pending)

    # Tampered audit_checksum is rejected.
    bad_checksum = pending.model_copy(update={"audit_checksum": "f" * 64})
    with pytest.raises(ChecksumVerificationError) as exc_chk:
        verify_audit_chain(bad_checksum)
    assert exc_chk.value.http_status == 409

    # Tampered payload_json["request"] is rejected.
    bad_req_payload = {
        **pending.payload_json,
        "request": {**pending.payload_json["request"], "sync_batch_id": "tampered-batch"},
    }
    bad_request_rec = pending.model_copy(update={"payload_json": bad_req_payload})
    with pytest.raises(ChecksumVerificationError):
        verify_audit_chain(bad_request_rec)

    # Tampered payload_json["snapshot"] is rejected.
    bad_snap_payload = {
        **pending.payload_json,
        "snapshot": {**pending.payload_json["snapshot"], "total_cost_usd": 999999.0},
    }
    bad_snapshot_rec = pending.model_copy(update={"payload_json": bad_snap_payload})
    with pytest.raises(ChecksumVerificationError):
        verify_audit_chain(bad_snapshot_rec)

    # Illegal transition PENDING -> COMPLETED is rejected.
    assert StateStatus.COMPLETED not in ALLOWED_STATE_TRANSITIONS[StateStatus.PENDING]
    with pytest.raises(InvalidStateTransitionError) as exc_tr:
        finops_service.transition_record(TENANT_ALPHA, pending.id, StateStatus.COMPLETED, reason="skip")
    assert exc_tr.value.http_status == 409

    # Legal transition chain: PENDING -> VALIDATED -> RECONCILING -> COMPACTED -> COMPLETED.
    r1 = finops_service.transition_record(TENANT_ALPHA, pending.id, StateStatus.VALIDATED, reason="validated")
    assert r1.status == StateStatus.VALIDATED
    assert r1.version == 2
    assert r1.previous_audit_checksum == pending.audit_checksum

    r2 = finops_service.transition_record(TENANT_ALPHA, pending.id, StateStatus.RECONCILING, reason="reconciling")
    assert r2.status == StateStatus.RECONCILING
    r3 = finops_service.transition_record(TENANT_ALPHA, pending.id, StateStatus.COMPACTED, reason="compacted")
    assert r3.status == StateStatus.COMPACTED
    r4 = finops_service.transition_record(TENANT_ALPHA, pending.id, StateStatus.COMPLETED, reason="done")
    assert r4.status == StateStatus.COMPLETED
    assert r4.version == 5
    assert r4.transitions[0].previous_audit_checksum == GENESIS_AUDIT_CHECKSUM

    # Terminal state cannot transition further.
    with pytest.raises(InvalidStateTransitionError):
        finops_service.transition_record(TENANT_ALPHA, pending.id, StateStatus.FAILED, reason="too late")

    # Missing record raises RecordNotFoundError (404).
    with pytest.raises(RecordNotFoundError) as exc_nf:
        finops_service.get_record(TENANT_ALPHA, "non-existent-id")
    assert exc_nf.value.http_status == 404

    # Cross-tenant record lookup raises RecordNotFoundError or TenantAuthorizationError.
    with pytest.raises((RecordNotFoundError, TenantAuthorizationError)):
        finops_service.get_record(TENANT_BETA, pending.id)


def test_vector_clock_operations() -> None:
    """Verify VectorClock merge, increment, happens_before, is_concurrent, and tick_lamport."""
    vc_a = {"n1": 1, "n2": 0}
    vc_b = {"n1": 1, "n2": 2}
    vc_c = {"n1": 2, "n2": 1}

    assert VectorClock.merge(vc_a, vc_b) == {"n1": 1, "n2": 2}
    assert VectorClock.increment(vc_a, "n1") == {"n1": 2, "n2": 0}
    assert VectorClock.happens_before(vc_a, vc_b) is True
    assert VectorClock.happens_before(vc_b, vc_a) is False
    assert VectorClock.happens_before(vc_b, vc_b) is False
    assert VectorClock.is_concurrent(vc_b, vc_c) is True
    assert VectorClock.is_concurrent(vc_a, vc_b) is False
    assert VectorClock.is_concurrent(vc_b, vc_b) is False
    assert VectorClock.tick_lamport(5, 9) == 10
    assert VectorClock.tick_lamport(12, 4) == 13


def test_crdt_out_of_order_duplicate_arrival_and_compaction_determinism() -> None:
    """Out-of-order and duplicate deltas converge to IDENTICAL FinOpsCompactedSnapshot & checksum."""
    deltas = [
        make_delta_entry(
            delta_id="d-1",
            node_id="node-a",
            lamport_clock=1,
            vector_clock={"node-a": 1},
            model_id="gpt-4o",
            provider="openai",
            input_tokens=100,
            output_tokens=50,
            cost_usd=0.01,
            revenue_usd=0.05,
        ),
        make_delta_entry(
            delta_id="d-2",
            node_id="node-b",
            lamport_clock=2,
            vector_clock={"node-a": 1, "node-b": 1},
            model_id="claude-3-5-sonnet",
            provider="anthropic",
            input_tokens=200,
            output_tokens=100,
            cost_usd=0.02,
            revenue_usd=0.10,
        ),
        make_delta_entry(
            delta_id="d-3",
            node_id="node-a",
            lamport_clock=3,
            vector_clock={"node-a": 2, "node-b": 1},
            model_id="gpt-4o",
            provider="openai",
            input_tokens=300,
            output_tokens=150,
            cost_usd=0.03,
            revenue_usd=0.15,
        ),
    ]

    rec_ordered = ConflictFreeDeltaReconciler(compaction_threshold=2)
    snap_ordered, applied_ordered = rec_ordered.apply_deltas(TENANT_ALPHA, deltas, force_compact=True)
    assert len(applied_ordered) == 3

    # Reverse order + duplicates.
    rec_shuffled = ConflictFreeDeltaReconciler(compaction_threshold=2)
    snap_shuffled, _ = rec_shuffled.apply_deltas(
        TENANT_ALPHA,
        [deltas[2], deltas[0], deltas[2], deltas[1], deltas[0]],
        force_compact=True,
    )

    assert snap_ordered.snapshot_checksum == snap_shuffled.snapshot_checksum
    assert snap_ordered.model_dump(mode="json") == snap_shuffled.model_dump(mode="json")
    assert snap_ordered.total_deltas_applied == 3
    assert snap_ordered.compacted_delta_count == 3
    assert snap_ordered.total_cost_usd == pytest.approx(0.06)
    assert snap_ordered.total_revenue_usd == pytest.approx(0.30)
    assert snap_ordered.gross_margin_usd == pytest.approx(0.24)
    assert len(snap_ordered.per_model_breakdown) == 2

    # Reconnect catch-up from since_lamport and client_vector_clock.
    catchup_lamport = rec_ordered.get_reconnect_catchup(TENANT_ALPHA, since_lamport=1)
    assert [d.delta_id for d in catchup_lamport.missed_deltas] == ["d-2", "d-3"]
    assert catchup_lamport.catchup_complete is True

    catchup_vc = rec_ordered.get_reconnect_catchup(
        TENANT_ALPHA,
        since_lamport=3,
        client_vector_clock={"node-a": 2, "node-b": 0},
    )
    assert [d.delta_id for d in catchup_vc.missed_deltas] == ["d-2"]


def test_all_four_feature_flags_behavior(
    in_memory_persistence: InMemoryPersistence,
    session_hub: RealtimeSessionHub,
) -> None:
    """Verify all 4 R07-F03 feature flags control SSE, fallback, compaction, and WS binary sync."""
    flags = LocalFeatureFlagEvaluator()
    svc = PerTenantFinOpsService(
        persistence=in_memory_persistence,
        flag_evaluator=flags,
        session_hub=session_hub,
    )

    # 1. r07_f03_enable_sse_streaming=False blocks stream_sync, astream_sync, stream_record_events.
    flags.set_override("r07_f03_enable_sse_streaming", False, tenant_id=TENANT_ALPHA)
    req1 = make_sync_request(sync_batch_id="batch-flag-sse")
    with pytest.raises(FinOpsError) as exc_sse:
        list(svc.stream_sync(TENANT_ALPHA, "idem-flag-sse", req1))
    assert exc_sse.value.code == "OWN14_SSE_DISABLED"
    assert exc_sse.value.http_status == 403

    async def _check_async_sse_disabled() -> None:
        with pytest.raises(FinOpsError) as exc_async:
            _ = [ev async for ev in svc.astream_sync(TENANT_ALPHA, "idem-flag-sse-a", req1)]
        assert exc_async.value.code == "OWN14_SSE_DISABLED"

    asyncio.run(_check_async_sse_disabled())
    flags.clear_override("r07_f03_enable_sse_streaming", tenant_id=TENANT_ALPHA)

    # 2. r07_f03_enable_snapshot_compaction=False suppresses compaction even with force_compact=True.
    flags.set_override("r07_f03_enable_snapshot_compaction", False, tenant_id=TENANT_ALPHA)
    req_no_compact = make_sync_request(
        sync_batch_id="batch-flag-nocompact",
        deltas=[make_delta_entry(delta_id="d-nc-1", node_id="n1", lamport_clock=1)],
        force_compact=True,
    )
    resp_nc = svc.execute_sync(TENANT_ALPHA, "idem-flag-nocompact", req_no_compact)
    assert resp_nc.snapshot.compacted_delta_count == 0
    flags.clear_override("r07_f03_enable_snapshot_compaction", tenant_id=TENANT_ALPHA)

    # 3. r07_f03_enable_ws_binary_sync=False suppresses RealtimeSessionHub broadcast.
    ws_queue = session_hub.register_sync_session(TENANT_ALPHA, "sess-flag-ws")
    flags.set_override("r07_f03_enable_ws_binary_sync", False, tenant_id=TENANT_ALPHA)
    req_no_ws = make_sync_request(
        sync_batch_id="batch-flag-nows",
        deltas=[make_delta_entry(delta_id="d-nows-1", node_id="n1", lamport_clock=2)],
    )
    svc.execute_sync(TENANT_ALPHA, "idem-flag-nows", req_no_ws)
    assert ws_queue.empty() is True

    flags.set_override("r07_f03_enable_ws_binary_sync", True, tenant_id=TENANT_ALPHA)
    req_ws = make_sync_request(
        sync_batch_id="batch-flag-ws",
        deltas=[make_delta_entry(delta_id="d-ws-1", node_id="n1", lamport_clock=3)],
    )
    svc.execute_sync(TENANT_ALPHA, "idem-flag-ws", req_ws)
    assert ws_queue.empty() is False

    # 4. r07_f03_enable_degraded_fallback=False passes allow_fallback=False to persistence.
    flags.set_override("r07_f03_enable_degraded_fallback", False, tenant_id=TENANT_ALPHA)
    eval_res = flags.evaluate(FlagEvalRequestV1(flag_key="r07_f03_enable_degraded_fallback", tenant_id=TENANT_ALPHA))
    assert eval_res.enabled is False
    assert eval_res.source == "tenant_override"

    req_fb = make_sync_request(
        sync_batch_id="batch-flag-fb",
        deltas=[make_delta_entry(delta_id="d-fb-1", node_id="n1", lamport_clock=4)],
    )
    svc.execute_sync(TENANT_ALPHA, "idem-flag-fb", req_fb)
    assert in_memory_persistence.last_allow_fallback is False

    # Verify canonical_json and compute_payload_sha256 determinism.
    assert canonical_json({"b": 1, "a": 2}) == '{"a":2,"b":1}'
    assert compute_payload_sha256({"b": 1, "a": 2}) == compute_payload_sha256({"a": 2, "b": 1})
