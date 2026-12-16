from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from core.per_tenant.auth import LocalRBACPolicy, Permission, Principal, extract_bearer_token
from core.per_tenant.per_tenant_ai_cost_margin_finops_adapter import SQLiteFallbackStateStore
from core.per_tenant.per_tenant_ai_cost_margin_finops_schema import (
    FLAGS_CONTRACT_ID,
    OTEL_BUFFER_CAPACITY,
    OTEL_CONTRACT_ID,
    AuthenticationRequiredError,
    FinOpsSyncResponse,
    FlagEvalRequestV1,
    IdempotencyConflictError,
    TenantAuthorizationError,
)
from core.per_tenant.per_tenant_ai_cost_margin_finops_service import (
    BoundedOTelSpanBuffer,
    ConflictFreeDeltaReconciler,
    LocalFeatureFlagEvaluator,
    PerTenantFinOpsService,
)
from core.per_tenant.tests.conftest import (
    TENANT_ALPHA,
    TENANT_BETA,
    TOKEN_ALPHA_ADMIN,
    TOKEN_ALPHA_READER,
    TOKEN_ALPHA_WRITER,
    make_delta_entry,
    make_pending_record,
    make_sync_request,
)


def test_ses1_auth_rbac_and_cross_tenant_idor(rbac_policy: LocalRBACPolicy) -> None:
    """[SES-1] Missing/invalid token -> 401; read-only denied write -> 403; cross-tenant IDOR -> 403."""
    assert extract_bearer_token({"Authorization": "Bearer abc-123"}) == "abc-123"
    assert extract_bearer_token({"authorization": "bearer xyz-789"}) == "xyz-789"
    assert extract_bearer_token({"Authorization": "Basic dXNlcjpwYXNz"}) is None
    assert extract_bearer_token({}) is None

    # Missing / empty / unknown token -> 401.
    for bad_token in (None, "", "   ", "unknown-token"):
        with pytest.raises(AuthenticationRequiredError) as exc_401:
            rbac_policy.authenticate(bad_token, correlation_id="corr-401")
        assert exc_401.value.http_status == 401
        assert exc_401.value.code == "OWN14_UNAUTHENTICATED"

    # Read-only principal denied write -> 403.
    reader = rbac_policy.authenticate(TOKEN_ALPHA_READER)
    rbac_policy.authorize(reader, Permission.FINOPS_READ, TENANT_ALPHA)
    with pytest.raises(TenantAuthorizationError) as exc_ro:
        rbac_policy.authorize(reader, Permission.FINOPS_WRITE, TENANT_ALPHA)
    assert exc_ro.value.http_status == 403
    assert exc_ro.value.code == "OWN14_FORBIDDEN"

    # Cross-tenant IDOR denied -> 403.
    writer = rbac_policy.authenticate(TOKEN_ALPHA_WRITER)
    with pytest.raises(TenantAuthorizationError) as exc_idor:
        rbac_policy.authorize(writer, Permission.FINOPS_READ, TENANT_BETA)
    assert exc_idor.value.http_status == 403

    # Admin implicitly holds all permissions for own tenant, still isolated from other tenants.
    admin = rbac_policy.authenticate(TOKEN_ALPHA_ADMIN)
    rbac_policy.authorize(admin, Permission.FINOPS_READ, TENANT_ALPHA)
    rbac_policy.authorize(admin, Permission.FINOPS_WRITE, TENANT_ALPHA)
    with pytest.raises(TenantAuthorizationError):
        rbac_policy.authorize(admin, Permission.FINOPS_WRITE, TENANT_BETA)

    # Revoked token is immediately rejected with 401.
    ephemeral_token = "tok-ephemeral-revoke"
    rbac_policy.register_token(
        ephemeral_token,
        Principal(
            subject_id="usr-temp",
            tenant_id=TENANT_ALPHA,
            roles=("temp",),
            permissions=(Permission.FINOPS_READ,),
        ),
    )
    assert rbac_policy.authenticate(ephemeral_token).subject_id == "usr-temp"
    assert rbac_policy.revoke_token(ephemeral_token) is True
    assert rbac_policy.revoke_token(ephemeral_token) is False
    with pytest.raises(AuthenticationRequiredError):
        rbac_policy.authenticate(ephemeral_token)


def test_ses1_sqli_safety_in_sqlite_fallback_store(sqlite_store: SQLiteFallbackStateStore) -> None:
    """Parameterized SQLite queries neutralize SQL injection payloads without leaking or dropping data."""
    legit = make_pending_record(tenant_id=TENANT_ALPHA, idempotency_key="idem-safe-1", record_id="rec-safe-1")
    sqlite_store.upsert_record(legit)

    sqli_payload = "tenant-alpha' OR '1'='1'; DROP TABLE open_notion_core_f03_state_f03; --"
    assert sqlite_store.get_record(sqli_payload, "rec-safe-1") is None
    assert sqlite_store.get_by_idempotency_key(sqli_payload, "idem-safe-1") is None
    assert sqlite_store.list_records(sqli_payload) == []

    # Legitimate record and table remain intact.
    still_there = sqlite_store.get_record(TENANT_ALPHA, "rec-safe-1")
    assert still_there is not None
    assert still_there.id == "rec-safe-1"


def test_race_32_concurrent_identical_idempotency_key_requests(
    finops_service: PerTenantFinOpsService,
) -> None:
    """32 concurrent identical Idempotency-Key requests produce exactly 1 creation and 31 replays."""
    worker_count = 32
    barrier = threading.Barrier(worker_count)
    req = make_sync_request(
        sync_batch_id="batch-race-identical",
        deltas=[make_delta_entry(delta_id="d-race-id-1", node_id="node-race", lamport_clock=1)],
    )

    def _run(_idx: int) -> FinOpsSyncResponse:
        barrier.wait(timeout=5.0)
        return finops_service.execute_sync(TENANT_ALPHA, "idem-race-32", req)

    with ThreadPoolExecutor(max_workers=worker_count) as pool:
        results = list(pool.map(_run, range(worker_count)))

    created = [r for r in results if not r.idempotent_replay]
    replays = [r for r in results if r.idempotent_replay]
    assert len(created) == 1
    assert len(replays) == worker_count - 1
    assert len({r.id for r in results}) == 1
    assert len({r.audit_checksum for r in results}) == 1


def test_race_concurrent_conflicting_payloads_produce_single_winner_and_409_conflicts(
    finops_service: PerTenantFinOpsService,
) -> None:
    """Concurrent requests with same Idempotency-Key and differing payloads yield 1 winner and N-1 409 conflicts."""
    worker_count = 16
    barrier = threading.Barrier(worker_count)

    def _run(idx: int) -> tuple[str, int]:
        req = make_sync_request(
            sync_batch_id=f"batch-conflict-{idx}",
            deltas=[
                make_delta_entry(
                    delta_id=f"d-conflict-{idx}",
                    node_id=f"node-{idx}",
                    lamport_clock=idx + 1,
                    cost_usd=0.01 * (idx + 1),
                )
            ],
        )
        barrier.wait(timeout=5.0)
        try:
            resp = finops_service.execute_sync(TENANT_ALPHA, "idem-race-conflict", req)
            return ("ok", 200 if resp.idempotent_replay else 201)
        except IdempotencyConflictError as exc:
            return ("conflict", exc.http_status)

    with ThreadPoolExecutor(max_workers=worker_count) as pool:
        outcomes = list(pool.map(_run, range(worker_count)))

    winners = [o for o in outcomes if o[0] == "ok"]
    conflicts = [o for o in outcomes if o[0] == "conflict"]
    assert len(winners) == 1
    assert len(conflicts) == worker_count - 1
    assert all(status == 409 for _, status in conflicts)


def test_race_concurrent_out_of_order_vector_clock_deltas_converge_deterministically() -> None:
    """Concurrent out-of-order delta ingestion converges to the exact sequential CRDT snapshot checksum."""
    deltas = [
        make_delta_entry(
            delta_id=f"d-conv-{i:03d}",
            node_id=f"node-{i % 4}",
            lamport_clock=i + 1,
            vector_clock={f"node-{i % 4}": (i // 4) + 1},
            model_id="gpt-4o" if i % 2 == 0 else "claude-3-5-sonnet",
            provider="openai" if i % 2 == 0 else "anthropic",
            input_tokens=100 + i,
            output_tokens=50 + i,
            cost_usd=0.005,
            revenue_usd=0.02,
        )
        for i in range(64)
    ]

    sequential = ConflictFreeDeltaReconciler(compaction_threshold=16)
    expected_snapshot, _ = sequential.apply_deltas(TENANT_ALPHA, deltas, force_compact=True)

    concurrent_reconciler = ConflictFreeDeltaReconciler(compaction_threshold=16)
    shuffled_chunks = [deltas[i::8][::-1] for i in range(8)]
    barrier = threading.Barrier(len(shuffled_chunks))

    def _apply_chunk(chunk_idx: int) -> None:
        barrier.wait(timeout=5.0)
        concurrent_reconciler.apply_deltas(TENANT_ALPHA, shuffled_chunks[chunk_idx])

    with ThreadPoolExecutor(max_workers=len(shuffled_chunks)) as pool:
        list(pool.map(_apply_chunk, range(len(shuffled_chunks))))

    final_snapshot, _ = concurrent_reconciler.apply_deltas(TENANT_ALPHA, [], force_compact=True)
    assert final_snapshot.snapshot_checksum == expected_snapshot.snapshot_checksum
    assert final_snapshot.total_deltas_applied == 64
    assert final_snapshot.total_cost_usd == expected_snapshot.total_cost_usd
    assert final_snapshot.total_revenue_usd == expected_snapshot.total_revenue_usd
    assert final_snapshot.vector_clock == expected_snapshot.vector_clock


def test_ses3_bounded_otel_span_buffer_1000_capacity_and_feature_flags(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """[SES-3] BoundedOTelSpanBuffer retains exactly 1000 newest spans out of 1250; LocalFeatureFlagEvaluator precedence."""
    buf = BoundedOTelSpanBuffer(capacity=OTEL_BUFFER_CAPACITY)
    assert buf.capacity == 1000

    for i in range(1250):
        buf.emit(f"finops.op.{i}", attributes={"seq": i})

    assert len(buf) == 1000
    retained = buf.snapshot()
    assert len(retained) == 1000
    assert retained[0].name == "finops.op.250"
    assert retained[-1].name == "finops.op.1249"
    assert retained[0].contract_id == OTEL_CONTRACT_ID
    assert len(buf.list_spans(limit=10)) == 10
    if hasattr(buf, "dropped_count"):
        assert buf.dropped_count == 250

    buf.clear()
    assert len(buf) == 0

    # LocalFeatureFlagEvaluator precedence: tenant_override > global_override > env > default.
    evaluator = LocalFeatureFlagEvaluator()
    default_res = evaluator.evaluate(FlagEvalRequestV1(flag_key="r07_f03_enable_sse_streaming", tenant_id=TENANT_ALPHA))
    assert default_res.contract_id == FLAGS_CONTRACT_ID
    assert default_res.enabled is True
    assert default_res.source == "default"

    monkeypatch.setenv("R07_F03_ENABLE_SSE_STREAMING", "false")
    env_res = evaluator.evaluate(FlagEvalRequestV1(flag_key="r07_f03_enable_sse_streaming", tenant_id=TENANT_ALPHA))
    assert env_res.enabled is False
    assert env_res.source == "environment"

    evaluator.set_override("r07_f03_enable_sse_streaming", True)
    global_res = evaluator.evaluate(FlagEvalRequestV1(flag_key="r07_f03_enable_sse_streaming", tenant_id=TENANT_ALPHA))
    assert global_res.enabled is True
    assert global_res.source == "global_override"

    evaluator.set_override("r07_f03_enable_sse_streaming", False, tenant_id=TENANT_ALPHA)
    tenant_res = evaluator.evaluate(FlagEvalRequestV1(flag_key="r07_f03_enable_sse_streaming", tenant_id=TENANT_ALPHA))
    assert tenant_res.enabled is False
    assert tenant_res.source == "tenant_override"

    unknown_res = evaluator.evaluate(FlagEvalRequestV1(flag_key="r07_f03_unknown_flag", tenant_id=TENANT_ALPHA))
    assert unknown_res.enabled is False
    assert unknown_res.reason == "unknown_flag"

    all_flags = evaluator.get_all_flags(tenant_id=TENANT_ALPHA)
    assert "r07_f03_enable_ws_binary_sync" in all_flags
    assert "r07_f03_enable_snapshot_compaction" in all_flags
    assert "r07_f03_enable_sse_streaming" in all_flags
    assert "r07_f03_enable_degraded_fallback" in all_flags
