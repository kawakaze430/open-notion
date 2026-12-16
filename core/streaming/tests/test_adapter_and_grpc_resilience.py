"""Adapter resilience, SQLite fallback, circuit breaker, and gRPC bidirectional streaming tests."""

from __future__ import annotations

import time
import asyncio
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from core.streaming.streaming_llm_quality_evaluators_adapter import (
    CIRCUIT_BREAKER_FAILURE_THRESHOLD,
    CIRCUIT_BREAKER_RECOVERY_SECONDS,
    CONNECT_TIMEOUT_MS,
    FALLBACK_SWITCHOVER_BUDGET_MS,
    HEALTHZ_PROBE_INTERVAL_SECONDS,
    MAX_RETRIES,
    MEDIA_PDF_TIMEOUT_MS,
    SYNC_TIMEOUT_MS,
    BidirectionalEvaluatorServicer,
    CircuitBreaker,
    CircuitState,
    PoolDegradedError,
    SQLiteFallbackStateStore,
    StreamingLLMQualityEvaluatorsAdapter,
)
from core.streaming.streaming_llm_quality_evaluators_schema import (
    DOMAIN_EVENT_TYPE,
    GRPC_CONTRACT_ID,
    DomainEventEnvelope,
    OpenNotionCoreF02StateRecord,
    ProviderUnavailableError,
    StateStatus,
    StreamEvalChunkRequest,
    StreamEvalChunkResponse,
    TenantAuthorizationError,
)
from core.streaming.streaming_llm_quality_evaluators_service import StreamingLLMQualityEvaluatorsService
from core.streaming.tests.conftest import (
    TENANT_A,
    TENANT_B,
    TOKEN_TENANT_A_RW,
    make_eval_request,
    make_pending_state_record,
    make_sample,
)


class _ConfigurablePoolBackend:
    """In-memory PostHogPoolBackend test double supporting transient faults, stalls, and health toggles."""

    def __init__(
        self,
        *,
        fail_times: int = 0,
        fail_status_code: int = 503,
        always_fail: bool = False,
        stall_seconds: float = 0.0,
        healthy: bool = True,
    ) -> None:
        self._fail_times = fail_times
        self._fail_status_code = fail_status_code
        self._always_fail = always_fail
        self._stall_seconds = stall_seconds
        self._healthy = healthy
        self.calls = 0
        self.healthz_calls = 0
        self._records: dict[tuple[str, str], OpenNotionCoreF02StateRecord] = {}
        self._by_idem: dict[tuple[str, str], OpenNotionCoreF02StateRecord] = {}
        self._events: list[DomainEventEnvelope] = []

    def _maybe_fault(self) -> None:
        self.calls += 1
        if self._stall_seconds > 0.0:
            time.sleep(self._stall_seconds)
        if self._always_fail or self.calls <= self._fail_times:
            raise PoolDegradedError(
                f"Simulated pool fault HTTP {self._fail_status_code}",
                status_code=self._fail_status_code,
            )

    def save_record(self, record: OpenNotionCoreF02StateRecord) -> OpenNotionCoreF02StateRecord:
        self._maybe_fault()
        self._records[(record.tenant_id, record.id)] = record
        self._by_idem[(record.tenant_id, record.idempotency_key)] = record
        return record

    def get_by_idempotency_key(
        self,
        tenant_id: str,
        idempotency_key: str,
    ) -> OpenNotionCoreF02StateRecord | None:
        self._maybe_fault()
        return self._by_idem.get((tenant_id, idempotency_key))

    def get_by_id(self, tenant_id: str, record_id: str) -> OpenNotionCoreF02StateRecord | None:
        self._maybe_fault()
        return self._records.get((tenant_id, record_id))

    def list_by_tenant(
        self,
        tenant_id: str,
        limit: int = 50,
        offset: int = 0,
    ) -> list[OpenNotionCoreF02StateRecord]:
        self._maybe_fault()
        matches = [rec for (tid, _), rec in self._records.items() if tid == tenant_id]
        return matches[offset : offset + limit]

    def publish_domain_event(self, event: DomainEventEnvelope) -> None:
        self._maybe_fault()
        self._events.append(event)

    def healthz(self) -> bool:
        self.healthz_calls += 1
        return self._healthy


class TestSES2ResilienceConstants:
    """Verify [SES-2] resilience constants and timeout budgets."""

    def test_ses2_constants_match_contract_budgets(self) -> None:
        assert CONNECT_TIMEOUT_MS == 1500
        assert SYNC_TIMEOUT_MS == 5000
        assert MEDIA_PDF_TIMEOUT_MS == 30000
        assert MAX_RETRIES == 3
        assert CIRCUIT_BREAKER_FAILURE_THRESHOLD == 5
        assert CIRCUIT_BREAKER_RECOVERY_SECONDS == 30.0
        assert HEALTHZ_PROBE_INTERVAL_SECONDS == 15.0
        assert FALLBACK_SWITCHOVER_BUDGET_MS == 500.0
        assert GRPC_CONTRACT_ID == "contracts.grpc.streaming_llm_quality_evaluators.v1"


class TestSQLiteFallbackStateStore:
    """Verify SQLite schema, unique constraints, and reopen persistence."""

    def test_table_columns_unique_constraint_and_reopen_persistence(
        self,
        sqlite_db_path: Path,
    ) -> None:
        store = SQLiteFallbackStateStore(db_path=str(sqlite_db_path))
        record = make_pending_state_record(
            record_id="rec-sqlite-001",
            tenant_id=TENANT_A,
            idempotency_key="idem-sqlite-001",
        )
        store.save_record(record)
        store.close()

        # Verify SQLite schema directly
        with sqlite3.connect(str(sqlite_db_path)) as conn:
            table_row = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='open_notion_core_f02_state_f02'"
            ).fetchone()
            assert table_row is not None

            cols = {row[1] for row in conn.execute("PRAGMA table_info(open_notion_core_f02_state_f02)").fetchall()}
            required_cols = {
                "id",
                "tenant_id",
                "idempotency_key",
                "status",
                "payload_json",
                "payload_sha256",
                "audit_checksum",
                "previous_audit_checksum",
                "version",
                "degraded_fallback_used",
                "correlation_id",
                "transitions_json",
                "created_at",
                "updated_at",
            }
            assert required_cols.issubset(cols)

            # Confirm UNIQUE(tenant_id, idempotency_key) enforcement at DB layer
            with pytest.raises(sqlite3.IntegrityError):
                conn.execute(
                    """
                    INSERT INTO open_notion_core_f02_state_f02 (
                        id, tenant_id, idempotency_key, status, payload_json, payload_sha256,
                        audit_checksum, previous_audit_checksum, version, degraded_fallback_used,
                        correlation_id, transitions_json, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        "rec-sqlite-dup",
                        TENANT_A,
                        "idem-sqlite-001",
                        StateStatus.PENDING.value,
                        "{}",
                        record.payload_sha256,
                        record.audit_checksum,
                        record.previous_audit_checksum,
                        1,
                        0,
                        "corr-dup",
                        "[]",
                        record.created_at,
                        record.updated_at,
                    ),
                )

        # Reopen store from disk and verify persistence
        reopened = SQLiteFallbackStateStore(db_path=str(sqlite_db_path))
        try:
            loaded = reopened.get_by_id(TENANT_A, "rec-sqlite-001")
            assert loaded is not None
            assert loaded.id == record.id
            assert loaded.audit_checksum == record.audit_checksum
            assert loaded.idempotency_key == record.idempotency_key
            assert reopened.healthz() is True
        finally:
            reopened.close()


class TestAdapterRetryFallbackAndTimeouts:
    """Verify 429/503 retries, <500ms SQLite switchover, stalled primary timeout, and disabled fallback."""

    @pytest.mark.parametrize("transient_code", [429, 503])
    def test_retry_recovery_on_transient_429_and_503(
        self,
        sqlite_db_path: Path,
        transient_code: int,
    ) -> None:
        pool = _ConfigurablePoolBackend(fail_times=1, fail_status_code=transient_code)
        adapter = StreamingLLMQualityEvaluatorsAdapter(
            db_path=str(sqlite_db_path),
            primary_backend=pool,
            enable_fallback=True,
            max_retries=3,
            base_retry_delay_ms=2,
        )
        try:
            record = make_pending_state_record(
                record_id=f"rec-retry-{transient_code}",
                tenant_id=TENANT_A,
                idempotency_key=f"idem-retry-{transient_code}",
            )
            saved, degraded = adapter.save_record(record)
            assert degraded is False
            assert saved.id == record.id
            assert pool.calls == 2
        finally:
            adapter.close()

    def test_continuous_primary_failure_switches_to_sqlite_fallback_under_500ms(
        self,
        sqlite_db_path: Path,
    ) -> None:
        pool = _ConfigurablePoolBackend(always_fail=True, fail_status_code=503)
        adapter = StreamingLLMQualityEvaluatorsAdapter(
            db_path=str(sqlite_db_path),
            primary_backend=pool,
            enable_fallback=True,
            max_retries=2,
            base_retry_delay_ms=5,
        )
        try:
            svc = StreamingLLMQualityEvaluatorsService(persistence=adapter)
            start = time.perf_counter()
            resp = svc.execute_batch_evaluation(
                tenant_id=TENANT_A,
                idempotency_key="idem-degraded-fallback-001",
                request=make_eval_request(batch_id="batch-degraded-001", sample_count=2),
            )
            elapsed_ms = (time.perf_counter() - start) * 1000.0

            assert resp.status == StateStatus.DEGRADED_COMPLETED
            assert resp.degraded_fallback_used is True
            assert elapsed_ms < FALLBACK_SWITCHOVER_BUDGET_MS
            assert adapter.last_switchover_ms is not None
            assert adapter.last_switchover_ms < FALLBACK_SWITCHOVER_BUDGET_MS
        finally:
            adapter.close()

    def test_stalled_primary_times_out_and_switches_over_under_500ms(
        self,
        sqlite_db_path: Path,
    ) -> None:
        pool = _ConfigurablePoolBackend(stall_seconds=2.0)
        adapter = StreamingLLMQualityEvaluatorsAdapter(
            db_path=str(sqlite_db_path),
            primary_backend=pool,
            enable_fallback=True,
            max_retries=1,
            operation_timeout_ms=120,
        )
        try:

            def _stalled_primary() -> str:
                time.sleep(2.0)
                return "primary_ok"

            start = time.perf_counter()
            result, degraded = adapter._execute_with_resilience(
                operation_name="stalled_primary_timeout",
                primary_op=_stalled_primary,
                fallback_op=lambda: StateStatus.DEGRADED_COMPLETED.value,
                correlation_id="corr-stalled-001",
            )
            elapsed_ms = (time.perf_counter() - start) * 1000.0

            assert degraded is True
            assert result == StateStatus.DEGRADED_COMPLETED.value
            assert elapsed_ms < FALLBACK_SWITCHOVER_BUDGET_MS
        finally:
            adapter.close()

    def test_enable_fallback_false_raises_provider_unavailable(
        self,
        sqlite_db_path: Path,
    ) -> None:
        pool = _ConfigurablePoolBackend(always_fail=True, fail_status_code=503)
        adapter = StreamingLLMQualityEvaluatorsAdapter(
            db_path=str(sqlite_db_path),
            primary_backend=pool,
            enable_fallback=False,
            max_retries=1,
            base_retry_delay_ms=1,
        )
        try:
            record = make_pending_state_record(
                record_id="rec-no-fb-001",
                tenant_id=TENANT_A,
                idempotency_key="idem-no-fb-001",
            )
            with pytest.raises(ProviderUnavailableError) as exc_info:
                adapter.save_record(record)

            assert exc_info.value.code == "OWN14_PROVIDER_UNAVAILABLE"
            assert exc_info.value.http_status == 503
        finally:
            adapter.close()


class TestCircuitBreakerAndHealthzProbe:
    """Verify CircuitBreaker CLOSED -> OPEN -> HALF_OPEN -> CLOSED and 15s /healthz probe."""

    def test_circuit_breaker_lifecycle_and_15s_healthz_probe(self, sqlite_db_path: Path) -> None:
        now = {"t": 1000.0}

        def _clock() -> float:
            return now["t"]

        breaker = CircuitBreaker(
            failure_threshold=CIRCUIT_BREAKER_FAILURE_THRESHOLD,
            recovery_seconds=CIRCUIT_BREAKER_RECOVERY_SECONDS,
            healthz_interval_seconds=HEALTHZ_PROBE_INTERVAL_SECONDS,
            clock=_clock,
        )
        assert breaker.state == CircuitState.CLOSED
        assert breaker.allow_request() is True
        assert breaker.should_probe_healthz() is True

        for _ in range(CIRCUIT_BREAKER_FAILURE_THRESHOLD):
            breaker.record_failure()

        assert breaker.state == CircuitState.OPEN
        assert breaker.allow_request() is False

        # Before recovery window elapses, remains OPEN
        now["t"] += CIRCUIT_BREAKER_RECOVERY_SECONDS - 1.0
        assert breaker.allow_request() is False
        assert breaker.state == CircuitState.OPEN

        # After recovery window elapses, transitions to HALF_OPEN
        now["t"] += 2.0
        assert breaker.allow_request() is True
        assert breaker.state == CircuitState.HALF_OPEN

        # Successful probe closes the breaker
        breaker.record_success()
        assert breaker.state == CircuitState.CLOSED

        # Verify 15s healthz probe interval tracking via adapter.healthz_probe()
        pool = _ConfigurablePoolBackend(healthy=True)
        adapter = StreamingLLMQualityEvaluatorsAdapter(
            db_path=str(sqlite_db_path),
            primary_backend=pool,
            circuit_breaker=breaker,
        )
        try:
            probe_result = adapter.healthz_probe()
            assert probe_result["status"] == "ok"
            assert probe_result["mode"] == "primary"
            assert breaker.should_probe_healthz() is False

            now["t"] += HEALTHZ_PROBE_INTERVAL_SECONDS - 1.0
            assert breaker.should_probe_healthz() is False

            now["t"] += 1.5
            assert breaker.should_probe_healthz() is True
        finally:
            adapter.close()


class TestBidirectionalEvaluatorServicer:
    """Verify sync EvaluateStream and async AEvaluateStream with auth, IDOR, backpressure, and checksums."""

    def _build_chunks(self, *, tenant_id: str = TENANT_A, count: int = 3) -> list[StreamEvalChunkRequest]:
        return [
            StreamEvalChunkRequest(
                tenant_id=tenant_id,
                session_id="bidi-session-001",
                sequence_no=idx,
                sample=make_sample(sample_id=f"bidi-sample-{idx:03d}"),
                is_final=(idx == count - 1),
            )
            for idx in range(count)
        ]

    def test_sync_evaluate_stream_chains_checksums_and_emits_domain_event(
        self,
        grpc_servicer: BidirectionalEvaluatorServicer,
    ) -> None:
        metadata = {"authorization": f"Bearer {TOKEN_TENANT_A_RW}"}
        chunks = self._build_chunks(tenant_id=TENANT_A, count=3)

        responses: list[StreamEvalChunkResponse] = list(grpc_servicer.EvaluateStream(iter(chunks), metadata=metadata))

        assert len(responses) == 3
        checksums = [resp.running_audit_checksum for resp in responses]
        assert len(set(checksums)) == 3
        for resp in responses:
            assert isinstance(resp.backpressure_active, bool)
            assert resp.queue_depth >= 0
            assert resp.recommended_delay_ms >= 0
            assert resp.score is not None

        final_resp = responses[-1]
        assert final_resp.is_final is True
        assert final_resp.domain_event is not None
        assert final_resp.domain_event.event_type == DOMAIN_EVENT_TYPE

    def test_async_evaluate_stream_emits_final_domain_event(
        self,
        grpc_servicer: BidirectionalEvaluatorServicer,
    ) -> None:
        metadata = {"authorization": f"Bearer {TOKEN_TENANT_A_RW}"}
        chunks = self._build_chunks(tenant_id=TENANT_A, count=2)

        async def _chunk_gen() -> Any:
            for item in chunks:
                yield item

        async def _run() -> list[StreamEvalChunkResponse]:
            out: list[StreamEvalChunkResponse] = []
            async for resp in grpc_servicer.AEvaluateStream(_chunk_gen(), metadata=metadata):
                out.append(resp)
            return out

        responses = asyncio.run(_run())
        assert len(responses) == 2
        assert responses[-1].domain_event is not None
        assert responses[-1].domain_event.event_type == DOMAIN_EVENT_TYPE

    def test_bidirectional_stream_rejects_cross_tenant_idor(
        self,
        grpc_servicer: BidirectionalEvaluatorServicer,
    ) -> None:
        metadata = {"authorization": f"Bearer {TOKEN_TENANT_A_RW}"}
        chunks = self._build_chunks(tenant_id=TENANT_B, count=1)

        with pytest.raises(TenantAuthorizationError) as exc_info:
            list(grpc_servicer.EvaluateStream(iter(chunks), metadata=metadata))

        assert exc_info.value.http_status == 403
