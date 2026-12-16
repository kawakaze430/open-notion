from __future__ import annotations

import time
import zlib
import queue
import struct
import asyncio
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from core.per_tenant.per_tenant_ai_cost_margin_finops_adapter import (
    BINARY_FRAME_HEADER_FORMAT,
    BINARY_FRAME_HEADER_SIZE,
    CIRCUIT_BREAKER_FAILURE_THRESHOLD,
    CIRCUIT_BREAKER_RECOVERY_SECONDS,
    CONNECT_TIMEOUT_MS,
    FALLBACK_SWITCHOVER_BUDGET_MS,
    HEALTHZ_PROBE_INTERVAL_SECONDS,
    MAX_RETRIES,
    MEDIA_PDF_TIMEOUT_MS,
    SYNC_TIMEOUT_MS,
    CircuitBreaker,
    CircuitState,
    PerTenantFinOpsAdapter,
    PoolDegradedError,
    RealtimeSessionHub,
    SQLiteFallbackStateStore,
    decode_binary_frame,
    encode_binary_frame,
)
from core.per_tenant.per_tenant_ai_cost_margin_finops_schema import (
    BINARY_FRAME_MAGIC,
    BINARY_FRAME_VERSION,
    DOMAIN_EVENT_TYPE,
    GENESIS_AUDIT_CHECKSUM,
    BinaryFrameDecodeError,
    BinaryFrameEnvelope,
    BinaryFrameType,
    DomainEventEnvelope,
    OpenNotionCoreF03StateRecord,
    ProviderUnavailableError,
    StateStatus,
    TenantAuthorizationError,
)
from core.per_tenant.tests.conftest import TENANT_ALPHA, TENANT_BETA, make_pending_record


class _FakePrimaryBackend:
    """Controllable in-memory PostHogPoolBackend double for resilience tests."""

    def __init__(
        self,
        *,
        fail_times: int = 0,
        always_fail: bool = False,
        fail_exc_factory: Any = None,
        delay_seconds: float = 0.0,
        healthy: bool = True,
    ) -> None:
        self.fail_times = fail_times
        self.always_fail = always_fail
        self.fail_exc_factory = fail_exc_factory or (lambda: PoolDegradedError("HTTP 503 primary pool degraded"))
        self.delay_seconds = delay_seconds
        self.healthy = healthy
        self.calls = 0
        self.ping_calls = 0
        self.records: dict[tuple[str, str], OpenNotionCoreF03StateRecord] = {}
        self.events: list[DomainEventEnvelope] = []

    def _maybe_fail(self) -> None:
        self.calls += 1
        if self.delay_seconds > 0:
            time.sleep(self.delay_seconds)
        if self.always_fail or self.calls <= self.fail_times:
            raise self.fail_exc_factory()

    def upsert_record(self, record: OpenNotionCoreF03StateRecord) -> OpenNotionCoreF03StateRecord:
        self._maybe_fail()
        self.records[(record.tenant_id, record.id)] = record
        return record

    def get_record(self, tenant_id: str, record_id: str) -> OpenNotionCoreF03StateRecord | None:
        self._maybe_fail()
        return self.records.get((tenant_id, record_id))

    def get_by_idempotency_key(
        self,
        tenant_id: str,
        idempotency_key: str,
    ) -> OpenNotionCoreF03StateRecord | None:
        self._maybe_fail()
        for rec in self.records.values():
            if rec.tenant_id == tenant_id and rec.idempotency_key == idempotency_key:
                return rec
        return None

    def list_records(
        self,
        tenant_id: str,
        limit: int = 50,
        offset: int = 0,
    ) -> list[OpenNotionCoreF03StateRecord]:
        self._maybe_fail()
        matched = [r for r in self.records.values() if r.tenant_id == tenant_id]
        matched.sort(key=lambda r: r.lamport_clock, reverse=True)
        return matched[offset : offset + limit]

    def get_latest_audit_checksum(self, tenant_id: str) -> str:
        self._maybe_fail()
        matched = [r for r in self.records.values() if r.tenant_id == tenant_id]
        if not matched:
            return GENESIS_AUDIT_CHECKSUM
        matched.sort(key=lambda r: r.lamport_clock, reverse=True)
        return matched[0].audit_checksum

    def append_domain_event(self, event: DomainEventEnvelope) -> None:
        self._maybe_fail()
        self.events.append(event)

    def list_domain_events(self, tenant_id: str, limit: int = 100) -> list[DomainEventEnvelope]:
        self._maybe_fail()
        return [e for e in self.events if e.tenant_id == tenant_id][:limit]

    def ping(self) -> bool:
        self.ping_calls += 1
        return self.healthy


def test_ses2_resilience_constants() -> None:
    """Verify all [SES-2] timeout, retry, circuit-breaker, and failover constants."""
    assert CONNECT_TIMEOUT_MS == 1500
    assert SYNC_TIMEOUT_MS == 5000
    assert MEDIA_PDF_TIMEOUT_MS == 30000
    assert MAX_RETRIES == 3
    assert CIRCUIT_BREAKER_FAILURE_THRESHOLD == 5
    assert CIRCUIT_BREAKER_RECOVERY_SECONDS == 30.0
    assert HEALTHZ_PROBE_INTERVAL_SECONDS == 15.0
    assert FALLBACK_SWITCHOVER_BUDGET_MS == 500.0


def test_sqlite_fallback_schema_unique_constraint_and_reopen_persistence(tmp_path: Path) -> None:
    """Verify open_notion_core_f03_state_f03 columns, UNIQUE(tenant_id, idempotency_key), and reopen persistence."""
    db_file = tmp_path / "f03_persistence.sqlite3"
    store = SQLiteFallbackStateStore(db_path=db_file)
    try:
        conn = sqlite3.connect(str(db_file))
        try:
            cols = {row[1] for row in conn.execute("PRAGMA table_info(open_notion_core_f03_state_f03)").fetchall()}
            expected_cols = {
                "id",
                "tenant_id",
                "idempotency_key",
                "status",
                "payload_json",
                "payload_sha256",
                "audit_checksum",
                "previous_audit_checksum",
                "version",
                "lamport_clock",
                "vector_clock_json",
                "degraded_fallback_used",
                "correlation_id",
                "transitions_json",
                "created_at",
                "updated_at",
            }
            assert expected_cols.issubset(cols)
        finally:
            conn.close()

        assert store.get_latest_audit_checksum(TENANT_ALPHA) == GENESIS_AUDIT_CHECKSUM

        rec1 = make_pending_record(
            tenant_id=TENANT_ALPHA,
            idempotency_key="idem-unique-1",
            record_id="rec-sqlite-1",
        )
        store.upsert_record(rec1)

        # Duplicate (tenant_id, idempotency_key) with a different id violates UNIQUE constraint.
        dup_rec = make_pending_record(
            tenant_id=TENANT_ALPHA,
            idempotency_key="idem-unique-1",
            record_id="rec-sqlite-2",
        )
        with pytest.raises(sqlite3.IntegrityError):
            store.upsert_record(dup_rec)

        # Cross-tenant overwrite of an existing id is blocked.
        cross_tenant = rec1.model_copy(update={"tenant_id": TENANT_BETA, "idempotency_key": "idem-other"})
        with pytest.raises(TenantAuthorizationError) as exc_info:
            store.upsert_record(cross_tenant)
        assert exc_info.value.http_status == 403

        # Domain event outbox persistence.
        event = DomainEventEnvelope(
            event_id="evt-sqlite-1",
            event_type=DOMAIN_EVENT_TYPE,
            tenant_id=TENANT_ALPHA,
            record_id=rec1.id,
            correlation_id=rec1.correlation_id,
            occurred_at=datetime.now(UTC).isoformat(),
            payload={"status": StateStatus.PENDING.value},
        )
        store.append_domain_event(event)
    finally:
        store.close()

    # Reopen from disk and verify records and events survive restart.
    reopened = SQLiteFallbackStateStore(db_path=db_file)
    try:
        fetched = reopened.get_record(TENANT_ALPHA, "rec-sqlite-1")
        assert fetched is not None
        assert fetched.id == "rec-sqlite-1"
        assert fetched.idempotency_key == "idem-unique-1"
        assert reopened.get_by_idempotency_key(TENANT_ALPHA, "idem-unique-1") is not None
        assert reopened.get_latest_audit_checksum(TENANT_ALPHA) == rec1.audit_checksum
        assert len(reopened.list_records(TENANT_ALPHA)) == 1
        assert len(reopened.list_records_since_clock(TENANT_ALPHA, since_lamport_clock=0)) == 1
        events = reopened.list_domain_events(TENANT_ALPHA)
        assert len(events) == 1
        assert events[0].event_id == "evt-sqlite-1"
    finally:
        reopened.close()


def test_adapter_retry_recovery_on_429_and_503(sqlite_store: SQLiteFallbackStateStore) -> None:
    """Transient 429/503 failures recover within MAX_RETRIES without degrading."""
    errors = [
        PoolDegradedError("HTTP 429 rate limited"),
        PoolDegradedError("HTTP 503 service unavailable"),
    ]
    idx = 0

    def _next_error() -> PoolDegradedError:
        nonlocal idx
        err = errors[min(idx, len(errors) - 1)]
        idx += 1
        return err

    primary = _FakePrimaryBackend(fail_times=2, fail_exc_factory=_next_error)
    adapter = PerTenantFinOpsAdapter(primary_backend=primary, fallback_store=sqlite_store)
    record = make_pending_record(tenant_id=TENANT_ALPHA, idempotency_key="idem-retry-ok")

    saved = adapter.upsert_record(record)
    assert saved.id == record.id
    assert saved.degraded_fallback_used is False
    assert adapter.is_degraded is False
    assert adapter.circuit_state == CircuitState.CLOSED
    assert primary.calls == 3


def test_adapter_continuous_primary_failure_falls_back_under_500ms(
    sqlite_store: SQLiteFallbackStateStore,
) -> None:
    """Continuous primary failure switches over to SQLite fallback in <500ms."""
    primary = _FakePrimaryBackend(always_fail=True)
    adapter = PerTenantFinOpsAdapter(primary_backend=primary, fallback_store=sqlite_store)
    record = make_pending_record(tenant_id=TENANT_ALPHA, idempotency_key="idem-fallback-1")

    start = time.perf_counter()
    saved = adapter.upsert_record(record)
    elapsed_ms = (time.perf_counter() - start) * 1000.0

    assert saved.degraded_fallback_used is True
    assert adapter.is_degraded is True
    assert elapsed_ms < FALLBACK_SWITCHOVER_BUDGET_MS
    assert adapter.last_switchover_ms < FALLBACK_SWITCHOVER_BUDGET_MS

    # Fallback read methods continue serving persisted records cleanly.
    fetched = adapter.get_record(TENANT_ALPHA, record.id)
    assert fetched is not None
    assert fetched.id == record.id
    assert adapter.get_by_idempotency_key(TENANT_ALPHA, record.idempotency_key) is not None
    assert len(adapter.list_records(TENANT_ALPHA)) == 1
    assert len(adapter.list_records_since_clock(TENANT_ALPHA, since_lamport_clock=0)) == 1


def test_adapter_stalled_primary_times_out_and_switches_over_under_500ms(
    sqlite_store: SQLiteFallbackStateStore,
) -> None:
    """A stalled primary exceeding timeout budget aborts retries and switches over <500ms."""
    primary = _FakePrimaryBackend(
        always_fail=True,
        delay_seconds=0.12,
        fail_exc_factory=lambda: TimeoutError("Primary pool stalled"),
    )
    adapter = PerTenantFinOpsAdapter(
        primary_backend=primary,
        fallback_store=sqlite_store,
        sync_timeout_ms=100,
    )
    record = make_pending_record(tenant_id=TENANT_ALPHA, idempotency_key="idem-stall-1")

    start = time.perf_counter()
    saved = adapter.upsert_record(record)
    elapsed_ms = (time.perf_counter() - start) * 1000.0

    assert saved.degraded_fallback_used is True
    assert adapter.is_degraded is True
    assert elapsed_ms < FALLBACK_SWITCHOVER_BUDGET_MS
    assert adapter.last_switchover_ms < FALLBACK_SWITCHOVER_BUDGET_MS
    assert primary.calls == 1


def test_adapter_fallback_disabled_raises_provider_unavailable(
    sqlite_store: SQLiteFallbackStateStore,
) -> None:
    """When allow_fallback=False, primary outage raises ProviderUnavailableError(OWN14_PROVIDER_UNAVAILABLE)."""
    primary = _FakePrimaryBackend(always_fail=True)
    adapter = PerTenantFinOpsAdapter(
        primary_backend=primary,
        fallback_store=sqlite_store,
        allow_fallback=False,
    )
    record = make_pending_record(tenant_id=TENANT_ALPHA, idempotency_key="idem-no-fb")

    with pytest.raises(ProviderUnavailableError) as exc_info:
        adapter.upsert_record(record)
    assert exc_info.value.code == "OWN14_PROVIDER_UNAVAILABLE"
    assert exc_info.value.http_status == 503

    # Also verify no-primary + allow_fallback=False path.
    no_primary_adapter = PerTenantFinOpsAdapter(
        primary_backend=None,
        fallback_store=sqlite_store,
        allow_fallback=False,
    )
    with pytest.raises(ProviderUnavailableError) as exc_info2:
        no_primary_adapter.get_record(TENANT_ALPHA, "missing")
    assert exc_info2.value.code == "OWN14_PROVIDER_UNAVAILABLE"
    assert exc_info2.value.http_status == 503


def test_circuit_breaker_lifecycle_and_healthz_probe_cadence(
    sqlite_store: SQLiteFallbackStateStore,
) -> None:
    """Verify CLOSED -> OPEN -> HALF_OPEN -> CLOSED transitions and 15s /healthz cadence."""
    now = [100.0]
    cb = CircuitBreaker(
        failure_threshold=CIRCUIT_BREAKER_FAILURE_THRESHOLD,
        recovery_seconds=CIRCUIT_BREAKER_RECOVERY_SECONDS,
        healthz_probe_interval_seconds=HEALTHZ_PROBE_INTERVAL_SECONDS,
        clock=lambda: now[0],
    )
    assert cb.state == CircuitState.CLOSED
    assert cb.allow_request() is True

    for _ in range(CIRCUIT_BREAKER_FAILURE_THRESHOLD):
        cb.record_failure()
    assert cb.state == CircuitState.OPEN
    assert cb.allow_request() is False

    # Advance 29s: still OPEN.
    now[0] += 29.0
    assert cb.allow_request() is False
    assert cb.state == CircuitState.OPEN

    # Advance past 30s recovery window: transitions to HALF_OPEN with single-probe gate.
    now[0] += 2.0
    assert cb.allow_request() is True
    assert cb.state == CircuitState.HALF_OPEN
    assert cb.half_open_probe_in_flight is True
    assert cb.allow_request() is False

    # Failed probe re-opens the circuit.
    cb.record_failure()
    assert cb.state == CircuitState.OPEN

    # Advance past recovery again, probe succeeds -> CLOSED.
    now[0] += CIRCUIT_BREAKER_RECOVERY_SECONDS + 1.0
    assert cb.allow_request() is True
    assert cb.state == CircuitState.HALF_OPEN
    cb.record_success()
    assert cb.state == CircuitState.CLOSED
    assert cb.failure_count == 0

    # Verify 15s healthz probe cadence on adapter.
    primary = _FakePrimaryBackend(healthy=True)
    adapter = PerTenantFinOpsAdapter(
        primary_backend=primary,
        fallback_store=sqlite_store,
        circuit_breaker=cb,
    )
    first = adapter.healthz_probe()
    assert first["probed"] is True
    assert first["status"] == "ok"
    assert primary.ping_calls == 1

    # Within 15s interval, probe is skipped unless force=True.
    now[0] += 10.0
    second = adapter.healthz_probe()
    assert second["probed"] is False
    assert primary.ping_calls == 1

    # After 15s interval elapses, probe runs again.
    now[0] += 6.0
    third = adapter.healthz_probe()
    assert third["probed"] is True
    assert primary.ping_calls == 2


def test_binary_frame_codec_roundtrip_and_corruption_rejection() -> None:
    """Verify encode/decode round-trip for every BinaryFrameType and rejection of corrupt frames."""
    for idx, frame_type in enumerate(BinaryFrameType, start=1):
        envelope = BinaryFrameEnvelope(
            version=BINARY_FRAME_VERSION,
            frame_type=frame_type,
            tenant_id=TENANT_ALPHA,
            session_id=f"sess-{idx}",
            lamport_clock=idx * 3,
            vector_clock={f"sess-{idx}": idx},
            payload={"frame_index": idx, "kind": frame_type.name},
        )
        encoded = encode_binary_frame(envelope)
        decoded = decode_binary_frame(encoded)
        assert decoded.version == BINARY_FRAME_VERSION
        assert decoded.frame_type == frame_type
        assert decoded.tenant_id == TENANT_ALPHA
        assert decoded.session_id == f"sess-{idx}"
        assert decoded.lamport_clock == idx * 3
        assert decoded.vector_clock == {f"sess-{idx}": idx}
        assert decoded.payload == {"frame_index": idx, "kind": frame_type.name}

    sample = encode_binary_frame(
        BinaryFrameEnvelope(
            version=BINARY_FRAME_VERSION,
            frame_type=BinaryFrameType.DELTA_PUSH,
            tenant_id=TENANT_ALPHA,
            session_id="sess-crc",
            lamport_clock=1,
            vector_clock={"sess-crc": 1},
            payload={"cost_usd": 0.12},
        )
    )

    # Corrupted CRC32 footer.
    bad_crc = bytearray(sample)
    bad_crc[-1] ^= 0xFF
    with pytest.raises(BinaryFrameDecodeError):
        decode_binary_frame(bytes(bad_crc))

    # Bad magic header.
    bad_magic = b"NOPE" + sample[4:]
    with pytest.raises(BinaryFrameDecodeError):
        decode_binary_frame(bad_magic)

    # Truncated frame.
    with pytest.raises(BinaryFrameDecodeError):
        decode_binary_frame(sample[: BINARY_FRAME_HEADER_SIZE - 1])

    # Unknown frame type (with valid CRC32).
    bad_header = struct.pack(BINARY_FRAME_HEADER_FORMAT, BINARY_FRAME_MAGIC, BINARY_FRAME_VERSION, 250, 0, 2)
    body = b"{}"
    crc = struct.pack("!I", zlib.crc32(bad_header + body) & 0xFFFFFFFF)
    with pytest.raises(BinaryFrameDecodeError):
        decode_binary_frame(bad_header + body + crc)


def test_realtime_session_hub_tenant_isolated_broadcast() -> None:
    """Verify tenant A sessions receive frames while tenant B sessions receive nothing."""
    hub = RealtimeSessionHub(default_queue_size=4)
    q_a1 = hub.register_sync_session(TENANT_ALPHA, "sess-a1")
    q_a2 = hub.register_sync_session(TENANT_ALPHA, "sess-a2")
    q_b1 = hub.register_sync_session(TENANT_BETA, "sess-b1")

    assert hub.active_session_count() == 3
    assert hub.active_session_count(TENANT_ALPHA) == 2
    assert hub.active_session_count(TENANT_BETA) == 1

    envelope = BinaryFrameEnvelope(
        version=BINARY_FRAME_VERSION,
        frame_type=BinaryFrameType.SNAPSHOT_SYNC,
        tenant_id=TENANT_ALPHA,
        session_id="sess-a1",
        lamport_clock=7,
        vector_clock={"sess-a1": 7},
        payload={"total_cost_usd": 1.25},
    )
    notified = hub.broadcast_frame(envelope)
    assert notified == 2

    frame_a1 = decode_binary_frame(q_a1.get_nowait())
    frame_a2 = decode_binary_frame(q_a2.get_nowait())
    assert frame_a1.tenant_id == TENANT_ALPHA
    assert frame_a2.lamport_clock == 7

    with pytest.raises(queue.Empty):
        q_b1.get_nowait()

    # Verify async session registration and cleanup as well.
    async def _exercise_async_session() -> None:
        loop = asyncio.get_running_loop()
        async_q = hub.register_async_session(TENANT_ALPHA, "sess-async-1", loop)
        count = hub.broadcast_frame(envelope)
        assert count == 3
        raw = await asyncio.wait_for(async_q.get(), timeout=1.0)
        assert decode_binary_frame(raw).session_id == "sess-a1"
        hub.unregister_async_session(TENANT_ALPHA, "sess-async-1")

    asyncio.run(_exercise_async_session())
    hub.unregister_sync_session(TENANT_ALPHA, "sess-a1")
    hub.unregister_sync_session(TENANT_ALPHA, "sess-a2")
    hub.unregister_sync_session(TENANT_BETA, "sess-b1")
    assert hub.active_session_count() == 0
