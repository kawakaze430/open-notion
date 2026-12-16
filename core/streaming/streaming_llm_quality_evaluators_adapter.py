"""Resilient persistence adapter, SQLite L1 fallback store, circuit breaker, and gRPC bidirectional servicer."""

from __future__ import annotations

import json
import time
import random
import sqlite3
import threading
from collections.abc import AsyncIterable, AsyncIterator, Callable, Iterable, Iterator, Mapping, Sequence
from concurrent.futures import (
    ThreadPoolExecutor,
    TimeoutError as FuturesTimeoutError,
)
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol, TypeVar, runtime_checkable

from core.streaming.auth import LocalRBACPolicy, Permission, Principal, extract_bearer_token
from core.streaming.streaming_llm_quality_evaluators_schema import (
    DOMAIN_EVENT_TYPE,
    DomainEventEnvelope,
    OpenNotionCoreF02StateRecord,
    ProviderUnavailableError,
    StreamEvalChunkRequest,
    StreamEvalChunkResponse,
    TenantAuthorizationError,
)

if TYPE_CHECKING:
    from core.streaming.streaming_llm_quality_evaluators_service import StreamingLLMQualityEvaluatorsService

CONNECT_TIMEOUT_MS = 1500
SYNC_TIMEOUT_MS = 5000
MEDIA_PDF_TIMEOUT_MS = 30000
MAX_RETRIES = 3
CIRCUIT_BREAKER_FAILURE_THRESHOLD = 5
CIRCUIT_BREAKER_RECOVERY_SECONDS = 30.0
HEALTHZ_PROBE_INTERVAL_SECONDS = 15.0
FALLBACK_SWITCHOVER_BUDGET_MS = 500.0

_T = TypeVar("_T")


class PoolDegradedError(Exception):
    """Raised by a primary PostHog persistence pool when unavailable, throttled, or timing out."""

    def __init__(
        self,
        message: str = "Primary persistence pool backend degraded",
        *,
        status_code: int = 503,
        retryable: bool | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.retryable = (status_code == 429 or 500 <= status_code < 600) if retryable is None else retryable


@runtime_checkable
class PostHogPoolBackend(Protocol):
    """Protocol for an upstream PostHog-backed persistence pool."""

    def save_record(self, record: OpenNotionCoreF02StateRecord) -> OpenNotionCoreF02StateRecord: ...

    def get_by_idempotency_key(
        self,
        tenant_id: str,
        idempotency_key: str,
    ) -> OpenNotionCoreF02StateRecord | None: ...

    def get_by_id(self, tenant_id: str, record_id: str) -> OpenNotionCoreF02StateRecord | None: ...

    def list_by_tenant(
        self,
        tenant_id: str,
        limit: int = 50,
        offset: int = 0,
    ) -> list[OpenNotionCoreF02StateRecord]: ...

    def publish_domain_event(self, event: DomainEventEnvelope) -> None: ...

    def healthz(self) -> bool: ...


class CircuitState(StrEnum):
    """Circuit breaker states for upstream persistence pool protection."""

    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class CircuitBreaker:
    """Thread-safe circuit breaker guarding primary persistence pool operations."""

    def __init__(
        self,
        failure_threshold: int = CIRCUIT_BREAKER_FAILURE_THRESHOLD,
        recovery_seconds: float = CIRCUIT_BREAKER_RECOVERY_SECONDS,
        healthz_interval_seconds: float = HEALTHZ_PROBE_INTERVAL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._lock = threading.RLock()
        self._failure_threshold = max(1, failure_threshold)
        self._recovery_seconds = max(0.0, recovery_seconds)
        self._healthz_interval_seconds = max(0.0, healthz_interval_seconds)
        self._clock = clock
        self._state: CircuitState = CircuitState.CLOSED
        self._failure_count = 0
        self._opened_at: float | None = None
        self._half_open_probe_in_flight = False
        self._last_healthz_probe_at: float | None = None
        self._last_healthz_healthy: bool | None = None

    @property
    def state(self) -> CircuitState:
        """Return the current circuit breaker state."""
        with self._lock:
            return self._state

    def allow_request(self) -> bool:
        """Return True if a request is permitted to attempt the primary backend."""
        with self._lock:
            if self._state == CircuitState.CLOSED:
                return True
            if self._state == CircuitState.HALF_OPEN:
                if self._half_open_probe_in_flight:
                    return False
                self._half_open_probe_in_flight = True
                return True
            if self._opened_at is not None and (self._clock() - self._opened_at) >= self._recovery_seconds:
                self._state = CircuitState.HALF_OPEN
                self._half_open_probe_in_flight = True
                return True
            return False

    def record_success(self) -> None:
        """Record a successful primary call and close the circuit."""
        with self._lock:
            self._failure_count = 0
            self._state = CircuitState.CLOSED
            self._opened_at = None
            self._half_open_probe_in_flight = False

    def record_failure(self) -> None:
        """Record a failed primary call and open the circuit when the threshold is reached."""
        with self._lock:
            self._half_open_probe_in_flight = False
            self._failure_count += 1
            if self._state == CircuitState.HALF_OPEN or self._failure_count >= self._failure_threshold:
                self._state = CircuitState.OPEN
                self._opened_at = self._clock()

    def should_probe_healthz(self) -> bool:
        """Return True when the healthz probe interval has elapsed."""
        with self._lock:
            if self._last_healthz_probe_at is None:
                return True
            return (self._clock() - self._last_healthz_probe_at) >= self._healthz_interval_seconds

    def record_healthz_result(self, healthy: bool) -> None:
        """Update circuit breaker state based on a primary healthz probe."""
        with self._lock:
            self._last_healthz_probe_at = self._clock()
            self._last_healthz_healthy = healthy
            if healthy:
                if self._state in (CircuitState.OPEN, CircuitState.HALF_OPEN):
                    self._state = CircuitState.CLOSED
                    self._failure_count = 0
                    self._opened_at = None
                    self._half_open_probe_in_flight = False
            else:
                self.record_failure()

    def snapshot(self) -> dict[str, Any]:
        """Return a JSON-serializable snapshot of the circuit breaker status."""
        with self._lock:
            return {
                "state": self._state.value,
                "failure_count": self._failure_count,
                "failure_threshold": self._failure_threshold,
                "recovery_seconds": self._recovery_seconds,
                "healthz_interval_seconds": self._healthz_interval_seconds,
                "half_open_probe_in_flight": self._half_open_probe_in_flight,
                "last_healthz_healthy": self._last_healthz_healthy,
            }


class SQLiteFallbackStateStore:
    """Thread-safe standalone L1 SQLite persistence store and domain event outbox."""

    def __init__(self, db_path: str = ":memory:") -> None:
        self._db_path = db_path
        self._lock = threading.RLock()
        self._closed = False
        is_memory = db_path == ":memory:" or db_path.startswith("file::memory:")
        if not is_memory:
            parent = Path(db_path).expanduser().resolve().parent
            parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            if not is_memory:
                self._conn.execute("PRAGMA journal_mode=WAL;")
                self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute("PRAGMA busy_timeout=5000;")
            self._init_schema()

    def _init_schema(self) -> None:
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS open_notion_core_f02_state_f02 (
                id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                status TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                payload_sha256 TEXT NOT NULL,
                audit_checksum TEXT NOT NULL,
                previous_audit_checksum TEXT NOT NULL,
                version INTEGER NOT NULL,
                degraded_fallback_used INTEGER NOT NULL,
                correlation_id TEXT NOT NULL,
                transitions_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                UNIQUE(tenant_id, idempotency_key)
            )
            """
        )
        self._conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_open_notion_core_f02_state_tenant_updated
            ON open_notion_core_f02_state_f02 (tenant_id, updated_at DESC)
            """
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS open_notion_core_f02_domain_events (
                event_id TEXT PRIMARY KEY,
                event_type TEXT NOT NULL,
                spec_version TEXT NOT NULL,
                tenant_id TEXT NOT NULL,
                record_id TEXT NOT NULL,
                correlation_id TEXT NOT NULL,
                occurred_at TEXT NOT NULL,
                payload_json TEXT NOT NULL
            )
            """
        )
        self._conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_open_notion_core_f02_events_tenant_occurred
            ON open_notion_core_f02_domain_events (tenant_id, occurred_at DESC)
            """
        )
        self._conn.commit()

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> OpenNotionCoreF02StateRecord:
        return OpenNotionCoreF02StateRecord.model_validate(
            {
                "id": row["id"],
                "tenant_id": row["tenant_id"],
                "idempotency_key": row["idempotency_key"],
                "status": row["status"],
                "payload_json": json.loads(row["payload_json"]),
                "payload_sha256": row["payload_sha256"],
                "audit_checksum": row["audit_checksum"],
                "previous_audit_checksum": row["previous_audit_checksum"],
                "version": row["version"],
                "degraded_fallback_used": bool(row["degraded_fallback_used"]),
                "correlation_id": row["correlation_id"],
                "transitions": json.loads(row["transitions_json"]),
                "created_at": row["created_at"],
                "updated_at": row["updated_at"],
            }
        )

    @staticmethod
    def _row_to_event(row: sqlite3.Row) -> DomainEventEnvelope:
        return DomainEventEnvelope.model_validate(
            {
                "event_id": row["event_id"],
                "event_type": row["event_type"],
                "spec_version": row["spec_version"],
                "tenant_id": row["tenant_id"],
                "record_id": row["record_id"],
                "correlation_id": row["correlation_id"],
                "occurred_at": row["occurred_at"],
                "payload": json.loads(row["payload_json"]),
            }
        )

    def save_record(self, record: OpenNotionCoreF02StateRecord) -> OpenNotionCoreF02StateRecord:
        """Insert or update a state record using parameterized SQL with tenant-guarded upsert."""
        payload_serialized = json.dumps(record.payload_json, separators=(",", ":"), sort_keys=True)
        transitions_serialized = json.dumps(
            [transition.model_dump(mode="json") for transition in record.transitions],
            separators=(",", ":"),
            sort_keys=True,
        )
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO open_notion_core_f02_state_f02 (
                    id,
                    tenant_id,
                    idempotency_key,
                    status,
                    payload_json,
                    payload_sha256,
                    audit_checksum,
                    previous_audit_checksum,
                    version,
                    degraded_fallback_used,
                    correlation_id,
                    transitions_json,
                    created_at,
                    updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    status = excluded.status,
                    payload_json = excluded.payload_json,
                    payload_sha256 = excluded.payload_sha256,
                    audit_checksum = excluded.audit_checksum,
                    previous_audit_checksum = excluded.previous_audit_checksum,
                    version = excluded.version,
                    degraded_fallback_used = excluded.degraded_fallback_used,
                    correlation_id = excluded.correlation_id,
                    transitions_json = excluded.transitions_json,
                    updated_at = excluded.updated_at
                WHERE open_notion_core_f02_state_f02.tenant_id = excluded.tenant_id
                """,
                (
                    record.id,
                    record.tenant_id,
                    record.idempotency_key,
                    record.status.value,
                    payload_serialized,
                    record.payload_sha256,
                    record.audit_checksum,
                    record.previous_audit_checksum,
                    record.version,
                    1 if record.degraded_fallback_used else 0,
                    record.correlation_id,
                    transitions_serialized,
                    record.created_at,
                    record.updated_at,
                ),
            )
            self._conn.commit()
        return record

    def get_by_idempotency_key(
        self,
        tenant_id: str,
        idempotency_key: str,
    ) -> OpenNotionCoreF02StateRecord | None:
        """Fetch a state record by tenant and idempotency key."""
        with self._lock:
            cursor = self._conn.execute(
                """
                SELECT * FROM open_notion_core_f02_state_f02
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            )
            row = cursor.fetchone()
        return self._row_to_record(row) if row is not None else None

    def get_by_id(self, tenant_id: str, record_id: str) -> OpenNotionCoreF02StateRecord | None:
        """Fetch a state record by tenant and record identifier."""
        with self._lock:
            cursor = self._conn.execute(
                """
                SELECT * FROM open_notion_core_f02_state_f02
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant_id, record_id),
            )
            row = cursor.fetchone()
        return self._row_to_record(row) if row is not None else None

    def list_by_tenant(
        self,
        tenant_id: str,
        limit: int = 50,
        offset: int = 0,
    ) -> list[OpenNotionCoreF02StateRecord]:
        """List recent state records scoped to a single tenant."""
        bounded_limit = max(1, min(limit, 500))
        bounded_offset = max(0, offset)
        with self._lock:
            cursor = self._conn.execute(
                """
                SELECT * FROM open_notion_core_f02_state_f02
                WHERE tenant_id = ?
                ORDER BY updated_at DESC, id DESC
                LIMIT ? OFFSET ?
                """,
                (tenant_id, bounded_limit, bounded_offset),
            )
            rows = cursor.fetchall()
        return [self._row_to_record(row) for row in rows]

    def publish_domain_event(self, event: DomainEventEnvelope) -> None:
        """Persist a domain event into the local SQLite outbox table."""
        payload_serialized = json.dumps(event.payload, separators=(",", ":"), sort_keys=True)
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO open_notion_core_f02_domain_events (
                    event_id,
                    event_type,
                    spec_version,
                    tenant_id,
                    record_id,
                    correlation_id,
                    occurred_at,
                    payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.event_id,
                    event.event_type or DOMAIN_EVENT_TYPE,
                    event.spec_version,
                    event.tenant_id,
                    event.record_id,
                    event.correlation_id,
                    event.occurred_at,
                    payload_serialized,
                ),
            )
            self._conn.commit()

    def list_domain_events(
        self,
        tenant_id: str | None = None,
        limit: int = 100,
    ) -> list[DomainEventEnvelope]:
        """List persisted domain events, optionally filtered by tenant."""
        bounded_limit = max(1, min(limit, 500))
        with self._lock:
            if tenant_id is not None:
                cursor = self._conn.execute(
                    """
                    SELECT * FROM open_notion_core_f02_domain_events
                    WHERE tenant_id = ?
                    ORDER BY occurred_at DESC, event_id DESC
                    LIMIT ?
                    """,
                    (tenant_id, bounded_limit),
                )
            else:
                cursor = self._conn.execute(
                    """
                    SELECT * FROM open_notion_core_f02_domain_events
                    ORDER BY occurred_at DESC, event_id DESC
                    LIMIT ?
                    """,
                    (bounded_limit,),
                )
            rows = cursor.fetchall()
        return [self._row_to_event(row) for row in rows]

    def healthz(self) -> bool:
        """Verify SQLite store reachability."""
        with self._lock:
            if self._closed:
                return False
            try:
                cursor = self._conn.execute("SELECT 1")
                row = cursor.fetchone()
                return row is not None and row[0] == 1
            except sqlite3.Error:
                return False

    def close(self) -> None:
        """Close the underlying SQLite connection safely."""
        with self._lock:
            if not self._closed:
                self._conn.close()
                self._closed = True


class StreamingLLMQualityEvaluatorsAdapter:
    """Resilient persistence adapter implementing StatePersistenceProtocol with SQLite L1 fallback."""

    def __init__(
        self,
        db_path: str = ":memory:",
        primary_backend: PostHogPoolBackend | None = None,
        enable_fallback: bool = True,
        max_retries: int = MAX_RETRIES,
        base_retry_delay_ms: int = 10,
        operation_timeout_ms: int = SYNC_TIMEOUT_MS,
        circuit_breaker: CircuitBreaker | None = None,
    ) -> None:
        self._fallback = SQLiteFallbackStateStore(db_path=db_path)
        self._primary = primary_backend
        self._enable_fallback = enable_fallback
        self._max_retries = max(0, max_retries)
        self._base_retry_delay_ms = max(0, base_retry_delay_ms)
        self._operation_timeout_ms = max(1, operation_timeout_ms)
        self._circuit_breaker = circuit_breaker or CircuitBreaker()
        self._state_lock = threading.Lock()
        self._last_switchover_ms: float | None = None
        self._last_degraded_fallback_used = False
        self._executor = ThreadPoolExecutor(max_workers=8, thread_name_prefix="r07-f02-pool")

    @property
    def circuit_breaker(self) -> CircuitBreaker:
        """Return the adapter's circuit breaker instance."""
        return self._circuit_breaker

    @property
    def fallback_store(self) -> SQLiteFallbackStateStore:
        """Return the underlying L1 SQLite fallback store."""
        return self._fallback

    @property
    def last_switchover_ms(self) -> float | None:
        """Return the measured latency in milliseconds of the most recent fallback switchover."""
        with self._state_lock:
            return self._last_switchover_ms

    @property
    def last_degraded_fallback_used(self) -> bool:
        """Return whether the most recent operation used the degraded SQLite fallback."""
        with self._state_lock:
            return self._last_degraded_fallback_used

    def _run_with_timeout(self, func: Callable[[], _T], timeout_seconds: float) -> _T:
        future = self._executor.submit(func)
        try:
            return future.result(timeout=max(0.005, timeout_seconds))
        except FuturesTimeoutError as exc:
            future.cancel()
            raise PoolDegradedError(
                f"Primary persistence pool timed out after {timeout_seconds * 1000.0:.1f}ms.",
                status_code=504,
                retryable=True,
            ) from exc

    def _execute_with_resilience(
        self,
        operation_name: str,
        primary_op: Callable[[], _T] | None,
        fallback_op: Callable[[], _T],
        *,
        correlation_id: str = "",
        allow_fallback: bool | None = None,
    ) -> tuple[_T, bool]:
        if self._primary is None or primary_op is None:
            with self._state_lock:
                self._last_degraded_fallback_used = False
            return fallback_op(), False

        effective_fallback = self._enable_fallback if allow_fallback is None else allow_fallback
        start = time.monotonic()
        budget_ms = (
            min(float(self._operation_timeout_ms), FALLBACK_SWITCHOVER_BUDGET_MS * 0.8)
            if effective_fallback
            else float(self._operation_timeout_ms)
        )
        last_error: Exception | None = None

        if self._circuit_breaker.allow_request():
            for attempt in range(self._max_retries + 1):
                elapsed_ms = (time.monotonic() - start) * 1000.0
                remaining_ms = budget_ms - elapsed_ms
                if effective_fallback and remaining_ms <= 15.0:
                    last_error = PoolDegradedError(
                        f"Primary pool switchover budget exhausted during {operation_name}.",
                        status_code=504,
                        retryable=True,
                    )
                    break

                attempt_timeout_ms = (
                    min(float(self._operation_timeout_ms), max(15.0, remaining_ms))
                    if effective_fallback
                    else float(self._operation_timeout_ms)
                )
                try:
                    result = self._run_with_timeout(primary_op, attempt_timeout_ms / 1000.0)
                    self._circuit_breaker.record_success()
                    with self._state_lock:
                        self._last_degraded_fallback_used = False
                    return result, False
                except PoolDegradedError as exc:
                    last_error = exc
                    if not exc.retryable:
                        break
                    if attempt >= self._max_retries:
                        break
                    if exc.status_code == 504 and effective_fallback:
                        break
                    delay_ms = self._base_retry_delay_ms * (2**attempt) + random.uniform(
                        0.0,
                        max(1.0, self._base_retry_delay_ms * 0.5),
                    )
                    if effective_fallback:
                        remaining_after_ms = budget_ms - (time.monotonic() - start) * 1000.0
                        if remaining_after_ms <= 20.0:
                            break
                        delay_ms = min(delay_ms, remaining_after_ms * 0.35)
                    if delay_ms > 0:
                        time.sleep(delay_ms / 1000.0)
                except Exception as exc:
                    last_error = exc
                    break

            self._circuit_breaker.record_failure()

        if not effective_fallback:
            raise ProviderUnavailableError(
                f"Primary persistence pool unavailable during {operation_name} and fallback is disabled.",
                correlation_id=correlation_id,
                degraded_fallback_used=False,
                details={
                    "operation": operation_name,
                    "circuit_state": self._circuit_breaker.state.value,
                    "cause": str(last_error) if last_error is not None else "circuit_open",
                },
            )

        switchover_ms = round((time.monotonic() - start) * 1000.0, 3)
        with self._state_lock:
            self._last_switchover_ms = switchover_ms
            self._last_degraded_fallback_used = True
        return fallback_op(), True

    def save_record(
        self,
        record: OpenNotionCoreF02StateRecord,
        allow_fallback: bool | None = None,
    ) -> tuple[OpenNotionCoreF02StateRecord, bool]:
        """Persist a state record to the primary pool or L1 SQLite fallback."""
        primary = self._primary
        return self._execute_with_resilience(
            "save_record",
            (lambda: primary.save_record(record)) if primary is not None else None,
            lambda: self._fallback.save_record(record),
            correlation_id=record.correlation_id,
            allow_fallback=allow_fallback,
        )

    def get_by_idempotency_key(
        self,
        tenant_id: str,
        idempotency_key: str,
        allow_fallback: bool | None = None,
    ) -> tuple[OpenNotionCoreF02StateRecord | None, bool]:
        """Look up a state record by tenant and idempotency key."""
        primary = self._primary
        return self._execute_with_resilience(
            "get_by_idempotency_key",
            (lambda: primary.get_by_idempotency_key(tenant_id, idempotency_key)) if primary is not None else None,
            lambda: self._fallback.get_by_idempotency_key(tenant_id, idempotency_key),
            allow_fallback=allow_fallback,
        )

    def get_by_id(
        self,
        tenant_id: str,
        record_id: str,
        allow_fallback: bool | None = None,
    ) -> tuple[OpenNotionCoreF02StateRecord | None, bool]:
        """Look up a state record by tenant and record identifier."""
        primary = self._primary
        return self._execute_with_resilience(
            "get_by_id",
            (lambda: primary.get_by_id(tenant_id, record_id)) if primary is not None else None,
            lambda: self._fallback.get_by_id(tenant_id, record_id),
            allow_fallback=allow_fallback,
        )

    def list_by_tenant(
        self,
        tenant_id: str,
        limit: int = 50,
        offset: int = 0,
        allow_fallback: bool | None = None,
    ) -> tuple[list[OpenNotionCoreF02StateRecord], bool]:
        """List recent state records for a tenant."""
        primary = self._primary

        def _call_primary() -> list[OpenNotionCoreF02StateRecord]:
            assert primary is not None
            if offset == 0:
                return primary.list_by_tenant(tenant_id, limit=limit)
            return primary.list_by_tenant(tenant_id, limit=limit, offset=offset)

        return self._execute_with_resilience(
            "list_by_tenant",
            _call_primary if primary is not None else None,
            lambda: self._fallback.list_by_tenant(tenant_id, limit=limit, offset=offset),
            allow_fallback=allow_fallback,
        )

    def publish_domain_event(
        self,
        event: DomainEventEnvelope,
        allow_fallback: bool | None = None,
    ) -> bool:
        """Publish a domain event to the primary pool or local SQLite outbox."""
        primary = self._primary
        self._execute_with_resilience(
            "publish_domain_event",
            (lambda: primary.publish_domain_event(event)) if primary is not None else None,
            lambda: self._fallback.publish_domain_event(event),
            correlation_id=event.correlation_id,
            allow_fallback=allow_fallback,
        )
        return True

    def list_domain_events(
        self,
        tenant_id: str | None = None,
        limit: int = 100,
    ) -> list[DomainEventEnvelope]:
        """Return domain events persisted in the local fallback outbox."""
        return self._fallback.list_domain_events(tenant_id=tenant_id, limit=limit)

    def healthz_probe(self) -> dict[str, Any]:
        """Probe primary and fallback persistence health and return structured diagnostics."""
        fallback_healthy = self._fallback.healthz()
        primary_configured = self._primary is not None
        primary_healthy: bool | None = None

        if self._primary is not None:
            if self._circuit_breaker.should_probe_healthz():
                primary = self._primary
                probe_timeout_s = min(CONNECT_TIMEOUT_MS, FALLBACK_SWITCHOVER_BUDGET_MS) / 1000.0
                try:
                    primary_healthy = bool(self._run_with_timeout(primary.healthz, probe_timeout_s))
                except Exception:
                    primary_healthy = False
                self._circuit_breaker.record_healthz_result(primary_healthy)
            else:
                cached = self._circuit_breaker.snapshot().get("last_healthz_healthy")
                primary_healthy = bool(cached) if cached is not None else None

        if not primary_configured:
            mode = "sqlite_standalone" if fallback_healthy else "unavailable"
            status = "ok" if fallback_healthy else "unhealthy"
        elif primary_healthy and self._circuit_breaker.state == CircuitState.CLOSED:
            mode = "primary"
            status = "ok"
        elif self._enable_fallback and fallback_healthy:
            mode = "degraded_fallback"
            status = "degraded"
        else:
            mode = "unavailable"
            status = "unhealthy"

        return {
            "status": status,
            "mode": mode,
            "primary_configured": primary_configured,
            "primary_healthy": primary_healthy,
            "fallback_healthy": fallback_healthy,
            "circuit_breaker": self._circuit_breaker.snapshot(),
            "last_switchover_ms": self.last_switchover_ms,
            "timeouts_ms": {
                "connect": CONNECT_TIMEOUT_MS,
                "sync": SYNC_TIMEOUT_MS,
                "media_pdf": MEDIA_PDF_TIMEOUT_MS,
                "fallback_switchover_budget": FALLBACK_SWITCHOVER_BUDGET_MS,
            },
        }

    def close(self) -> None:
        """Release SQLite resources and shut down the timeout executor."""
        self._executor.shutdown(wait=False, cancel_futures=True)
        self._fallback.close()


class BidirectionalEvaluatorServicer:
    """gRPC-compatible bidirectional streaming servicer enforcing auth and tenant isolation."""

    def __init__(
        self,
        service: StreamingLLMQualityEvaluatorsService,
        rbac_policy: LocalRBACPolicy,
    ) -> None:
        self._service = service
        self._rbac_policy = rbac_policy

    @staticmethod
    def _normalize_metadata(
        metadata: Mapping[str, str] | Sequence[tuple[str, str]] | None,
    ) -> dict[str, str]:
        if metadata is None:
            return {}
        if isinstance(metadata, Mapping):
            return {str(k).lower(): str(v) for k, v in metadata.items()}
        return {str(k).lower(): str(v) for k, v in metadata}

    def _authenticate_stream(
        self,
        metadata: Mapping[str, str] | Sequence[tuple[str, str]] | None,
    ) -> tuple[Principal, str]:
        headers = self._normalize_metadata(metadata)
        correlation_id = headers.get("x-correlation-id", "")
        token = extract_bearer_token(headers)
        principal = self._rbac_policy.authenticate(token, correlation_id=correlation_id)
        target_tenant_id = headers.get("x-tenant-id") or principal.tenant_id
        self._rbac_policy.authorize(
            principal=principal,
            required_permission=Permission.EVAL_WRITE,
            target_tenant_id=target_tenant_id,
            correlation_id=correlation_id,
        )
        return principal, correlation_id

    @staticmethod
    def _validate_chunk_tenant(
        chunk: StreamEvalChunkRequest,
        principal: Principal,
        correlation_id: str,
    ) -> None:
        if chunk.tenant_id != principal.tenant_id:
            raise TenantAuthorizationError(
                f"Cross-tenant stream chunk rejected: principal tenant '{principal.tenant_id}' "
                f"cannot submit chunk for tenant '{chunk.tenant_id}'.",
                correlation_id=chunk.correlation_id or correlation_id,
                details={
                    "principal_tenant_id": principal.tenant_id,
                    "chunk_tenant_id": chunk.tenant_id,
                    "session_id": chunk.session_id,
                    "sequence_no": chunk.sequence_no,
                },
            )

    def EvaluateStream(
        self,
        request_iterator: Iterable[StreamEvalChunkRequest],
        metadata: Mapping[str, str] | Sequence[tuple[str, str]] | None = None,
    ) -> Iterator[StreamEvalChunkResponse]:
        """Synchronously authenticate, authorize, and evaluate a bidirectional chunk stream."""
        principal, correlation_id = self._authenticate_stream(metadata)

        def _validated_chunks() -> Iterator[StreamEvalChunkRequest]:
            for chunk in request_iterator:
                self._validate_chunk_tenant(chunk, principal, correlation_id)
                yield chunk

        yield from self._service.evaluate_bidirectional_stream(_validated_chunks())

    async def AEvaluateStream(
        self,
        request_iterator: AsyncIterable[StreamEvalChunkRequest],
        metadata: Mapping[str, str] | Sequence[tuple[str, str]] | None = None,
    ) -> AsyncIterator[StreamEvalChunkResponse]:
        """Asynchronously authenticate, authorize, and evaluate a bidirectional chunk stream."""
        principal, correlation_id = self._authenticate_stream(metadata)

        async def _validated_async_chunks() -> AsyncIterator[StreamEvalChunkRequest]:
            async for chunk in request_iterator:
                self._validate_chunk_tenant(chunk, principal, correlation_id)
                yield chunk

        async for response in self._service.aevaluate_bidirectional_stream(_validated_async_chunks()):
            yield response
