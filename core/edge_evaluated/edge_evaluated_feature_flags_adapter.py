from __future__ import annotations

import time
import random
import sqlite3
import threading
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

from .edge_evaluated_feature_flags_schema import (
    CONNECT_TIMEOUT_MS,
    ENTITY_TABLE_NAME,
    READ_TIMEOUT_MS,
    TOTAL_TIMEOUT_MS,
    CircuitState,
    ExecutionStatus,
    FeatureFlagDefinition,
    ProviderUnavailableError,
    StateRecord,
)


@dataclass(frozen=True, slots=True)
class ResilienceConfig:
    connect_timeout_ms: int = CONNECT_TIMEOUT_MS
    read_timeout_ms: int = READ_TIMEOUT_MS
    total_timeout_ms: int = TOTAL_TIMEOUT_MS
    max_retries: int = 3
    base_backoff_s: float = 0.01
    max_jitter_s: float = 0.005
    failure_threshold: int = 5
    recovery_timeout_s: float = 30.0
    health_probe_interval_s: float = 15.0


class CircuitBreaker:
    """Thread-safe circuit breaker with single-probe HALF_OPEN transitions."""

    def __init__(
        self,
        *,
        failure_threshold: int = 5,
        recovery_timeout_s: float = 30.0,
        health_probe_interval_s: float = 15.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._failure_threshold = max(1, failure_threshold)
        self._recovery_timeout_s = max(0.0, recovery_timeout_s)
        self._health_probe_interval_s = max(0.0, health_probe_interval_s)
        self._clock = clock
        self._lock = threading.Lock()
        self._state: CircuitState = CircuitState.CLOSED
        self._failure_count: int = 0
        self._opened_at: float | None = None
        self._half_open_probe_in_flight: bool = False
        self._last_health_probe_at: float = 0.0

    @property
    def state(self) -> CircuitState:
        with self._lock:
            self._maybe_transition_to_half_open_locked()
            return self._state

    @property
    def failure_count(self) -> int:
        with self._lock:
            return self._failure_count

    @property
    def health_probe_interval_s(self) -> float:
        return self._health_probe_interval_s

    def _maybe_transition_to_half_open_locked(self) -> None:
        if (
            self._state == CircuitState.OPEN
            and self._opened_at is not None
            and (self._clock() - self._opened_at) >= self._recovery_timeout_s
        ):
            self._state = CircuitState.HALF_OPEN
            self._half_open_probe_in_flight = False

    def allow_request(self) -> bool:
        """Return True if a call is allowed; enforces single-probe HALF_OPEN."""
        with self._lock:
            self._maybe_transition_to_half_open_locked()
            if self._state == CircuitState.CLOSED:
                return True
            if self._state == CircuitState.HALF_OPEN:
                if self._half_open_probe_in_flight:
                    return False
                self._half_open_probe_in_flight = True
                return True
            return False

    def record_success(self) -> None:
        with self._lock:
            self._state = CircuitState.CLOSED
            self._failure_count = 0
            self._opened_at = None
            self._half_open_probe_in_flight = False

    def record_failure(self) -> None:
        with self._lock:
            if self._state == CircuitState.HALF_OPEN:
                self._state = CircuitState.OPEN
                self._opened_at = self._clock()
                self._half_open_probe_in_flight = False
                self._failure_count = self._failure_threshold
                return

            self._failure_count += 1
            if self._failure_count >= self._failure_threshold:
                self._state = CircuitState.OPEN
                self._opened_at = self._clock()
                self._half_open_probe_in_flight = False

    def should_probe_health(self) -> bool:
        with self._lock:
            now = self._clock()
            if (now - self._last_health_probe_at) >= self._health_probe_interval_s:
                self._last_health_probe_at = now
                return True
            return False

    def reset(self) -> None:
        with self._lock:
            self._state = CircuitState.CLOSED
            self._failure_count = 0
            self._opened_at = None
            self._half_open_probe_in_flight = False


class SQLiteFallbackStateStore:
    """Parameterized SQLite WAL state store for open_notion_core_f06_state_f06."""

    def __init__(self, db_path: str = ":memory:") -> None:
        self._db_path = db_path
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            db_path,
            timeout=5.0,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        self._initialize_schema()

    def _initialize_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            if self._db_path != ":memory:":
                cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA synchronous=NORMAL;")
            cur.execute("PRAGMA busy_timeout=5000;")
            cur.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {ENTITY_TABLE_NAME} (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    status TEXT NOT NULL,
                    request_hash TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    audit_checksum TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE(tenant_id, idempotency_key)
                );
                """
            )
            cur.execute(
                f"""
                CREATE INDEX IF NOT EXISTS idx_{ENTITY_TABLE_NAME}_tenant_created
                ON {ENTITY_TABLE_NAME} (tenant_id, created_at DESC);
                """
            )
            self._conn.commit()

    def save_record(self, record: StateRecord) -> None:
        with self._lock:
            self._conn.execute(
                f"""
                INSERT INTO {ENTITY_TABLE_NAME} (
                    id,
                    tenant_id,
                    idempotency_key,
                    status,
                    request_hash,
                    payload_json,
                    audit_checksum,
                    created_at,
                    updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    status = excluded.status,
                    request_hash = excluded.request_hash,
                    payload_json = excluded.payload_json,
                    audit_checksum = excluded.audit_checksum,
                    updated_at = excluded.updated_at
                WHERE tenant_id = excluded.tenant_id;
                """,
                (
                    record.id,
                    record.tenant_id,
                    record.idempotency_key,
                    record.status.value,
                    record.request_hash,
                    record.payload_json,
                    record.audit_checksum,
                    record.created_at,
                    record.updated_at,
                ),
            )
            self._conn.commit()

    def _row_to_record(self, row: sqlite3.Row) -> StateRecord:
        return StateRecord(
            id=str(row["id"]),
            tenant_id=str(row["tenant_id"]),
            idempotency_key=str(row["idempotency_key"]),
            status=ExecutionStatus(str(row["status"])),
            request_hash=str(row["request_hash"]),
            payload_json=str(row["payload_json"]),
            audit_checksum=str(row["audit_checksum"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    def get_by_id(self, tenant_id: str, record_id: str) -> StateRecord | None:
        with self._lock:
            cur = self._conn.execute(
                f"""
                SELECT id, tenant_id, idempotency_key, status, request_hash,
                       payload_json, audit_checksum, created_at, updated_at
                FROM {ENTITY_TABLE_NAME}
                WHERE tenant_id = ? AND id = ?;
                """,
                (tenant_id, record_id),
            )
            row = cur.fetchone()
            return self._row_to_record(row) if row is not None else None

    def get_by_idempotency_key(
        self,
        tenant_id: str,
        idempotency_key: str,
    ) -> StateRecord | None:
        with self._lock:
            cur = self._conn.execute(
                f"""
                SELECT id, tenant_id, idempotency_key, status, request_hash,
                       payload_json, audit_checksum, created_at, updated_at
                FROM {ENTITY_TABLE_NAME}
                WHERE tenant_id = ? AND idempotency_key = ?;
                """,
                (tenant_id, idempotency_key),
            )
            row = cur.fetchone()
            return self._row_to_record(row) if row is not None else None

    def list_records(
        self,
        tenant_id: str,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> list[StateRecord]:
        with self._lock:
            cur = self._conn.execute(
                f"""
                SELECT id, tenant_id, idempotency_key, status, request_hash,
                       payload_json, audit_checksum, created_at, updated_at
                FROM {ENTITY_TABLE_NAME}
                WHERE tenant_id = ?
                ORDER BY created_at DESC, id ASC
                LIMIT ? OFFSET ?;
                """,
                (tenant_id, limit, offset),
            )
            return [self._row_to_record(row) for row in cur.fetchall()]

    def execute_raw_update_for_testing_only(
        self,
        sql: str,
        params: Sequence[Any],
    ) -> None:
        """Execute a parameterized SQL statement on the underlying connection."""
        with self._lock:
            self._conn.execute(sql, tuple(params))
            self._conn.commit()

    def ping(self) -> bool:
        try:
            with self._lock:
                cur = self._conn.execute("SELECT 1;")
                row = cur.fetchone()
                return row is not None and int(row[0]) == 1
        except sqlite3.Error:
            return False

    def close(self) -> None:
        with self._lock:
            self._conn.close()


PrimaryCatalogProvider = Callable[[str], list[FeatureFlagDefinition]]


class EdgeEvaluatedFeatureFlagsAdapter:
    """Resilient catalog & state adapter with retries, circuit breaker, and SQLite WAL fallback."""

    def __init__(
        self,
        *,
        fallback_store: SQLiteFallbackStateStore | None = None,
        circuit_breaker: CircuitBreaker | None = None,
        resilience_config: ResilienceConfig | None = None,
        primary_provider: PrimaryCatalogProvider | None = None,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> None:
        self._config = resilience_config or ResilienceConfig()
        self._fallback_store = fallback_store or SQLiteFallbackStateStore(":memory:")
        self._circuit_breaker = circuit_breaker or CircuitBreaker(
            failure_threshold=self._config.failure_threshold,
            recovery_timeout_s=self._config.recovery_timeout_s,
            health_probe_interval_s=self._config.health_probe_interval_s,
        )
        self._primary_provider = primary_provider
        self._sleeper = sleeper
        self._catalog_lock = threading.RLock()
        self._local_catalog: dict[str, list[FeatureFlagDefinition]] = {}

    @property
    def fallback_store(self) -> SQLiteFallbackStateStore:
        return self._fallback_store

    @property
    def circuit_breaker(self) -> CircuitBreaker:
        return self._circuit_breaker

    @property
    def resilience_config(self) -> ResilienceConfig:
        return self._config

    def set_primary_provider(self, provider: PrimaryCatalogProvider | None) -> None:
        with self._catalog_lock:
            self._primary_provider = provider

    def register_flags(
        self,
        tenant_id: str,
        flags: Sequence[FeatureFlagDefinition],
    ) -> None:
        """Register tenant feature flags into the deterministic local snapshot."""
        tenant_flags = [flag for flag in flags if flag.tenant_id == tenant_id]
        with self._catalog_lock:
            self._local_catalog[tenant_id] = list(tenant_flags)

    def fetch_tenant_flags(
        self,
        tenant_id: str,
        *,
        strict_provider: bool = False,
        allow_fallback: bool = True,
    ) -> tuple[list[FeatureFlagDefinition], bool]:
        """Fetch tenant flags with retries, circuit breaker, and SQLite/local fallback.

        Returns `(flags, degraded)` where `degraded=True` indicates fallback execution.
        """
        with self._catalog_lock:
            provider = self._primary_provider
            local_snapshot = list(self._local_catalog.get(tenant_id, []))

        if provider is None:
            return local_snapshot, False

        if not self._circuit_breaker.allow_request():
            if strict_provider or not allow_fallback:
                raise ProviderUnavailableError(
                    "Primary edge flag provider circuit is OPEN",
                    details={"circuit_state": self._circuit_breaker.state.value},
                )
            return local_snapshot, True

        deadline = time.monotonic() + (self._config.total_timeout_ms / 1000.0)
        last_error: Exception | None = None

        for attempt in range(self._config.max_retries):
            if time.monotonic() > deadline:
                last_error = TimeoutError("Total provider timeout exceeded")
                break
            try:
                flags = provider(tenant_id)
                self._circuit_breaker.record_success()
                filtered = [flag for flag in flags if flag.tenant_id == tenant_id]
                with self._catalog_lock:
                    self._local_catalog[tenant_id] = list(filtered)
                return filtered, False
            except Exception as exc:
                last_error = exc
                self._circuit_breaker.record_failure()
                if attempt + 1 < self._config.max_retries:
                    backoff = (self._config.base_backoff_s * (2**attempt)) + random.uniform(
                        0.0,
                        self._config.max_jitter_s,
                    )
                    if time.monotonic() + backoff <= deadline:
                        self._sleeper(backoff)
                    else:
                        break

        if strict_provider or not allow_fallback:
            raise ProviderUnavailableError(
                "Primary edge flag provider unavailable after retries",
                details={
                    "circuit_state": self._circuit_breaker.state.value,
                    "attempts": self._config.max_retries,
                    "reason": str(last_error) if last_error is not None else "unknown",
                },
            )
        return local_snapshot, True

    def save_record(self, record: StateRecord) -> None:
        self._fallback_store.save_record(record)

    def get_record_by_id(self, tenant_id: str, record_id: str) -> StateRecord | None:
        return self._fallback_store.get_by_id(tenant_id, record_id)

    def get_record_by_idempotency_key(
        self,
        tenant_id: str,
        idempotency_key: str,
    ) -> StateRecord | None:
        return self._fallback_store.get_by_idempotency_key(tenant_id, idempotency_key)

    def list_records(
        self,
        tenant_id: str,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> list[StateRecord]:
        return self._fallback_store.list_records(tenant_id, limit=limit, offset=offset)

    def health_check(self) -> tuple[CircuitState, bool]:
        _ = self._circuit_breaker.should_probe_health()
        return self._circuit_breaker.state, self._fallback_store.ping()
