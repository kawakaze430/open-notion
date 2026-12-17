from __future__ import annotations

import json
import time
import random
import sqlite3
import threading
from collections.abc import Callable
from enum import Enum
from pathlib import Path
from typing import Any

from core.ai.ai_session_replay_frustration_summary_schema import (
    CIRCUIT_FAILURE_THRESHOLD,
    CIRCUIT_RECOVERY_SECONDS,
    CONNECT_TIMEOUT_MS,
    ENTITY_TABLE_NAME,
    HEALTHZ_PROBE_INTERVAL_SECONDS,
    MAX_RETRIES,
    READ_TIMEOUT_MS,
    TOTAL_TIMEOUT_MS,
    FrustrationSummaryPayload,
    FrustrationSummaryRecord,
    FrustrationSummaryRequest,
    ProviderUnavailableError,
    SummaryStatus,
    utc_now_iso,
)

ProviderCallable = Callable[[FrustrationSummaryRequest, str], dict[str, Any]]


class CircuitState(str, Enum):
    CLOSED = "CLOSED"
    OPEN = "OPEN"
    HALF_OPEN = "HALF_OPEN"


class CircuitBreaker:
    def __init__(
        self,
        *,
        failure_threshold: int = CIRCUIT_FAILURE_THRESHOLD,
        recovery_timeout_seconds: float = CIRCUIT_RECOVERY_SECONDS,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._failure_threshold = max(1, failure_threshold)
        self._recovery_timeout_seconds = max(0.0, recovery_timeout_seconds)
        self._clock: Callable[[], float] = clock if clock is not None else time.monotonic
        self._lock = threading.Lock()
        self._state: CircuitState = CircuitState.CLOSED
        self._failure_count: int = 0
        self._opened_at: float = 0.0
        self._half_open_probe_in_flight: bool = False

    @property
    def state(self) -> CircuitState:
        with self._lock:
            self._maybe_transition_to_half_open_locked()
            return self._state

    @property
    def failure_count(self) -> int:
        with self._lock:
            return self._failure_count

    def _maybe_transition_to_half_open_locked(self) -> None:
        if self._state is CircuitState.OPEN:
            elapsed = self._clock() - self._opened_at
            if elapsed >= self._recovery_timeout_seconds:
                self._state = CircuitState.HALF_OPEN
                self._half_open_probe_in_flight = False

    def allow_request(self) -> bool:
        with self._lock:
            self._maybe_transition_to_half_open_locked()
            if self._state is CircuitState.CLOSED:
                return True
            if self._state is CircuitState.HALF_OPEN:
                if not self._half_open_probe_in_flight:
                    self._half_open_probe_in_flight = True
                    return True
                return False
            return False

    def record_success(self) -> None:
        with self._lock:
            self._state = CircuitState.CLOSED
            self._failure_count = 0
            self._opened_at = 0.0
            self._half_open_probe_in_flight = False

    def record_failure(self) -> None:
        with self._lock:
            self._failure_count += 1
            if self._state is CircuitState.HALF_OPEN or self._failure_count >= self._failure_threshold:
                self._state = CircuitState.OPEN
                self._opened_at = self._clock()
                self._half_open_probe_in_flight = False

    def reset(self) -> None:
        with self._lock:
            self._state = CircuitState.CLOSED
            self._failure_count = 0
            self._opened_at = 0.0
            self._half_open_probe_in_flight = False


class SQLiteFallbackStateStore:
    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._db_path = str(db_path)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            self._db_path,
            timeout=0.5,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        self._initialize_schema()

    def _initialize_schema(self) -> None:
        with self._lock:
            cursor = self._conn.cursor()
            if self._db_path != ":memory:":
                cursor.execute("PRAGMA journal_mode=WAL;")
            cursor.execute("PRAGMA synchronous=NORMAL;")
            cursor.execute("PRAGMA busy_timeout=500;")
            cursor.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {ENTITY_TABLE_NAME} (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    status TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    audit_checksum TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE(tenant_id, idempotency_key)
                )
                """
            )
            cursor.execute(
                f"""
                CREATE INDEX IF NOT EXISTS idx_{ENTITY_TABLE_NAME}_tenant_created
                ON {ENTITY_TABLE_NAME} (tenant_id, created_at DESC)
                """
            )
            self._conn.commit()

    def save_record(self, record: FrustrationSummaryRecord) -> None:
        payload_json = json.dumps(
            record.payload.model_dump(mode="json"),
            sort_keys=True,
            separators=(",", ":"),
        )
        sql = f"""
            INSERT INTO {ENTITY_TABLE_NAME} (
                id,
                tenant_id,
                idempotency_key,
                status,
                payload_json,
                audit_checksum,
                created_at,
                updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                status = excluded.status,
                payload_json = excluded.payload_json,
                audit_checksum = excluded.audit_checksum,
                updated_at = excluded.updated_at
            WHERE tenant_id = excluded.tenant_id
        """
        with self._lock:
            self._conn.execute(
                sql,
                (
                    record.id,
                    record.tenant_id,
                    record.idempotency_key,
                    record.status.value,
                    payload_json,
                    record.audit_checksum,
                    record.created_at,
                    record.updated_at,
                ),
            )
            self._conn.commit()

    def _row_to_record(self, row: sqlite3.Row) -> FrustrationSummaryRecord:
        payload_data = json.loads(str(row["payload_json"]))
        payload = FrustrationSummaryPayload.model_validate(payload_data)
        return FrustrationSummaryRecord(
            id=str(row["id"]),
            tenant_id=str(row["tenant_id"]),
            idempotency_key=str(row["idempotency_key"]),
            status=SummaryStatus(str(row["status"])),
            payload=payload,
            audit_checksum=str(row["audit_checksum"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    def get_by_id(self, tenant_id: str, record_id: str) -> FrustrationSummaryRecord | None:
        sql = f"""
            SELECT id, tenant_id, idempotency_key, status, payload_json,
                   audit_checksum, created_at, updated_at
            FROM {ENTITY_TABLE_NAME}
            WHERE tenant_id = ? AND id = ?
            LIMIT 1
        """
        with self._lock:
            cursor = self._conn.execute(sql, (tenant_id, record_id))
            row = cursor.fetchone()
        if row is None:
            return None
        return self._row_to_record(row)

    def get_by_idempotency_key(
        self,
        tenant_id: str,
        idempotency_key: str,
    ) -> FrustrationSummaryRecord | None:
        sql = f"""
            SELECT id, tenant_id, idempotency_key, status, payload_json,
                   audit_checksum, created_at, updated_at
            FROM {ENTITY_TABLE_NAME}
            WHERE tenant_id = ? AND idempotency_key = ?
            LIMIT 1
        """
        with self._lock:
            cursor = self._conn.execute(sql, (tenant_id, idempotency_key))
            row = cursor.fetchone()
        if row is None:
            return None
        return self._row_to_record(row)

    def list_by_tenant(
        self,
        tenant_id: str,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> list[FrustrationSummaryRecord]:
        bounded_limit = max(1, min(limit, 200))
        bounded_offset = max(0, offset)
        sql = f"""
            SELECT id, tenant_id, idempotency_key, status, payload_json,
                   audit_checksum, created_at, updated_at
            FROM {ENTITY_TABLE_NAME}
            WHERE tenant_id = ?
            ORDER BY created_at DESC, id ASC
            LIMIT ? OFFSET ?
        """
        with self._lock:
            cursor = self._conn.execute(sql, (tenant_id, bounded_limit, bounded_offset))
            rows = cursor.fetchall()
        return [self._row_to_record(row) for row in rows]

    def tamper_payload_for_testing_only(self, tenant_id: str, record_id: str, raw_json: str) -> int:
        sql = f"""
            UPDATE {ENTITY_TABLE_NAME}
            SET payload_json = ?
            WHERE tenant_id = ? AND id = ?
        """
        with self._lock:
            cursor = self._conn.execute(sql, (raw_json, tenant_id, record_id))
            self._conn.commit()
            return cursor.rowcount

    def ping(self) -> bool:
        try:
            with self._lock:
                cursor = self._conn.execute("SELECT 1;")
                row = cursor.fetchone()
            return row is not None and int(row[0]) == 1
        except sqlite3.Error:
            return False

    def close(self) -> None:
        with self._lock:
            self._conn.close()


class AISessionReplayFrustrationAdapter:
    def __init__(
        self,
        *,
        store: SQLiteFallbackStateStore | None = None,
        circuit_breaker: CircuitBreaker | None = None,
        provider: ProviderCallable | None = None,
        connect_timeout_ms: int = CONNECT_TIMEOUT_MS,
        read_timeout_ms: int = READ_TIMEOUT_MS,
        total_timeout_ms: int = TOTAL_TIMEOUT_MS,
        max_retries: int = MAX_RETRIES,
        base_backoff_ms: float = 5.0,
        healthz_probe_interval_seconds: float = HEALTHZ_PROBE_INTERVAL_SECONDS,
        clock: Callable[[], float] | None = None,
        sleeper: Callable[[float], None] | None = None,
    ) -> None:
        self.store = store if store is not None else SQLiteFallbackStateStore()
        self.circuit_breaker = circuit_breaker if circuit_breaker is not None else CircuitBreaker(clock=clock)
        self._provider = provider
        self.connect_timeout_ms = connect_timeout_ms
        self.read_timeout_ms = read_timeout_ms
        self.total_timeout_ms = total_timeout_ms
        self.max_retries = max(1, max_retries)
        self._base_backoff_ms = max(0.0, base_backoff_ms)
        self._healthz_probe_interval_seconds = max(0.0, healthz_probe_interval_seconds)
        self._clock: Callable[[], float] = clock if clock is not None else time.monotonic
        self._sleeper: Callable[[float], None] = sleeper if sleeper is not None else time.sleep
        self._probe_lock = threading.Lock()
        self._last_probe_monotonic: float = -1.0
        self._last_probe_ok: bool = True
        self._last_probe_at: str = utc_now_iso()

    def set_provider(self, provider: ProviderCallable | None) -> None:
        self._provider = provider

    def invoke_provider(
        self,
        request: FrustrationSummaryRequest,
        tenant_id: str,
    ) -> tuple[dict[str, Any] | None, bool, str | None]:
        if self._provider is None:
            return None, False, None

        if not self.circuit_breaker.allow_request():
            if request.strict_provider:
                raise ProviderUnavailableError(
                    "Upstream AI frustration summary provider circuit is OPEN.",
                    reason="circuit_open",
                )
            return None, True, "circuit_open"

        deadline = self._clock() + (self.total_timeout_ms / 1000.0)
        last_error: str = "provider_failure"

        for attempt in range(self.max_retries):
            if self._clock() >= deadline:
                last_error = "total_timeout_exceeded"
                break
            try:
                result = self._provider(request, tenant_id)
                self.circuit_breaker.record_success()
                return result, False, None
            except Exception as exc:
                last_error = f"{type(exc).__name__}: {exc}"
                if attempt + 1 < self.max_retries:
                    jitter = random.uniform(0.5, 1.5)
                    delay_seconds = (self._base_backoff_ms * (2**attempt) * jitter) / 1000.0
                    remaining = max(0.0, deadline - self._clock())
                    sleep_time = min(delay_seconds, remaining)
                    if sleep_time > 0.0:
                        self._sleeper(sleep_time)

        self.circuit_breaker.record_failure()
        if request.strict_provider:
            raise ProviderUnavailableError(
                f"Upstream provider unavailable after {self.max_retries} attempts: {last_error}",
                reason=last_error,
            )
        return None, True, last_error

    def persist_record(self, record: FrustrationSummaryRecord) -> None:
        self.store.save_record(record)

    def load_record(self, tenant_id: str, record_id: str) -> FrustrationSummaryRecord | None:
        return self.store.get_by_id(tenant_id, record_id)

    def load_by_idempotency_key(
        self,
        tenant_id: str,
        idempotency_key: str,
    ) -> FrustrationSummaryRecord | None:
        return self.store.get_by_idempotency_key(tenant_id, idempotency_key)

    def list_records(
        self,
        tenant_id: str,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> list[FrustrationSummaryRecord]:
        return self.store.list_by_tenant(tenant_id, limit=limit, offset=offset)

    def probe_healthz(self, *, force: bool = False) -> tuple[bool, str, str]:
        with self._probe_lock:
            now = self._clock()
            should_probe = (
                force
                or self._last_probe_monotonic < 0.0
                or (now - self._last_probe_monotonic) >= self._healthz_probe_interval_seconds
            )
            if should_probe:
                self._last_probe_ok = self.store.ping()
                self._last_probe_monotonic = now
                self._last_probe_at = utc_now_iso()
            circuit_state = self.circuit_breaker.state.value
            return self._last_probe_ok, circuit_state, self._last_probe_at
