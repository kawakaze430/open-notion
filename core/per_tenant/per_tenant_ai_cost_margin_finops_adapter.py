from __future__ import annotations

import json
import time
import zlib
import queue
import random
import struct
import asyncio
import sqlite3
import threading
from collections.abc import Callable
from concurrent.futures import (
    ThreadPoolExecutor,
    TimeoutError as FuturesTimeoutError,
)
from enum import StrEnum
from pathlib import Path
from typing import Any, Final, Protocol, TypeVar, runtime_checkable

from core.per_tenant.per_tenant_ai_cost_margin_finops_schema import (
    BINARY_FRAME_MAGIC,
    BINARY_FRAME_VERSION,
    GENESIS_AUDIT_CHECKSUM,
    MAX_PAYLOAD_BYTES,
    BinaryFrameDecodeError,
    BinaryFrameEnvelope,
    BinaryFrameType,
    DomainEventEnvelope,
    OpenNotionCoreF03StateRecord,
    ProviderUnavailableError,
    StateStatus,
    TenantAuthorizationError,
)

# [SES-2] Exact resilience, timeout, circuit-breaker, and failover constants.
CONNECT_TIMEOUT_MS: Final[int] = 1500
SYNC_TIMEOUT_MS: Final[int] = 5000
MEDIA_PDF_TIMEOUT_MS: Final[int] = 30000
MAX_RETRIES: Final[int] = 3
CIRCUIT_BREAKER_FAILURE_THRESHOLD: Final[int] = 5
CIRCUIT_BREAKER_RECOVERY_SECONDS: Final[float] = 30.0
HEALTHZ_PROBE_INTERVAL_SECONDS: Final[float] = 15.0
FALLBACK_SWITCHOVER_BUDGET_MS: Final[float] = 500.0

BINARY_FRAME_HEADER_FORMAT: Final[str] = "!4sBBHI"
BINARY_FRAME_HEADER_SIZE: Final[int] = struct.calcsize(BINARY_FRAME_HEADER_FORMAT)
BINARY_FRAME_CRC_FORMAT: Final[str] = "!I"
BINARY_FRAME_CRC_SIZE: Final[int] = struct.calcsize(BINARY_FRAME_CRC_FORMAT)
BINARY_FRAME_MIN_SIZE: Final[int] = BINARY_FRAME_HEADER_SIZE + BINARY_FRAME_CRC_SIZE

_T = TypeVar("_T")


def encode_binary_frame(envelope: BinaryFrameEnvelope) -> bytes:
    """Encode a BinaryFrameEnvelope into the R07-F03 wire format with CRC32 footer."""
    body = {
        "tenant_id": envelope.tenant_id,
        "session_id": envelope.session_id,
        "lamport_clock": envelope.lamport_clock,
        "vector_clock": dict(envelope.vector_clock),
        "payload": envelope.payload,
    }
    payload_bytes = json.dumps(
        body,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    if len(payload_bytes) > MAX_PAYLOAD_BYTES:
        raise BinaryFrameDecodeError(
            f"Binary frame payload size {len(payload_bytes)} exceeds limit {MAX_PAYLOAD_BYTES}.",
        )
    header = struct.pack(
        BINARY_FRAME_HEADER_FORMAT,
        BINARY_FRAME_MAGIC,
        envelope.version,
        int(envelope.frame_type),
        0,
        len(payload_bytes),
    )
    crc32 = zlib.crc32(header + payload_bytes) & 0xFFFFFFFF
    footer = struct.pack(BINARY_FRAME_CRC_FORMAT, crc32)
    return header + payload_bytes + footer


def decode_binary_frame(raw: bytes) -> BinaryFrameEnvelope:
    """Decode and validate an R07-F03 binary WebSocket frame."""
    if not isinstance(raw, (bytes, bytearray, memoryview)):
        raise BinaryFrameDecodeError("Binary frame input must be bytes-like.")
    frame_bytes = bytes(raw)
    if len(frame_bytes) < BINARY_FRAME_MIN_SIZE:
        raise BinaryFrameDecodeError(
            f"Binary frame truncated: expected at least {BINARY_FRAME_MIN_SIZE} bytes, got {len(frame_bytes)}.",
        )

    magic, version, frame_type_raw, _flags, payload_len = struct.unpack(
        BINARY_FRAME_HEADER_FORMAT,
        frame_bytes[:BINARY_FRAME_HEADER_SIZE],
    )
    if magic != BINARY_FRAME_MAGIC:
        raise BinaryFrameDecodeError(
            f"Invalid binary frame magic: expected {BINARY_FRAME_MAGIC!r}, got {magic!r}.",
        )
    if version != BINARY_FRAME_VERSION:
        raise BinaryFrameDecodeError(
            f"Unsupported binary frame version: expected {BINARY_FRAME_VERSION}, got {version}.",
        )
    if payload_len > MAX_PAYLOAD_BYTES:
        raise BinaryFrameDecodeError(
            f"Binary frame payload length {payload_len} exceeds limit {MAX_PAYLOAD_BYTES}.",
        )

    expected_total = BINARY_FRAME_HEADER_SIZE + payload_len + BINARY_FRAME_CRC_SIZE
    if len(frame_bytes) != expected_total:
        raise BinaryFrameDecodeError(
            f"Binary frame length mismatch: expected {expected_total} bytes, got {len(frame_bytes)}.",
        )

    try:
        frame_type = BinaryFrameType(frame_type_raw)
    except ValueError as exc:
        raise BinaryFrameDecodeError(f"Unknown binary frame type: {frame_type_raw}.") from exc

    body_end = BINARY_FRAME_HEADER_SIZE + payload_len
    (expected_crc,) = struct.unpack(BINARY_FRAME_CRC_FORMAT, frame_bytes[body_end:])
    actual_crc = zlib.crc32(frame_bytes[:body_end]) & 0xFFFFFFFF
    if actual_crc != expected_crc:
        raise BinaryFrameDecodeError(
            f"Binary frame CRC32 mismatch: expected {expected_crc:#010x}, got {actual_crc:#010x}.",
        )

    payload_bytes = frame_bytes[BINARY_FRAME_HEADER_SIZE:body_end]
    try:
        decoded = json.loads(payload_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BinaryFrameDecodeError(f"Malformed binary frame JSON payload: {exc}") from exc

    if not isinstance(decoded, dict):
        raise BinaryFrameDecodeError("Binary frame JSON payload must be an object.")

    try:
        return BinaryFrameEnvelope(
            version=version,
            frame_type=frame_type,
            tenant_id=decoded["tenant_id"],
            session_id=decoded["session_id"],
            lamport_clock=decoded.get("lamport_clock", 0),
            vector_clock=decoded.get("vector_clock", {}),
            payload=decoded.get("payload", {}),
            crc32=actual_crc,
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise BinaryFrameDecodeError(f"Invalid binary frame envelope fields: {exc}") from exc


def _put_sync_nonblocking(target_queue: queue.Queue[bytes], frame_bytes: bytes) -> None:
    try:
        target_queue.put_nowait(frame_bytes)
    except queue.Full:
        try:
            target_queue.get_nowait()
        except queue.Empty:
            pass
        try:
            target_queue.put_nowait(frame_bytes)
        except queue.Full:
            pass


def _put_async_nonblocking(target_queue: asyncio.Queue[bytes], frame_bytes: bytes) -> None:
    try:
        target_queue.put_nowait(frame_bytes)
    except asyncio.QueueFull:
        try:
            target_queue.get_nowait()
        except asyncio.QueueEmpty:
            pass
        try:
            target_queue.put_nowait(frame_bytes)
        except asyncio.QueueFull:
            pass


class RealtimeSessionHub:
    """Tenant-isolated real-time binary frame hub supporting sync and async subscribers."""

    def __init__(self, default_queue_size: int = 256) -> None:
        self._lock = threading.RLock()
        self._default_queue_size = default_queue_size
        self._sync_sessions: dict[str, dict[str, queue.Queue[bytes]]] = {}
        self._async_sessions: dict[str, dict[str, tuple[asyncio.AbstractEventLoop, asyncio.Queue[bytes]]]] = {}

    def register_sync_session(self, tenant_id: str, session_id: str) -> queue.Queue[bytes]:
        """Register a synchronous queue subscriber isolated to tenant_id."""
        session_queue: queue.Queue[bytes] = queue.Queue(maxsize=self._default_queue_size)
        with self._lock:
            tenant_bucket = self._sync_sessions.setdefault(tenant_id, {})
            tenant_bucket[session_id] = session_queue
        return session_queue

    def unregister_sync_session(self, tenant_id: str, session_id: str) -> None:
        """Remove a synchronous queue subscriber."""
        with self._lock:
            tenant_bucket = self._sync_sessions.get(tenant_id)
            if tenant_bucket is None:
                return
            tenant_bucket.pop(session_id, None)
            if not tenant_bucket:
                self._sync_sessions.pop(tenant_id, None)

    def register_async_session(
        self,
        tenant_id: str,
        session_id: str,
        loop: asyncio.AbstractEventLoop,
    ) -> asyncio.Queue[bytes]:
        """Register an async WebSocket subscriber isolated to tenant_id."""
        session_queue: asyncio.Queue[bytes] = asyncio.Queue(maxsize=self._default_queue_size)
        with self._lock:
            tenant_bucket = self._async_sessions.setdefault(tenant_id, {})
            tenant_bucket[session_id] = (loop, session_queue)
        return session_queue

    def unregister_async_session(self, tenant_id: str, session_id: str) -> None:
        """Remove an async WebSocket subscriber."""
        with self._lock:
            tenant_bucket = self._async_sessions.get(tenant_id)
            if tenant_bucket is None:
                return
            tenant_bucket.pop(session_id, None)
            if not tenant_bucket:
                self._async_sessions.pop(tenant_id, None)

    def broadcast_frame(self, envelope: BinaryFrameEnvelope) -> int:
        """Encode a binary frame once and fan it out strictly to sessions for envelope.tenant_id."""
        frame_bytes = encode_binary_frame(envelope)
        with self._lock:
            sync_targets = list(self._sync_sessions.get(envelope.tenant_id, {}).values())
            async_targets = list(self._async_sessions.get(envelope.tenant_id, {}).values())

        notified = 0
        for sync_queue in sync_targets:
            _put_sync_nonblocking(sync_queue, frame_bytes)
            notified += 1

        for loop, async_queue in async_targets:
            if loop.is_closed():
                continue
            try:
                loop.call_soon_threadsafe(_put_async_nonblocking, async_queue, frame_bytes)
                notified += 1
            except RuntimeError:
                continue

        return notified

    def active_session_count(self, tenant_id: str | None = None) -> int:
        """Return total active sessions globally or scoped to a single tenant."""
        with self._lock:
            if tenant_id is not None:
                return len(self._sync_sessions.get(tenant_id, {})) + len(self._async_sessions.get(tenant_id, {}))
            sync_total = sum(len(sessions) for sessions in self._sync_sessions.values())
            async_total = sum(len(sessions) for sessions in self._async_sessions.values())
            return sync_total + async_total


class PoolDegradedError(RuntimeError):
    """Raised when the primary PostHog database pool is unavailable or degraded."""


@runtime_checkable
class PostHogPoolBackend(Protocol):
    """Primary PostgreSQL/ClickHouse pool backend contract for R07-F03 persistence."""

    def upsert_record(self, record: OpenNotionCoreF03StateRecord) -> OpenNotionCoreF03StateRecord: ...

    def get_record(self, tenant_id: str, record_id: str) -> OpenNotionCoreF03StateRecord | None: ...

    def get_by_idempotency_key(
        self,
        tenant_id: str,
        idempotency_key: str,
    ) -> OpenNotionCoreF03StateRecord | None: ...

    def list_records(
        self,
        tenant_id: str,
        limit: int = 50,
        offset: int = 0,
    ) -> list[OpenNotionCoreF03StateRecord]: ...

    def get_latest_audit_checksum(self, tenant_id: str) -> str: ...

    def append_domain_event(self, event: DomainEventEnvelope) -> None: ...

    def list_domain_events(self, tenant_id: str, limit: int = 100) -> list[DomainEventEnvelope]: ...

    def ping(self) -> bool: ...


class CircuitState(StrEnum):
    """Circuit breaker states."""

    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class CircuitBreaker:
    """Thread-safe circuit breaker with single-probe half-open gating and healthz cadence."""

    def __init__(
        self,
        failure_threshold: int = CIRCUIT_BREAKER_FAILURE_THRESHOLD,
        recovery_seconds: float = CIRCUIT_BREAKER_RECOVERY_SECONDS,
        healthz_probe_interval_seconds: float = HEALTHZ_PROBE_INTERVAL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._lock = threading.RLock()
        self._failure_threshold = max(1, failure_threshold)
        self._recovery_seconds = max(0.0, recovery_seconds)
        self._healthz_probe_interval_seconds = max(0.0, healthz_probe_interval_seconds)
        self._clock = clock
        self._state: CircuitState = CircuitState.CLOSED
        self._failure_count: int = 0
        self._opened_at: float | None = None
        self._half_open_probe_in_flight: bool = False
        self._last_healthz_probe_at: float | None = None

    @property
    def state(self) -> CircuitState:
        with self._lock:
            return self._state

    @property
    def failure_count(self) -> int:
        with self._lock:
            return self._failure_count

    @property
    def half_open_probe_in_flight(self) -> bool:
        with self._lock:
            return self._half_open_probe_in_flight

    def allow_request(self) -> bool:
        """Return whether a primary request may proceed (single-probe gate in HALF_OPEN)."""
        with self._lock:
            if self._state == CircuitState.CLOSED:
                return True
            if self._state == CircuitState.OPEN:
                now = self._clock()
                if self._opened_at is not None and (now - self._opened_at) >= self._recovery_seconds:
                    self._state = CircuitState.HALF_OPEN
                    self._half_open_probe_in_flight = True
                    return True
                return False
            if not self._half_open_probe_in_flight:
                self._half_open_probe_in_flight = True
                return True
            return False

    def release_half_open_probe(self) -> None:
        """Clear in-flight HALF_OPEN probe flag if a probe exits without settling."""
        with self._lock:
            if self._state == CircuitState.HALF_OPEN:
                self._half_open_probe_in_flight = False

    def record_success(self) -> None:
        """Close the circuit and reset failure counters."""
        with self._lock:
            self._state = CircuitState.CLOSED
            self._failure_count = 0
            self._opened_at = None
            self._half_open_probe_in_flight = False

    def record_failure(self) -> None:
        """Record a primary backend failure and trip/re-open the circuit as needed."""
        with self._lock:
            self._failure_count += 1
            if self._state == CircuitState.HALF_OPEN:
                self._state = CircuitState.OPEN
                self._opened_at = self._clock()
                self._half_open_probe_in_flight = False
                return
            if self._failure_count >= self._failure_threshold:
                self._state = CircuitState.OPEN
                self._opened_at = self._clock()
                self._half_open_probe_in_flight = False

    def should_probe_healthz(self) -> bool:
        """Return True when the healthz probe interval has elapsed."""
        with self._lock:
            if self._last_healthz_probe_at is None:
                return True
            return (self._clock() - self._last_healthz_probe_at) >= self._healthz_probe_interval_seconds

    def record_healthz_result(self, healthy: bool) -> None:
        """Record a healthz probe outcome and update circuit state."""
        with self._lock:
            self._last_healthz_probe_at = self._clock()
            if healthy:
                self.record_success()
            else:
                self.record_failure()


class SQLiteFallbackStateStore:
    """Thread-safe local SQLite fallback persistence store for R07-F03 state & domain events."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._db_path = str(db_path)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            if self._db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._init_schema()

    def _init_schema(self) -> None:
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS open_notion_core_f03_state_f03 (
                id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                status TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                payload_sha256 TEXT NOT NULL,
                audit_checksum TEXT NOT NULL,
                previous_audit_checksum TEXT NOT NULL,
                version INTEGER NOT NULL,
                lamport_clock INTEGER NOT NULL,
                vector_clock_json TEXT NOT NULL,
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
            CREATE INDEX IF NOT EXISTS idx_f03_state_tenant_updated
            ON open_notion_core_f03_state_f03 (tenant_id, updated_at DESC)
            """
        )
        self._conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_f03_state_tenant_clock
            ON open_notion_core_f03_state_f03 (tenant_id, lamport_clock)
            """
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS open_notion_core_f03_domain_events (
                event_id TEXT PRIMARY KEY,
                event_type TEXT NOT NULL,
                tenant_id TEXT NOT NULL,
                record_id TEXT NOT NULL,
                correlation_id TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        self._conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_f03_events_tenant_created
            ON open_notion_core_f03_domain_events (tenant_id, created_at DESC)
            """
        )
        self._conn.commit()

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> OpenNotionCoreF03StateRecord:
        payload = json.loads(row["payload_json"])
        vector_clock = json.loads(row["vector_clock_json"])
        transitions = json.loads(row["transitions_json"])
        return OpenNotionCoreF03StateRecord.model_validate(
            {
                "id": row["id"],
                "tenant_id": row["tenant_id"],
                "idempotency_key": row["idempotency_key"],
                "status": StateStatus(row["status"]),
                "payload_json": payload,
                "payload_sha256": row["payload_sha256"],
                "audit_checksum": row["audit_checksum"],
                "previous_audit_checksum": row["previous_audit_checksum"],
                "version": row["version"],
                "lamport_clock": row["lamport_clock"],
                "vector_clock": vector_clock,
                "degraded_fallback_used": bool(row["degraded_fallback_used"]),
                "correlation_id": row["correlation_id"],
                "transitions": transitions,
                "created_at": row["created_at"],
                "updated_at": row["updated_at"],
            }
        )

    def upsert_record(self, record: OpenNotionCoreF03StateRecord) -> OpenNotionCoreF03StateRecord:
        """Persist or update a FinOps state record with strict tenant-scoped conflict guard."""
        dumped = record.model_dump(mode="json")
        payload_json = json.dumps(dumped["payload_json"], sort_keys=True, separators=(",", ":"))
        vector_clock_json = json.dumps(dumped.get("vector_clock", {}), sort_keys=True, separators=(",", ":"))
        transitions_json = json.dumps(dumped.get("transitions", []), sort_keys=True, separators=(",", ":"))

        with self._lock:
            cursor = self._conn.execute(
                """
                INSERT INTO open_notion_core_f03_state_f03 (
                    id,
                    tenant_id,
                    idempotency_key,
                    status,
                    payload_json,
                    payload_sha256,
                    audit_checksum,
                    previous_audit_checksum,
                    version,
                    lamport_clock,
                    vector_clock_json,
                    degraded_fallback_used,
                    correlation_id,
                    transitions_json,
                    created_at,
                    updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    idempotency_key = excluded.idempotency_key,
                    status = excluded.status,
                    payload_json = excluded.payload_json,
                    payload_sha256 = excluded.payload_sha256,
                    audit_checksum = excluded.audit_checksum,
                    previous_audit_checksum = excluded.previous_audit_checksum,
                    version = excluded.version,
                    lamport_clock = excluded.lamport_clock,
                    vector_clock_json = excluded.vector_clock_json,
                    degraded_fallback_used = excluded.degraded_fallback_used,
                    correlation_id = excluded.correlation_id,
                    transitions_json = excluded.transitions_json,
                    updated_at = excluded.updated_at
                WHERE open_notion_core_f03_state_f03.tenant_id = excluded.tenant_id
                """,
                (
                    dumped["id"],
                    dumped["tenant_id"],
                    dumped["idempotency_key"],
                    str(dumped["status"]),
                    payload_json,
                    dumped["payload_sha256"],
                    dumped["audit_checksum"],
                    dumped["previous_audit_checksum"],
                    int(dumped["version"]),
                    int(dumped["lamport_clock"]),
                    vector_clock_json,
                    1 if dumped["degraded_fallback_used"] else 0,
                    dumped["correlation_id"],
                    transitions_json,
                    str(dumped["created_at"]),
                    str(dumped["updated_at"]),
                ),
            )
            self._conn.commit()
            if cursor.rowcount == 0:
                raise TenantAuthorizationError(
                    f"Record '{record.id}' belongs to a different tenant and cannot be overwritten.",
                    correlation_id=record.correlation_id,
                )
        return record

    def get_record(self, tenant_id: str, record_id: str) -> OpenNotionCoreF03StateRecord | None:
        """Fetch a single state record scoped to tenant_id."""
        with self._lock:
            row = self._conn.execute(
                """
                SELECT * FROM open_notion_core_f03_state_f03
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant_id, record_id),
            ).fetchone()
        return self._row_to_record(row) if row is not None else None

    def get_by_idempotency_key(
        self,
        tenant_id: str,
        idempotency_key: str,
    ) -> OpenNotionCoreF03StateRecord | None:
        """Fetch a single state record by (tenant_id, idempotency_key)."""
        with self._lock:
            row = self._conn.execute(
                """
                SELECT * FROM open_notion_core_f03_state_f03
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        return self._row_to_record(row) if row is not None else None

    def list_records(
        self,
        tenant_id: str,
        limit: int = 50,
        offset: int = 0,
    ) -> list[OpenNotionCoreF03StateRecord]:
        """List state records for tenant_id ordered by lamport_clock and updated_at."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM open_notion_core_f03_state_f03
                WHERE tenant_id = ?
                ORDER BY lamport_clock DESC, updated_at DESC, rowid DESC
                LIMIT ? OFFSET ?
                """,
                (tenant_id, max(1, limit), max(0, offset)),
            ).fetchall()
        return [self._row_to_record(row) for row in rows]

    def list_records_since_clock(
        self,
        tenant_id: str,
        since_lamport_clock: int,
        limit: int = 100,
    ) -> list[OpenNotionCoreF03StateRecord]:
        """List state records for tenant_id with lamport_clock strictly greater than since_lamport_clock."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM open_notion_core_f03_state_f03
                WHERE tenant_id = ? AND lamport_clock > ?
                ORDER BY lamport_clock ASC, rowid ASC
                LIMIT ?
                """,
                (tenant_id, int(since_lamport_clock), max(1, limit)),
            ).fetchall()
        return [self._row_to_record(row) for row in rows]

    def get_latest_audit_checksum(self, tenant_id: str) -> str:
        """Return the latest audit chain checksum for tenant_id or the genesis checksum."""
        with self._lock:
            row = self._conn.execute(
                """
                SELECT audit_checksum FROM open_notion_core_f03_state_f03
                WHERE tenant_id = ?
                ORDER BY lamport_clock DESC, rowid DESC
                LIMIT 1
                """,
                (tenant_id,),
            ).fetchone()
        if row is None:
            return GENESIS_AUDIT_CHECKSUM
        return str(row["audit_checksum"])

    def append_domain_event(self, event: DomainEventEnvelope) -> None:
        """Persist a domain event into the local SQLite outbox table."""
        dumped = event.model_dump(mode="json")
        event_id = str(dumped.get("event_id", ""))
        event_type = str(dumped.get("event_type", ""))
        tenant_id = str(dumped.get("tenant_id", ""))
        record_id = str(dumped.get("record_id", ""))
        correlation_id = str(dumped.get("correlation_id", ""))
        created_at = str(dumped.get("occurred_at", dumped.get("created_at", "")))
        payload_json = event.model_dump_json()

        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO open_notion_core_f03_domain_events (
                    event_id,
                    event_type,
                    tenant_id,
                    record_id,
                    correlation_id,
                    payload_json,
                    created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    event_type,
                    tenant_id,
                    record_id,
                    correlation_id,
                    payload_json,
                    created_at,
                ),
            )
            self._conn.commit()

    def list_domain_events(self, tenant_id: str, limit: int = 100) -> list[DomainEventEnvelope]:
        """List persisted domain events for tenant_id."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT payload_json FROM open_notion_core_f03_domain_events
                WHERE tenant_id = ?
                ORDER BY rowid DESC
                LIMIT ?
                """,
                (tenant_id, max(1, limit)),
            ).fetchall()
        return [DomainEventEnvelope.model_validate_json(row["payload_json"]) for row in rows]

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        with self._lock:
            self._conn.close()


class PerTenantFinOpsAdapter:
    """Resilient persistence adapter implementing StatePersistenceProtocol with SQLite failover."""

    def __init__(
        self,
        primary_backend: PostHogPoolBackend | None = None,
        fallback_store: SQLiteFallbackStateStore | None = None,
        circuit_breaker: CircuitBreaker | None = None,
        allow_fallback: bool = True,
        sync_timeout_ms: int = SYNC_TIMEOUT_MS,
        max_retries: int = MAX_RETRIES,
    ) -> None:
        self._lock = threading.RLock()
        self._primary_backend = primary_backend
        self._fallback_store = fallback_store if fallback_store is not None else SQLiteFallbackStateStore(":memory:")
        self._circuit_breaker = circuit_breaker if circuit_breaker is not None else CircuitBreaker()
        self._allow_fallback = allow_fallback
        self._sync_timeout_ms = max(1, sync_timeout_ms)
        self._max_retries = max(1, max_retries)
        self._last_switchover_ms: float = 0.0
        self._degraded_mode: bool = primary_backend is None
        self._executor = ThreadPoolExecutor(max_workers=8, thread_name_prefix="r07-f03-primary")

    @property
    def last_switchover_ms(self) -> float:
        with self._lock:
            return self._last_switchover_ms

    @property
    def circuit_state(self) -> CircuitState:
        return self._circuit_breaker.state

    @property
    def is_degraded(self) -> bool:
        with self._lock:
            return self._degraded_mode

    def _run_primary_with_timeout(self, primary_fn: Callable[[], _T], timeout_s: float) -> _T:
        future = self._executor.submit(primary_fn)
        try:
            return future.result(timeout=max(0.005, timeout_s))
        except FuturesTimeoutError as exc:
            future.cancel()
            raise TimeoutError(
                f"Primary backend call exceeded timeout budget ({timeout_s * 1000.0:.1f}ms).",
            ) from exc

    def _execute_with_resilience(
        self,
        operation_name: str,
        primary_fn: Callable[[], _T],
        fallback_fn: Callable[[], _T],
        allow_fallback: bool | None = None,
    ) -> tuple[_T, bool]:
        fallback_enabled = self._allow_fallback if allow_fallback is None else allow_fallback
        total_budget_s = min(self._sync_timeout_ms, FALLBACK_SWITCHOVER_BUDGET_MS) / 1000.0
        # Reserve 60ms for SQLite fallback write so total failover stays strictly under 500ms.
        primary_budget_s = max(0.05, total_budget_s - 0.06)

        if self._primary_backend is None:
            if not fallback_enabled:
                raise ProviderUnavailableError(
                    f"Primary backend is not configured for '{operation_name}' and fallback is disabled.",
                )
            start = time.perf_counter()
            result = fallback_fn()
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            with self._lock:
                self._last_switchover_ms = elapsed_ms
                self._degraded_mode = True
            return result, True

        last_error: Exception | None = None
        switchover_start = time.perf_counter()
        primary_deadline = switchover_start + primary_budget_s

        if self._circuit_breaker.allow_request():
            probe_settled = False
            try:
                for attempt in range(self._max_retries):
                    remaining_s = primary_deadline - time.perf_counter()
                    if remaining_s <= 0.0:
                        last_error = TimeoutError(
                            f"Primary backend exceeded switchover budget ({FALLBACK_SWITCHOVER_BUDGET_MS}ms).",
                        )
                        self._circuit_breaker.record_failure()
                        probe_settled = True
                        break
                    try:
                        result = self._run_primary_with_timeout(primary_fn, remaining_s)
                    except (PoolDegradedError, TimeoutError, ConnectionError, OSError) as exc:
                        last_error = exc
                        self._circuit_breaker.record_failure()
                        probe_settled = True
                        if self._circuit_breaker.state == CircuitState.OPEN or attempt == self._max_retries - 1:
                            break
                        post_err_remaining = primary_deadline - time.perf_counter()
                        if post_err_remaining <= 0.015:
                            break
                        base_delay_s = min(0.02 * (2**attempt), 0.08)
                        jittered_delay_s = random.uniform(0.0, min(base_delay_s, post_err_remaining - 0.01))
                        if jittered_delay_s > 0.0:
                            time.sleep(jittered_delay_s)
                        continue
                    self._circuit_breaker.record_success()
                    probe_settled = True
                    with self._lock:
                        self._degraded_mode = False
                    return result, False
            finally:
                if not probe_settled:
                    self._circuit_breaker.release_half_open_probe()

        if not fallback_enabled:
            reason = f": {last_error}" if last_error is not None else " (circuit open)"
            raise ProviderUnavailableError(
                f"Primary backend unavailable for '{operation_name}'{reason}.",
            )

        result = fallback_fn()
        elapsed_ms = (time.perf_counter() - switchover_start) * 1000.0
        with self._lock:
            self._last_switchover_ms = elapsed_ms
            self._degraded_mode = True
        return result, True

    def save_record(
        self,
        record: OpenNotionCoreF03StateRecord,
        *,
        allow_fallback: bool | None = None,
    ) -> tuple[OpenNotionCoreF03StateRecord, bool]:
        """Persist or update a record and return (saved_record, used_fallback)."""
        primary = self._primary_backend

        def _primary() -> OpenNotionCoreF03StateRecord:
            assert primary is not None
            return primary.upsert_record(record)

        def _fallback() -> OpenNotionCoreF03StateRecord:
            degraded_record = record.model_copy(update={"degraded_fallback_used": True})
            return self._fallback_store.upsert_record(degraded_record)

        return self._execute_with_resilience(
            "save_record",
            _primary,
            _fallback,
            allow_fallback=allow_fallback,
        )

    def upsert_record(
        self,
        record: OpenNotionCoreF03StateRecord,
        *,
        allow_fallback: bool | None = None,
    ) -> OpenNotionCoreF03StateRecord:
        """Direct alias returning only the saved OpenNotionCoreF03StateRecord."""
        saved, _used_fallback = self.save_record(record, allow_fallback=allow_fallback)
        return saved

    def get_by_id(
        self,
        tenant_id: str,
        record_id: str,
        *,
        allow_fallback: bool | None = None,
    ) -> tuple[OpenNotionCoreF03StateRecord | None, bool]:
        """Fetch a record by ID and return (record_or_none, used_fallback)."""
        primary = self._primary_backend

        def _primary() -> OpenNotionCoreF03StateRecord | None:
            assert primary is not None
            return primary.get_record(tenant_id, record_id)

        def _fallback() -> OpenNotionCoreF03StateRecord | None:
            return self._fallback_store.get_record(tenant_id, record_id)

        return self._execute_with_resilience(
            "get_by_id",
            _primary,
            _fallback,
            allow_fallback=allow_fallback,
        )

    def get_record(
        self,
        tenant_id: str,
        record_id: str,
        *,
        allow_fallback: bool | None = None,
    ) -> OpenNotionCoreF03StateRecord | None:
        """Direct alias returning only the record or None."""
        record, _used_fallback = self.get_by_id(tenant_id, record_id, allow_fallback=allow_fallback)
        return record

    def get_by_idempotency_key(
        self,
        tenant_id: str,
        idempotency_key: str,
        *,
        allow_fallback: bool | None = None,
    ) -> tuple[OpenNotionCoreF03StateRecord | None, bool]:
        """Fetch a record by (tenant_id, idempotency_key) and return (record_or_none, used_fallback)."""
        primary = self._primary_backend

        def _primary() -> OpenNotionCoreF03StateRecord | None:
            assert primary is not None
            return primary.get_by_idempotency_key(tenant_id, idempotency_key)

        def _fallback() -> OpenNotionCoreF03StateRecord | None:
            return self._fallback_store.get_by_idempotency_key(tenant_id, idempotency_key)

        return self._execute_with_resilience(
            "get_by_idempotency_key",
            _primary,
            _fallback,
            allow_fallback=allow_fallback,
        )

    def list_by_tenant(
        self,
        tenant_id: str,
        *,
        limit: int = 50,
        offset: int = 0,
        allow_fallback: bool | None = None,
    ) -> tuple[list[OpenNotionCoreF03StateRecord], bool]:
        """List records for tenant_id and return (records, used_fallback)."""
        primary = self._primary_backend

        def _primary() -> list[OpenNotionCoreF03StateRecord]:
            assert primary is not None
            return primary.list_records(tenant_id, limit=limit, offset=offset)

        def _fallback() -> list[OpenNotionCoreF03StateRecord]:
            return self._fallback_store.list_records(tenant_id, limit=limit, offset=offset)

        return self._execute_with_resilience(
            "list_by_tenant",
            _primary,
            _fallback,
            allow_fallback=allow_fallback,
        )

    def list_records(
        self,
        tenant_id: str,
        limit: int = 50,
        offset: int = 0,
        *,
        allow_fallback: bool | None = None,
    ) -> list[OpenNotionCoreF03StateRecord]:
        """Direct alias returning only the list of records."""
        records, _used_fallback = self.list_by_tenant(
            tenant_id,
            limit=limit,
            offset=offset,
            allow_fallback=allow_fallback,
        )
        return records

    def list_records_since_clock(
        self,
        tenant_id: str,
        since_lamport_clock: int,
        limit: int = 100,
        *,
        allow_fallback: bool | None = None,
    ) -> list[OpenNotionCoreF03StateRecord]:
        primary = self._primary_backend

        def _primary() -> list[OpenNotionCoreF03StateRecord]:
            assert primary is not None
            records = primary.list_records(tenant_id, limit=max(limit, 500), offset=0)
            filtered = [r for r in records if r.lamport_clock > since_lamport_clock]
            filtered.sort(key=lambda r: r.lamport_clock)
            return filtered[:limit]

        def _fallback() -> list[OpenNotionCoreF03StateRecord]:
            return self._fallback_store.list_records_since_clock(
                tenant_id,
                since_lamport_clock=since_lamport_clock,
                limit=limit,
            )

        result, _ = self._execute_with_resilience(
            "list_records_since_clock",
            _primary,
            _fallback,
            allow_fallback=allow_fallback,
        )
        return result

    def get_latest_audit_checksum(
        self,
        tenant_id: str,
        *,
        allow_fallback: bool | None = None,
    ) -> str:
        primary = self._primary_backend

        def _primary() -> str:
            assert primary is not None
            return primary.get_latest_audit_checksum(tenant_id)

        def _fallback() -> str:
            return self._fallback_store.get_latest_audit_checksum(tenant_id)

        result, _ = self._execute_with_resilience(
            "get_latest_audit_checksum",
            _primary,
            _fallback,
            allow_fallback=allow_fallback,
        )
        return result

    def publish_domain_event(
        self,
        event: DomainEventEnvelope,
        *,
        allow_fallback: bool | None = None,
    ) -> bool:
        """Publish a domain event and return whether fallback was used."""
        primary = self._primary_backend

        def _primary() -> None:
            assert primary is not None
            primary.append_domain_event(event)

        def _fallback() -> None:
            self._fallback_store.append_domain_event(event)

        _, used_fallback = self._execute_with_resilience(
            "publish_domain_event",
            _primary,
            _fallback,
            allow_fallback=allow_fallback,
        )
        return used_fallback

    def append_domain_event(
        self,
        event: DomainEventEnvelope,
        *,
        allow_fallback: bool | None = None,
    ) -> None:
        """Direct alias for publish_domain_event."""
        self.publish_domain_event(event, allow_fallback=allow_fallback)

    def list_domain_events(
        self,
        tenant_id: str,
        limit: int = 100,
        *,
        allow_fallback: bool | None = None,
    ) -> list[DomainEventEnvelope]:
        primary = self._primary_backend

        def _primary() -> list[DomainEventEnvelope]:
            assert primary is not None
            return primary.list_domain_events(tenant_id, limit=limit)

        def _fallback() -> list[DomainEventEnvelope]:
            return self._fallback_store.list_domain_events(tenant_id, limit=limit)

        result, _ = self._execute_with_resilience(
            "list_domain_events",
            _primary,
            _fallback,
            allow_fallback=allow_fallback,
        )
        return result

    def healthz_probe(self, *, force: bool = False) -> dict[str, Any]:
        """Run a cadence-gated healthz probe against the primary pool and return health status."""
        probed = False
        healthy = self._primary_backend is None

        if self._primary_backend is not None and (force or self._circuit_breaker.should_probe_healthz()):
            probed = True
            try:
                healthy = bool(self._run_primary_with_timeout(self._primary_backend.ping, CONNECT_TIMEOUT_MS / 1000.0))
            except Exception:
                healthy = False
            self._circuit_breaker.record_healthz_result(healthy)
            with self._lock:
                self._degraded_mode = not healthy

        with self._lock:
            degraded = self._degraded_mode
            last_switchover = self._last_switchover_ms

        return {
            "status": "degraded" if (self._primary_backend is not None and degraded) else "ok",
            "circuit_state": self._circuit_breaker.state.value,
            "failure_count": self._circuit_breaker.failure_count,
            "primary_configured": self._primary_backend is not None,
            "degraded_mode": degraded,
            "last_switchover_ms": round(last_switchover, 3),
            "fallback_switchover_budget_ms": FALLBACK_SWITCHOVER_BUDGET_MS,
            "probed": probed,
        }


__all__ = [
    "BINARY_FRAME_CRC_FORMAT",
    "BINARY_FRAME_CRC_SIZE",
    "BINARY_FRAME_HEADER_FORMAT",
    "BINARY_FRAME_HEADER_SIZE",
    "BINARY_FRAME_MIN_SIZE",
    "CIRCUIT_BREAKER_FAILURE_THRESHOLD",
    "CIRCUIT_BREAKER_RECOVERY_SECONDS",
    "CONNECT_TIMEOUT_MS",
    "FALLBACK_SWITCHOVER_BUDGET_MS",
    "HEALTHZ_PROBE_INTERVAL_SECONDS",
    "MAX_RETRIES",
    "MEDIA_PDF_TIMEOUT_MS",
    "SYNC_TIMEOUT_MS",
    "CircuitBreaker",
    "CircuitState",
    "PerTenantFinOpsAdapter",
    "PoolDegradedError",
    "PostHogPoolBackend",
    "RealtimeSessionHub",
    "SQLiteFallbackStateStore",
    "decode_binary_frame",
    "encode_binary_frame",
]
