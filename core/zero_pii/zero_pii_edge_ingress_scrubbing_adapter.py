from __future__ import annotations

import json
import time
import random
import sqlite3
import threading
import urllib.error
import urllib.request
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from core.zero_pii.zero_pii_edge_ingress_scrubbing_schema import (
    CIRCUIT_FAILURE_THRESHOLD,
    CIRCUIT_PROBE_SECONDS,
    CIRCUIT_WINDOW_SECONDS,
    DEFAULT_CONNECT_TIMEOUT_MS,
    DEFAULT_MAX_RETRIES,
    DEFAULT_OVERALL_TIMEOUT_MS,
    DEFAULT_READ_TIMEOUT_MS,
    ENTITY_TABLE_NAME,
    QUEUE_TABLE_NAME,
    CircuitOpenError,
    CircuitState,
    CloudEventEnvelope,
    DeliveryStatus,
    DownstreamTarget,
    ProviderUnavailableError,
    TargetDeliveryResult,
    canonical_json_bytes,
    compute_sha256_hex,
)


def _utc_now_iso() -> str:
    return datetime.now(tz=UTC).isoformat()


class StateStoreProtocol(Protocol):
    """Protocol for primary or fallback state persistence."""

    def upsert_state(self, record: dict[str, Any]) -> None: ...

    def get_by_id(self, tenant_id: str, record_id: str) -> dict[str, Any] | None: ...

    def get_by_idempotency_key(
        self,
        tenant_id: str,
        idempotency_key: str,
    ) -> dict[str, Any] | None: ...

    def list_by_tenant(
        self,
        tenant_id: str,
        limit: int = 50,
        offset: int = 0,
    ) -> list[dict[str, Any]]: ...


class WebhookDispatcher(Protocol):
    """Protocol for delivering a CloudEvent to a downstream target."""

    def __call__(
        self,
        target: DownstreamTarget,
        cloud_event: CloudEventEnvelope,
        delivery_key: str,
        timeout_seconds: float,
    ) -> None: ...


def default_http_webhook_dispatcher(
    target: DownstreamTarget,
    cloud_event: CloudEventEnvelope,
    delivery_key: str,
    timeout_seconds: float,
) -> None:
    """Deliver a CloudEvents 1.0 payload via HTTP POST with idempotency headers."""
    body = canonical_json_bytes(cloud_event.model_dump(mode="json"))
    req = urllib.request.Request(
        url=target.endpoint_url,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/cloudevents+json",
            "Idempotency-Key": delivery_key,
            "X-Zero-Pii-Target": target.target_id,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
            status_code = getattr(resp, "status", 200)
            if status_code >= 500 or status_code == 429:
                raise ProviderUnavailableError(
                    f"Target '{target.target_id}' returned HTTP {status_code}.",
                    details={"target_id": target.target_id, "http_status": status_code},
                )
    except urllib.error.HTTPError as exc:
        raise ProviderUnavailableError(
            f"Target '{target.target_id}' HTTP error {exc.code}.",
            details={"target_id": target.target_id, "http_status": exc.code},
        ) from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise ProviderUnavailableError(
            f"Target '{target.target_id}' transport failure: {exc}",
            details={"target_id": target.target_id},
        ) from exc


@dataclass
class _TargetBreakerState:
    state: CircuitState = CircuitState.CLOSED
    failure_timestamps: deque[float] = field(default_factory=deque)
    opened_at: float | None = None
    probe_in_flight: bool = False
    total_failures: int = 0
    total_successes: int = 0


class PerTargetCircuitBreakerRegistry:
    """Per-downstream-target circuit breaker registry with single-probe HALF_OPEN."""

    def __init__(
        self,
        *,
        failure_threshold: int = CIRCUIT_FAILURE_THRESHOLD,
        window_seconds: float = CIRCUIT_WINDOW_SECONDS,
        probe_seconds: float = CIRCUIT_PROBE_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._failure_threshold = failure_threshold
        self._window_seconds = window_seconds
        self._probe_seconds = probe_seconds
        self._clock = clock
        self._lock = threading.RLock()
        self._targets: dict[str, _TargetBreakerState] = {}

    def _get_or_create(self, target_id: str) -> _TargetBreakerState:
        breaker = self._targets.get(target_id)
        if breaker is None:
            breaker = _TargetBreakerState()
            self._targets[target_id] = breaker
        return breaker

    def _prune_failures(self, breaker: _TargetBreakerState, now: float) -> None:
        cutoff = now - self._window_seconds
        while breaker.failure_timestamps and breaker.failure_timestamps[0] < cutoff:
            breaker.failure_timestamps.popleft()

    def allow_request(self, target_id: str) -> bool:
        """Check whether a request is permitted for target_id, enforcing single-probe HALF_OPEN."""
        now = self._clock()
        with self._lock:
            breaker = self._get_or_create(target_id)
            if breaker.state == CircuitState.CLOSED:
                return True
            if breaker.state == CircuitState.OPEN:
                if breaker.opened_at is not None and (now - breaker.opened_at) >= self._probe_seconds:
                    breaker.state = CircuitState.HALF_OPEN
                    breaker.probe_in_flight = True
                    return True
                return False
            # HALF_OPEN: strictly allow only a single probe in flight
            if not breaker.probe_in_flight:
                breaker.probe_in_flight = True
                return True
            return False

    def record_success(self, target_id: str) -> CircuitState:
        """Record a successful delivery and close any HALF_OPEN circuit."""
        with self._lock:
            breaker = self._get_or_create(target_id)
            breaker.total_successes += 1
            breaker.failure_timestamps.clear()
            breaker.opened_at = None
            breaker.probe_in_flight = False
            breaker.state = CircuitState.CLOSED
            return breaker.state

    def record_failure(self, target_id: str) -> CircuitState:
        """Record a delivery failure and trip the circuit when threshold is reached."""
        now = self._clock()
        with self._lock:
            breaker = self._get_or_create(target_id)
            breaker.total_failures += 1
            if breaker.state == CircuitState.HALF_OPEN:
                breaker.state = CircuitState.OPEN
                breaker.opened_at = now
                breaker.probe_in_flight = False
                return breaker.state

            self._prune_failures(breaker, now)
            breaker.failure_timestamps.append(now)
            if len(breaker.failure_timestamps) >= self._failure_threshold:
                breaker.state = CircuitState.OPEN
                breaker.opened_at = now
                breaker.probe_in_flight = False
            return breaker.state

    def get_state(self, target_id: str) -> CircuitState:
        """Return the current circuit state for target_id without mutating probe state."""
        now = self._clock()
        with self._lock:
            breaker = self._targets.get(target_id)
            if breaker is None:
                return CircuitState.CLOSED
            if (
                breaker.state == CircuitState.OPEN
                and breaker.opened_at is not None
                and (now - breaker.opened_at) >= self._probe_seconds
            ):
                return CircuitState.HALF_OPEN
            return breaker.state

    def snapshot(self) -> dict[str, dict[str, Any]]:
        """Return a thread-safe snapshot of all target circuit states."""
        now = self._clock()
        with self._lock:
            result: dict[str, dict[str, Any]] = {}
            for target_id, breaker in self._targets.items():
                self._prune_failures(breaker, now)
                result[target_id] = {
                    "state": self.get_state(target_id).value,
                    "recent_failures": len(breaker.failure_timestamps),
                    "total_failures": breaker.total_failures,
                    "total_successes": breaker.total_successes,
                    "probe_in_flight": breaker.probe_in_flight,
                }
            return result

    def reset(self, target_id: str | None = None) -> None:
        with self._lock:
            if target_id is None:
                self._targets.clear()
            else:
                self._targets.pop(target_id, None)


class SQLiteFallbackStateStore:
    """SQLite WAL state store for open_notion_core_f07_state_f07 and durable delivery queue."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._db_path = str(db_path)
        self._lock = threading.RLock()
        if self._db_path != ":memory:":
            Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(
            self._db_path,
            timeout=5.0,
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
            cursor.execute("PRAGMA busy_timeout=5000;")
            cursor.execute("PRAGMA foreign_keys=ON;")
            cursor.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {ENTITY_TABLE_NAME} (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    status TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    audit_checksum TEXT NOT NULL,
                    request_fingerprint TEXT NOT NULL,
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
            cursor.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {QUEUE_TABLE_NAME} (
                    delivery_key TEXT PRIMARY KEY,
                    record_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    target_id TEXT NOT NULL,
                    endpoint_url TEXT NOT NULL,
                    event_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    last_error TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE(tenant_id, record_id, target_id)
                )
                """
            )
            cursor.execute(
                f"""
                CREATE INDEX IF NOT EXISTS idx_{QUEUE_TABLE_NAME}_tenant_record
                ON {QUEUE_TABLE_NAME} (tenant_id, record_id)
                """
            )
            self._conn.commit()

    def _row_to_record(self, row: sqlite3.Row) -> dict[str, Any]:
        payload_envelope = json.loads(row["payload_json"])
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "status": row["status"],
            "payload_json": row["payload_json"],
            "payload_data": payload_envelope,
            "audit_checksum": row["audit_checksum"],
            "request_fingerprint": row["request_fingerprint"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def upsert_state(self, record: dict[str, Any]) -> None:
        """Persist or update a tenant-scoped state row with tenant guard in ON CONFLICT."""
        payload_json = (
            record["payload_json"]
            if isinstance(record.get("payload_json"), str)
            else canonical_json_bytes(record["payload_data"]).decode("utf-8")
        )
        with self._lock:
            self._conn.execute(
                f"""
                INSERT INTO {ENTITY_TABLE_NAME} (
                    id,
                    tenant_id,
                    idempotency_key,
                    status,
                    payload_json,
                    audit_checksum,
                    request_fingerprint,
                    created_at,
                    updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    status = excluded.status,
                    payload_json = excluded.payload_json,
                    audit_checksum = excluded.audit_checksum,
                    updated_at = excluded.updated_at
                WHERE tenant_id = excluded.tenant_id
                """,
                (
                    record["id"],
                    record["tenant_id"],
                    record["idempotency_key"],
                    record["status"],
                    payload_json,
                    record["audit_checksum"],
                    record["request_fingerprint"],
                    record["created_at"],
                    record["updated_at"],
                ),
            )
            self._conn.commit()

    def get_by_id(self, tenant_id: str, record_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                f"""
                SELECT id, tenant_id, idempotency_key, status, payload_json,
                       audit_checksum, request_fingerprint, created_at, updated_at
                FROM {ENTITY_TABLE_NAME}
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant_id, record_id),
            ).fetchone()
            return self._row_to_record(row) if row is not None else None

    def get_by_idempotency_key(
        self,
        tenant_id: str,
        idempotency_key: str,
    ) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                f"""
                SELECT id, tenant_id, idempotency_key, status, payload_json,
                       audit_checksum, request_fingerprint, created_at, updated_at
                FROM {ENTITY_TABLE_NAME}
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
            return self._row_to_record(row) if row is not None else None

    def list_by_tenant(
        self,
        tenant_id: str,
        limit: int = 50,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 500))
        safe_offset = max(0, offset)
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT id, tenant_id, idempotency_key, status, payload_json,
                       audit_checksum, request_fingerprint, created_at, updated_at
                FROM {ENTITY_TABLE_NAME}
                WHERE tenant_id = ?
                ORDER BY created_at DESC, id DESC
                LIMIT ? OFFSET ?
                """,
                (tenant_id, safe_limit, safe_offset),
            ).fetchall()
            return [self._row_to_record(row) for row in rows]

    def enqueue_delivery(
        self,
        *,
        delivery_key: str,
        record_id: str,
        tenant_id: str,
        target_id: str,
        endpoint_url: str,
        event_json: str,
    ) -> dict[str, Any]:
        """Insert a durable delivery queue item if absent and return its current row."""
        now = _utc_now_iso()
        with self._lock:
            self._conn.execute(
                f"""
                INSERT OR IGNORE INTO {QUEUE_TABLE_NAME} (
                    delivery_key,
                    record_id,
                    tenant_id,
                    target_id,
                    endpoint_url,
                    event_json,
                    status,
                    attempts,
                    last_error,
                    created_at,
                    updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, NULL, ?, ?)
                """,
                (
                    delivery_key,
                    record_id,
                    tenant_id,
                    target_id,
                    endpoint_url,
                    event_json,
                    DeliveryStatus.PENDING.value,
                    now,
                    now,
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                f"""
                SELECT delivery_key, record_id, tenant_id, target_id, endpoint_url,
                       event_json, status, attempts, last_error, created_at, updated_at
                FROM {QUEUE_TABLE_NAME}
                WHERE tenant_id = ? AND delivery_key = ?
                """,
                (tenant_id, delivery_key),
            ).fetchone()
            if row is None:
                raise ProviderUnavailableError(
                    "Failed to read back durable delivery queue row.",
                    details={"delivery_key": delivery_key},
                )
            return dict(row)

    def update_delivery_status(
        self,
        *,
        tenant_id: str,
        delivery_key: str,
        status: DeliveryStatus,
        attempts: int,
        last_error: str | None = None,
    ) -> None:
        now = _utc_now_iso()
        with self._lock:
            self._conn.execute(
                f"""
                UPDATE {QUEUE_TABLE_NAME}
                SET status = ?, attempts = ?, last_error = ?, updated_at = ?
                WHERE tenant_id = ? AND delivery_key = ?
                """,
                (status.value, attempts, last_error, now, tenant_id, delivery_key),
            )
            self._conn.commit()

    def get_delivery(self, tenant_id: str, delivery_key: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                f"""
                SELECT delivery_key, record_id, tenant_id, target_id, endpoint_url,
                       event_json, status, attempts, last_error, created_at, updated_at
                FROM {QUEUE_TABLE_NAME}
                WHERE tenant_id = ? AND delivery_key = ?
                """,
                (tenant_id, delivery_key),
            ).fetchone()
            return dict(row) if row is not None else None

    def list_deliveries(self, tenant_id: str, record_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT delivery_key, record_id, tenant_id, target_id, endpoint_url,
                       event_json, status, attempts, last_error, created_at, updated_at
                FROM {QUEUE_TABLE_NAME}
                WHERE tenant_id = ? AND record_id = ?
                ORDER BY target_id ASC
                """,
                (tenant_id, record_id),
            ).fetchall()
            return [dict(row) for row in rows]

    @property
    def db_path(self) -> str:
        return self._db_path

    def close(self) -> None:
        with self._lock:
            self._conn.close()


class ZeroPiiEdgeScrubbingAdapter:
    """Resilient storage and per-target CloudEvents delivery adapter."""

    def __init__(
        self,
        *,
        fallback_store: SQLiteFallbackStateStore | None = None,
        primary_store: StateStoreProtocol | None = None,
        circuit_registry: PerTargetCircuitBreakerRegistry | None = None,
        webhook_dispatcher: WebhookDispatcher | None = None,
        connect_timeout_ms: int = DEFAULT_CONNECT_TIMEOUT_MS,
        read_timeout_ms: int = DEFAULT_READ_TIMEOUT_MS,
        overall_timeout_ms: int = DEFAULT_OVERALL_TIMEOUT_MS,
        max_retries: int = DEFAULT_MAX_RETRIES,
        base_backoff_seconds: float = 0.02,
        sleep_fn: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.fallback_store = fallback_store or SQLiteFallbackStateStore(":memory:")
        self.primary_store = primary_store
        self.circuit_registry = circuit_registry or PerTargetCircuitBreakerRegistry(clock=clock)
        self._webhook_dispatcher: WebhookDispatcher = webhook_dispatcher or default_http_webhook_dispatcher
        self.connect_timeout_ms = connect_timeout_ms
        self.read_timeout_ms = read_timeout_ms
        self.overall_timeout_ms = overall_timeout_ms
        self.max_retries = max(1, max_retries)
        self._base_backoff_seconds = max(0.0, base_backoff_seconds)
        self._sleep_fn = sleep_fn
        self._clock = clock
        self._rng = random.Random()
        self._delivery_locks_guard = threading.RLock()
        self._delivery_locks: dict[str, threading.RLock] = {}

    def _get_delivery_lock(self, delivery_key: str) -> threading.RLock:
        with self._delivery_locks_guard:
            lock = self._delivery_locks.get(delivery_key)
            if lock is None:
                lock = threading.RLock()
                self._delivery_locks[delivery_key] = lock
            return lock

    @property
    def storage_backend_name(self) -> str:
        if self.primary_store is not None:
            return "primary+sqlite_wal_fallback"
        return "sqlite_wal"

    def save_state(
        self,
        record: dict[str, Any],
        *,
        allow_degraded_fallback: bool = True,
    ) -> bool:
        """Persist state to primary store if present, falling back to SQLite WAL (<500ms).

        Returns True if degraded fallback was used, False otherwise.
        """
        if self.primary_store is not None:
            try:
                self.primary_store.upsert_state(record)
                self.fallback_store.upsert_state(record)
                return False
            except Exception as exc:
                if not allow_degraded_fallback:
                    raise ProviderUnavailableError(
                        f"Primary state store unavailable: {exc}",
                        details={"backend": "primary_store"},
                    ) from exc
                self.fallback_store.upsert_state(record)
                return True

        self.fallback_store.upsert_state(record)
        return False

    def get_by_id(self, tenant_id: str, record_id: str) -> dict[str, Any] | None:
        if self.primary_store is not None:
            try:
                found = self.primary_store.get_by_id(tenant_id, record_id)
                if found is not None:
                    return found
            except Exception:
                pass
        return self.fallback_store.get_by_id(tenant_id, record_id)

    def get_by_idempotency_key(
        self,
        tenant_id: str,
        idempotency_key: str,
    ) -> dict[str, Any] | None:
        if self.primary_store is not None:
            try:
                found = self.primary_store.get_by_idempotency_key(tenant_id, idempotency_key)
                if found is not None:
                    return found
            except Exception:
                pass
        return self.fallback_store.get_by_idempotency_key(tenant_id, idempotency_key)

    def list_by_tenant(
        self,
        tenant_id: str,
        limit: int = 50,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        if self.primary_store is not None:
            try:
                return self.primary_store.list_by_tenant(tenant_id, limit=limit, offset=offset)
            except Exception:
                pass
        return self.fallback_store.list_by_tenant(tenant_id, limit=limit, offset=offset)

    def dispatch_to_target(
        self,
        *,
        tenant_id: str,
        record_id: str,
        target: DownstreamTarget,
        cloud_event: CloudEventEnvelope,
        allow_degraded_fallback: bool = True,
    ) -> TargetDeliveryResult:
        """Deliver a scrubbed CloudEvent to one target with 0 duplicate side effects."""
        start = self._clock()
        delivery_key = compute_sha256_hex(f"{tenant_id}:{record_id}:{target.target_id}")
        event_json = canonical_json_bytes(cloud_event.model_dump(mode="json")).decode("utf-8")

        delivery_lock = self._get_delivery_lock(delivery_key)
        with delivery_lock:
            row = self.fallback_store.enqueue_delivery(
                delivery_key=delivery_key,
                record_id=record_id,
                tenant_id=tenant_id,
                target_id=target.target_id,
                endpoint_url=target.endpoint_url,
                event_json=event_json,
            )
            if row["status"] == DeliveryStatus.DELIVERED.value:
                return TargetDeliveryResult(
                    target_id=target.target_id,
                    delivery_key=delivery_key,
                    status=DeliveryStatus.DELIVERED,
                    attempts=int(row["attempts"]),
                    circuit_state=self.circuit_registry.get_state(target.target_id),
                    latency_ms=round((self._clock() - start) * 1000.0, 3),
                )

            if not self.circuit_registry.allow_request(target.target_id):
                circuit_state = self.circuit_registry.get_state(target.target_id)
                if allow_degraded_fallback:
                    self.fallback_store.update_delivery_status(
                        tenant_id=tenant_id,
                        delivery_key=delivery_key,
                        status=DeliveryStatus.DEGRADED_QUEUED,
                        attempts=int(row["attempts"]),
                        last_error="OWN14_PROVIDER_UNAVAILABLE:circuit_open",
                    )
                    return TargetDeliveryResult(
                        target_id=target.target_id,
                        delivery_key=delivery_key,
                        status=DeliveryStatus.DEGRADED_QUEUED,
                        attempts=int(row["attempts"]),
                        circuit_state=circuit_state,
                        latency_ms=round((self._clock() - start) * 1000.0, 3),
                        error_code="OWN14_PROVIDER_UNAVAILABLE",
                    )
                self.fallback_store.update_delivery_status(
                    tenant_id=tenant_id,
                    delivery_key=delivery_key,
                    status=DeliveryStatus.FAILED,
                    attempts=int(row["attempts"]),
                    last_error="OWN14_PROVIDER_UNAVAILABLE:circuit_open",
                )
                raise CircuitOpenError(target.target_id)

            attempts = int(row["attempts"])
            last_error: str | None = None
            overall_deadline = start + (self.overall_timeout_ms / 1000.0)
            per_call_timeout_s = min(target.timeout_ms, self.read_timeout_ms) / 1000.0

            for attempt_idx in range(1, self.max_retries + 1):
                if self._clock() >= overall_deadline:
                    last_error = "Overall delivery timeout exceeded"
                    break
                attempts += 1
                try:
                    self._webhook_dispatcher(
                        target,
                        cloud_event,
                        delivery_key,
                        per_call_timeout_s,
                    )
                    circuit_state = self.circuit_registry.record_success(target.target_id)
                    self.fallback_store.update_delivery_status(
                        tenant_id=tenant_id,
                        delivery_key=delivery_key,
                        status=DeliveryStatus.DELIVERED,
                        attempts=attempts,
                        last_error=None,
                    )
                    return TargetDeliveryResult(
                        target_id=target.target_id,
                        delivery_key=delivery_key,
                        status=DeliveryStatus.DELIVERED,
                        attempts=attempts,
                        circuit_state=circuit_state,
                        latency_ms=round((self._clock() - start) * 1000.0, 3),
                    )
                except Exception as exc:
                    last_error = str(exc)
                    new_state = self.circuit_registry.record_failure(target.target_id)
                    if new_state == CircuitState.OPEN:
                        break
                    if attempt_idx < self.max_retries:
                        backoff = self._base_backoff_seconds * (2 ** (attempt_idx - 1))
                        jitter = self._rng.uniform(0.0, backoff * 0.5) if backoff > 0 else 0.0
                        remaining = overall_deadline - self._clock()
                        sleep_time = min(backoff + jitter, max(0.0, remaining))
                        if sleep_time > 0:
                            self._sleep_fn(sleep_time)

            circuit_state = self.circuit_registry.get_state(target.target_id)
            if allow_degraded_fallback:
                self.fallback_store.update_delivery_status(
                    tenant_id=tenant_id,
                    delivery_key=delivery_key,
                    status=DeliveryStatus.DEGRADED_QUEUED,
                    attempts=attempts,
                    last_error=last_error,
                )
                return TargetDeliveryResult(
                    target_id=target.target_id,
                    delivery_key=delivery_key,
                    status=DeliveryStatus.DEGRADED_QUEUED,
                    attempts=attempts,
                    circuit_state=circuit_state,
                    latency_ms=round((self._clock() - start) * 1000.0, 3),
                    error_code="OWN14_PROVIDER_UNAVAILABLE",
                )

            self.fallback_store.update_delivery_status(
                tenant_id=tenant_id,
                delivery_key=delivery_key,
                status=DeliveryStatus.FAILED,
                attempts=attempts,
                last_error=last_error,
            )
            raise ProviderUnavailableError(
                f"Failed to deliver to target '{target.target_id}': {last_error}",
                details={"target_id": target.target_id, "attempts": attempts},
            )
