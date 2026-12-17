"""SQLite fallback state store and OTLP telemetry export adapter for R07-F11."""

from __future__ import annotations

import json
import sqlite3
import threading
from collections import deque
from collections.abc import Callable
from typing import Any

from .contracts import PRIMARY_TABLE
from .r07_telemetry_error_usage_metering_hook_schema import AuditEventRecord, ExporterMode, SloWindowRecord


class SQLiteFallbackStateStore:
    """Thread-safe SQLite persistence store for SLO windows, audit trails, and idempotency keys."""

    def __init__(self, db_path: str = ":memory:") -> None:
        self._db_path = db_path
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    @property
    def connection(self) -> sqlite3.Connection:
        """Expose underlying SQLite connection for inspection or controlled testing."""
        return self._conn

    def _init_schema(self) -> None:
        with self._lock:
            cursor = self._conn.cursor()
            cursor.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {PRIMARY_TABLE} (
                    record_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    service_name TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    audit_head_hash TEXT NOT NULL,
                    exporter_mode TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                )
                """
            )
            cursor.execute(
                f"""
                CREATE INDEX IF NOT EXISTS idx_{PRIMARY_TABLE}_tenant_created
                ON {PRIMARY_TABLE} (tenant_id, created_at DESC)
                """
            )
            cursor.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {PRIMARY_TABLE}_audit (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    record_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    payload_hash TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                )
                """
            )
            cursor.execute(
                f"""
                CREATE INDEX IF NOT EXISTS idx_{PRIMARY_TABLE}_audit_record
                ON {PRIMARY_TABLE}_audit (record_id, seq ASC)
                """
            )
            cursor.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {PRIMARY_TABLE}_idempotency (
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    request_hash TEXT NOT NULL,
                    response_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, idempotency_key)
                )
                """
            )
            self._conn.commit()

    def save_window(self, record: SloWindowRecord) -> None:
        """Insert or replace an SLO window record."""
        payload_json = record.model_dump_json()
        with self._lock:
            self._conn.execute(
                f"""
                INSERT OR REPLACE INTO {PRIMARY_TABLE}
                (record_id, tenant_id, service_name, created_at, audit_head_hash, exporter_mode, payload_json)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.record_id,
                    record.tenant_id,
                    record.service_name,
                    record.created_at,
                    record.audit_head_hash,
                    record.exporter_mode.value,
                    payload_json,
                ),
            )
            self._conn.commit()

    def get_window(self, record_id: str) -> SloWindowRecord | None:
        """Retrieve a single SLO window record by ID."""
        with self._lock:
            row = self._conn.execute(
                f"SELECT payload_json FROM {PRIMARY_TABLE} WHERE record_id = ?",
                (record_id,),
            ).fetchone()
        if row is None:
            return None
        return SloWindowRecord.model_validate_json(str(row["payload_json"]))

    def list_windows(self, tenant_id: str, limit: int = 50) -> list[SloWindowRecord]:
        """List recent SLO window records scoped to a single tenant."""
        safe_limit = max(1, min(limit, 500))
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT payload_json FROM {PRIMARY_TABLE}
                WHERE tenant_id = ?
                ORDER BY created_at DESC, rowid DESC
                LIMIT ?
                """,
                (tenant_id, safe_limit),
            ).fetchall()
        return [SloWindowRecord.model_validate_json(str(row["payload_json"])) for row in rows]

    def append_audit_event(
        self,
        record_id: str,
        tenant_id: str,
        action: str,
        actor: str,
        timestamp: str,
        payload_hash: str,
        prev_hash: str,
        entry_hash: str,
    ) -> AuditEventRecord:
        """Append a hash-chained audit event and return the stored record."""
        with self._lock:
            cursor = self._conn.execute(
                f"""
                INSERT INTO {PRIMARY_TABLE}_audit
                (record_id, tenant_id, action, actor, timestamp, payload_hash, prev_hash, entry_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (record_id, tenant_id, action, actor, timestamp, payload_hash, prev_hash, entry_hash),
            )
            self._conn.commit()
            seq = int(cursor.lastrowid or 0)
        return AuditEventRecord(
            seq=seq,
            record_id=record_id,
            tenant_id=tenant_id,
            action=action,
            actor=actor,
            timestamp=timestamp,
            payload_hash=payload_hash,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )

    def list_audit_events(self, record_id: str) -> list[AuditEventRecord]:
        """Return all audit events for a record ordered by ascending sequence."""
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT seq, record_id, tenant_id, action, actor, timestamp, payload_hash, prev_hash, entry_hash
                FROM {PRIMARY_TABLE}_audit
                WHERE record_id = ?
                ORDER BY seq ASC
                """,
                (record_id,),
            ).fetchall()
        return [
            AuditEventRecord(
                seq=int(row["seq"]),
                record_id=str(row["record_id"]),
                tenant_id=str(row["tenant_id"]),
                action=str(row["action"]),
                actor=str(row["actor"]),
                timestamp=str(row["timestamp"]),
                payload_hash=str(row["payload_hash"]),
                prev_hash=str(row["prev_hash"]),
                entry_hash=str(row["entry_hash"]),
            )
            for row in rows
        ]

    def get_idempotency_entry(self, tenant_id: str, idempotency_key: str) -> tuple[str, str] | None:
        """Look up a previously recorded (request_hash, response_json) pair."""
        with self._lock:
            row = self._conn.execute(
                f"""
                SELECT request_hash, response_json
                FROM {PRIMARY_TABLE}_idempotency
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        return (str(row["request_hash"]), str(row["response_json"]))

    def save_idempotency_entry(
        self,
        tenant_id: str,
        idempotency_key: str,
        request_hash: str,
        response_json: str,
        created_at: str,
    ) -> None:
        """Persist an idempotency key mapping for exact replay detection."""
        with self._lock:
            self._conn.execute(
                f"""
                INSERT OR REPLACE INTO {PRIMARY_TABLE}_idempotency
                (tenant_id, idempotency_key, request_hash, response_json, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (tenant_id, idempotency_key, request_hash, response_json, created_at),
            )
            self._conn.commit()

    def health_check(self) -> bool:
        """Verify SQLite connectivity."""
        try:
            with self._lock:
                row = self._conn.execute("SELECT 1").fetchone()
            return row is not None and int(row[0]) == 1
        except sqlite3.Error:
            return False

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        with self._lock:
            self._conn.close()


class OtlpTelemetryAdapter:
    """OTLP telemetry exporter with automatic degraded fallback buffering."""

    def __init__(
        self,
        exporter_fn: Callable[[str, str, list[dict[str, Any]]], None] | None = None,
        available: bool = True,
        max_fallback_buffer: int = 500,
    ) -> None:
        self._exporter_fn = exporter_fn
        self._available = available
        self._lock = threading.RLock()
        self._exported_batches: list[dict[str, Any]] = []
        self._degraded_buffer: deque[dict[str, Any]] = deque(maxlen=max(1, max_fallback_buffer))
        self._last_error: str | None = None

    def set_available(self, available: bool) -> None:
        """Toggle OTLP exporter availability (supports graceful degradation testing)."""
        with self._lock:
            self._available = available
            if available:
                self._last_error = None

    def is_available(self) -> bool:
        """Return True when the primary OTLP exporter is healthy."""
        with self._lock:
            return self._available

    def mode(self) -> ExporterMode:
        """Return the current operating mode."""
        return ExporterMode.OTLP_PRIMARY if self.is_available() else ExporterMode.SQLITE_DEGRADED

    @property
    def exported_batches(self) -> list[dict[str, Any]]:
        """Return batches exported via the primary OTLP path."""
        with self._lock:
            return list(self._exported_batches)

    @property
    def degraded_buffer(self) -> list[dict[str, Any]]:
        """Return batches buffered locally while OTLP was degraded."""
        with self._lock:
            return list(self._degraded_buffer)

    def export_spans(
        self,
        tenant_id: str,
        record_id: str,
        spans: list[dict[str, Any]],
    ) -> tuple[ExporterMode, str | None]:
        """Export retained spans to OTLP or degrade gracefully into the local fallback buffer."""
        batch = {
            "tenant_id": tenant_id,
            "record_id": record_id,
            "span_count": len(spans),
            "spans": json.loads(json.dumps(spans)),
        }
        with self._lock:
            if not self._available:
                reason = self._last_error or "OTLP exporter marked unavailable; persisted to SQLite fallback"
                self._degraded_buffer.append(batch)
                return (ExporterMode.SQLITE_DEGRADED, reason)

            try:
                if self._exporter_fn is not None:
                    self._exporter_fn(tenant_id, record_id, spans)
                self._exported_batches.append(batch)
                self._last_error = None
                return (ExporterMode.OTLP_PRIMARY, None)
            except Exception as exc:
                reason = f"OTLP export failed ({type(exc).__name__}: {exc}); persisted to SQLite fallback"
                self._last_error = reason
                self._degraded_buffer.append(batch)
                return (ExporterMode.SQLITE_DEGRADED, reason)
