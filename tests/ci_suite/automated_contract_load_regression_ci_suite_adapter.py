"""SQLite fallback state store and remote CI runner adapter with degraded fallback for R07-F15."""

from __future__ import annotations

import sqlite3
import threading
from collections.abc import Callable
from typing import Any

from .automated_contract_load_regression_ci_suite_schema import (
    AuditChainEntry,
    CIQualitySnapshot,
    ExecutionMode,
    compute_audit_entry_hash,
)
from .contracts import SQLITE_TABLE

GENESIS_HASH = "0" * 64
IDEMPOTENCY_TABLE = "open_notion_ci_idempotency_f15"
AUDIT_CHAIN_TABLE = "open_notion_ci_audit_chain_f15"


class SQLiteFallbackStateStore:
    """Thread-safe SQLite persistence for R07-F15 snapshots, idempotency, and audit chains."""

    def __init__(self, db_path: str = ":memory:") -> None:
        self._db_path = db_path
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._initialize_schema()

    @property
    def db_path(self) -> str:
        """Return configured SQLite database path."""
        return self._db_path

    @property
    def connection(self) -> sqlite3.Connection:
        """Expose underlying SQLite connection for diagnostics and integrity testing."""
        return self._conn

    def _initialize_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                f"""
                CREATE TABLE IF NOT EXISTS {SQLITE_TABLE} (
                    record_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    status TEXT NOT NULL,
                    request_hash TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_{SQLITE_TABLE}_tenant_created
                    ON {SQLITE_TABLE} (tenant_id, created_at DESC);

                CREATE TABLE IF NOT EXISTS {IDEMPOTENCY_TABLE} (
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    request_hash TEXT NOT NULL,
                    record_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, idempotency_key)
                );

                CREATE TABLE IF NOT EXISTS {AUDIT_CHAIN_TABLE} (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    record_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    actor_subject TEXT NOT NULL,
                    payload_hash TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL,
                    timestamp TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_{AUDIT_CHAIN_TABLE}_record
                    ON {AUDIT_CHAIN_TABLE} (record_id, seq ASC);
                """
            )
            self._conn.commit()

    def save_snapshot(self, snapshot: CIQualitySnapshot) -> None:
        """Persist a CIQualitySnapshot into open_notion_ci_quality_snapshots_f15."""
        payload_json = snapshot.model_dump_json()
        with self._lock:
            self._conn.execute(
                f"""
                INSERT OR REPLACE INTO {SQLITE_TABLE}
                    (record_id, tenant_id, created_at, status, request_hash, payload_json)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    snapshot.record_id,
                    snapshot.tenant_id,
                    snapshot.created_at,
                    snapshot.status.value,
                    snapshot.request_hash,
                    payload_json,
                ),
            )
            self._conn.commit()

    def get_snapshot(self, record_id: str) -> CIQualitySnapshot | None:
        """Retrieve a snapshot by record_id, or None if absent."""
        with self._lock:
            row = self._conn.execute(
                f"SELECT payload_json FROM {SQLITE_TABLE} WHERE record_id = ?",
                (record_id,),
            ).fetchone()
        if row is None:
            return None
        return CIQualitySnapshot.model_validate_json(str(row["payload_json"]))

    def list_snapshots(self, tenant_id: str, limit: int = 50) -> list[CIQualitySnapshot]:
        """List snapshots belonging strictly to tenant_id, newest first."""
        bounded_limit = max(1, min(limit, 200))
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT payload_json FROM {SQLITE_TABLE}
                WHERE tenant_id = ?
                ORDER BY created_at DESC, record_id DESC
                LIMIT ?
                """,
                (tenant_id, bounded_limit),
            ).fetchall()
        return [CIQualitySnapshot.model_validate_json(str(row["payload_json"])) for row in rows]

    def get_idempotency_record(self, tenant_id: str, idempotency_key: str) -> tuple[str, str] | None:
        """Look up (request_hash, record_id) for a tenant-scoped idempotency key."""
        with self._lock:
            row = self._conn.execute(
                f"""
                SELECT request_hash, record_id FROM {IDEMPOTENCY_TABLE}
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        return (str(row["request_hash"]), str(row["record_id"]))

    def save_idempotency_record(
        self,
        tenant_id: str,
        idempotency_key: str,
        request_hash: str,
        record_id: str,
        created_at: str,
    ) -> None:
        """Store an idempotency record for replay and conflict detection."""
        with self._lock:
            self._conn.execute(
                f"""
                INSERT INTO {IDEMPOTENCY_TABLE}
                    (tenant_id, idempotency_key, request_hash, record_id, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (tenant_id, idempotency_key, request_hash, record_id, created_at),
            )
            self._conn.commit()

    def append_audit_entry(
        self,
        record_id: str,
        tenant_id: str,
        action: str,
        actor_subject: str,
        payload_hash: str,
        timestamp: str,
    ) -> AuditChainEntry:
        """Append a SHA-256 hash-chained audit entry for record_id."""
        with self._lock:
            prev_row = self._conn.execute(
                f"""
                SELECT entry_hash FROM {AUDIT_CHAIN_TABLE}
                WHERE record_id = ?
                ORDER BY seq DESC
                LIMIT 1
                """,
                (record_id,),
            ).fetchone()
            prev_hash = str(prev_row["entry_hash"]) if prev_row is not None else GENESIS_HASH
            entry_hash = compute_audit_entry_hash(
                prev_hash=prev_hash,
                record_id=record_id,
                tenant_id=tenant_id,
                action=action,
                actor_subject=actor_subject,
                payload_hash=payload_hash,
                timestamp=timestamp,
            )
            cursor = self._conn.execute(
                f"""
                INSERT INTO {AUDIT_CHAIN_TABLE}
                    (record_id, tenant_id, action, actor_subject, payload_hash, prev_hash, entry_hash, timestamp)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record_id,
                    tenant_id,
                    action,
                    actor_subject,
                    payload_hash,
                    prev_hash,
                    entry_hash,
                    timestamp,
                ),
            )
            self._conn.commit()
            seq = int(cursor.lastrowid or 0)
        return AuditChainEntry(
            seq=seq,
            record_id=record_id,
            tenant_id=tenant_id,
            action=action,
            actor_subject=actor_subject,
            payload_hash=payload_hash,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
            timestamp=timestamp,
        )

    def list_audit_entries(self, record_id: str) -> list[AuditChainEntry]:
        """Return all audit chain entries for record_id ordered by sequence number."""
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT seq, record_id, tenant_id, action, actor_subject,
                       payload_hash, prev_hash, entry_hash, timestamp
                FROM {AUDIT_CHAIN_TABLE}
                WHERE record_id = ?
                ORDER BY seq ASC
                """,
                (record_id,),
            ).fetchall()
        return [
            AuditChainEntry(
                seq=int(row["seq"]),
                record_id=str(row["record_id"]),
                tenant_id=str(row["tenant_id"]),
                action=str(row["action"]),
                actor_subject=str(row["actor_subject"]),
                payload_hash=str(row["payload_hash"]),
                prev_hash=str(row["prev_hash"]),
                entry_hash=str(row["entry_hash"]),
                timestamp=str(row["timestamp"]),
            )
            for row in rows
        ]

    def health_check(self) -> bool:
        """Verify SQLite connectivity."""
        try:
            with self._lock:
                row = self._conn.execute("SELECT 1").fetchone()
            return row is not None
        except sqlite3.Error:
            return False

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        with self._lock:
            self._conn.close()


class RemoteCIRunnerAdapter:
    """Thin CI runner adapter with automatic deterministic local fallback."""

    def __init__(
        self,
        remote_executor: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    ) -> None:
        self._remote_executor = remote_executor
        self._last_remote_ok = remote_executor is not None

    def execute(self, plan_payload: dict[str, Any]) -> tuple[ExecutionMode, dict[str, Any], str | None]:
        """Execute CI plan remotely when available, otherwise fall back deterministically."""
        if self._remote_executor is not None:
            try:
                remote_result = self._remote_executor(plan_payload)
                self._last_remote_ok = True
                return (ExecutionMode.REMOTE_CI, remote_result, None)
            except Exception as exc:
                self._last_remote_ok = False
                fallback = self._local_deterministic_execute(plan_payload)
                return (
                    ExecutionMode.LOCAL_DETERMINISTIC_FALLBACK,
                    fallback,
                    f"remote_ci_unavailable: {exc}",
                )

        self._last_remote_ok = False
        fallback = self._local_deterministic_execute(plan_payload)
        return (
            ExecutionMode.LOCAL_DETERMINISTIC_FALLBACK,
            fallback,
            "remote_ci_backend_not_configured",
        )

    def _local_deterministic_execute(self, plan_payload: dict[str, Any]) -> dict[str, Any]:
        fixtures = plan_payload.get("fixtures", [])
        fixture_names = [str(item.get("name", "unknown")) for item in fixtures if isinstance(item, dict)]
        return {
            "runner": "local-deterministic-fallback",
            "plan_id": plan_payload.get("plan_id", ""),
            "containers_booted": fixture_names,
            "deterministic": True,
        }

    def health_check(self) -> bool:
        """Return True if remote CI backend is configured and last execution succeeded."""
        return self._remote_executor is not None and self._last_remote_ok
