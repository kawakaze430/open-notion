from __future__ import annotations

import json
import sqlite3
import threading
from collections import defaultdict
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from .contracts import FEATURE_ID, OWNER_SERVICE, SQLITE_TABLE_NAME, RelayMode, RelayUnavailableError
from .r11_crdt_multiplayer_co_editing_presence_schema import (
    AuditEntry,
    CRDTOperation,
    CRDTSnapshot,
    MetricsSnapshot,
    PresenceState,
)

SubscriberCallback = Callable[[str, list[CRDTOperation], dict[str, int]], None]


class R11WebSocketRelayClient:
    """Thin-adapter client for the R11 Yjs WebSocket relay (`contracts.collab.yjs.ws.v1`)."""

    def __init__(self, *, available: bool = True) -> None:
        self._available = available
        self._lock = threading.RLock()
        self._subscribers: dict[tuple[str, str], dict[str, SubscriberCallback]] = defaultdict(dict)

    @property
    def available(self) -> bool:
        with self._lock:
            return self._available

    def set_available(self, available: bool) -> None:
        with self._lock:
            self._available = available

    def register_subscriber(
        self,
        *,
        tenant_id: str,
        document_id: str,
        client_id: str,
        callback: SubscriberCallback,
    ) -> None:
        with self._lock:
            self._subscribers[(tenant_id, document_id)][client_id] = callback

    def unregister_subscriber(self, *, tenant_id: str, document_id: str, client_id: str) -> None:
        with self._lock:
            doc_subs = self._subscribers.get((tenant_id, document_id))
            if doc_subs is not None:
                doc_subs.pop(client_id, None)

    def broadcast_delta(
        self,
        *,
        tenant_id: str,
        document_id: str,
        sender_client_id: str,
        operations: list[CRDTOperation],
        state_vector: dict[str, int],
    ) -> int:
        with self._lock:
            if not self._available:
                raise RelayUnavailableError("R11 WebSocket relay is currently unavailable")
            subscribers = list(self._subscribers.get((tenant_id, document_id), {}).items())
        delivered = 0
        for client_id, callback in subscribers:
            if client_id == sender_client_id:
                continue
            callback(document_id, operations, state_vector)
            delivered += 1
        return delivered

    def publish_presence(
        self,
        *,
        tenant_id: str,
        document_id: str,
        presence: PresenceState | None,
    ) -> None:
        with self._lock:
            if not self._available:
                raise RelayUnavailableError("R11 WebSocket relay is currently unavailable")
        _ = (tenant_id, document_id, presence)


class SQLiteFallbackStateStore:
    """SQLite persistence store for CRDT snapshots, op logs, idempotency keys, and audit chains."""

    def __init__(self, db_path: str = ":memory:") -> None:
        self.db_path = db_path
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {SQLITE_TABLE_NAME} (
                    tenant_id TEXT NOT NULL,
                    document_id TEXT NOT NULL,
                    snapshot_id TEXT NOT NULL,
                    workspace_id TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    lamport_clock INTEGER NOT NULL,
                    state_vector_json TEXT NOT NULL,
                    blocks_json TEXT NOT NULL,
                    operation_count INTEGER NOT NULL,
                    compacted INTEGER NOT NULL,
                    relay_mode TEXT NOT NULL,
                    state_hash TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, document_id)
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS open_notion_collab_crdt_ops_f22 (
                    tenant_id TEXT NOT NULL,
                    document_id TEXT NOT NULL,
                    op_id TEXT NOT NULL,
                    client_id TEXT NOT NULL,
                    clock INTEGER NOT NULL,
                    op_json TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, document_id, op_id)
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS open_notion_collab_crdt_idempotency_f22 (
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    request_hash TEXT NOT NULL,
                    response_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, idempotency_key)
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS open_notion_collab_crdt_audit_f22 (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    entry_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    document_id TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    payload_hash TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL,
                    timestamp TEXT NOT NULL
                )
                """
            )

    def save_snapshot(self, snapshot: CRDTSnapshot) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                f"""
                INSERT INTO {SQLITE_TABLE_NAME} (
                    tenant_id, document_id, snapshot_id, workspace_id, version,
                    lamport_clock, state_vector_json, blocks_json, operation_count,
                    compacted, relay_mode, state_hash, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(tenant_id, document_id) DO UPDATE SET
                    snapshot_id=excluded.snapshot_id,
                    workspace_id=excluded.workspace_id,
                    version=excluded.version,
                    lamport_clock=excluded.lamport_clock,
                    state_vector_json=excluded.state_vector_json,
                    blocks_json=excluded.blocks_json,
                    operation_count=excluded.operation_count,
                    compacted=excluded.compacted,
                    relay_mode=excluded.relay_mode,
                    state_hash=excluded.state_hash,
                    updated_at=excluded.updated_at
                """,
                (
                    snapshot.tenant_id,
                    snapshot.document_id,
                    snapshot.snapshot_id,
                    snapshot.workspace_id,
                    snapshot.version,
                    snapshot.lamport_clock,
                    json.dumps(snapshot.state_vector, sort_keys=True),
                    json.dumps(snapshot.blocks, sort_keys=True),
                    snapshot.operation_count,
                    1 if snapshot.compacted else 0,
                    snapshot.relay_mode.value,
                    snapshot.state_hash,
                    snapshot.updated_at,
                ),
            )

    @staticmethod
    def _row_to_snapshot(row: sqlite3.Row) -> CRDTSnapshot:
        return CRDTSnapshot.model_validate(
            {
                "snapshot_id": row["snapshot_id"],
                "tenant_id": row["tenant_id"],
                "workspace_id": row["workspace_id"],
                "document_id": row["document_id"],
                "version": row["version"],
                "lamport_clock": row["lamport_clock"],
                "state_vector": json.loads(row["state_vector_json"]),
                "blocks": json.loads(row["blocks_json"]),
                "operation_count": row["operation_count"],
                "compacted": bool(row["compacted"]),
                "relay_mode": row["relay_mode"],
                "state_hash": row["state_hash"],
                "updated_at": row["updated_at"],
                "replayed": False,
            }
        )

    def load_snapshot(self, tenant_id: str, document_id: str) -> CRDTSnapshot | None:
        with self._lock:
            row = self._conn.execute(
                f"SELECT * FROM {SQLITE_TABLE_NAME} WHERE tenant_id = ? AND document_id = ?",
                (tenant_id, document_id),
            ).fetchone()
        if row is None:
            return None
        return self._row_to_snapshot(row)

    def list_snapshots(self, tenant_id: str) -> list[CRDTSnapshot]:
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM {SQLITE_TABLE_NAME} WHERE tenant_id = ? ORDER BY updated_at DESC",
                (tenant_id,),
            ).fetchall()
        return [self._row_to_snapshot(row) for row in rows]

    def append_operations(self, tenant_id: str, document_id: str, operations: list[CRDTOperation]) -> int:
        inserted = 0
        with self._lock, self._conn:
            for op in operations:
                cursor = self._conn.execute(
                    """
                    INSERT OR IGNORE INTO open_notion_collab_crdt_ops_f22 (
                        tenant_id, document_id, op_id, client_id, clock, op_json
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        tenant_id,
                        document_id,
                        op.op_id,
                        op.client_id,
                        op.clock,
                        op.model_dump_json(),
                    ),
                )
                inserted += cursor.rowcount
        return inserted

    def load_operations(self, tenant_id: str, document_id: str) -> list[CRDTOperation]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT op_json FROM open_notion_collab_crdt_ops_f22
                WHERE tenant_id = ? AND document_id = ?
                ORDER BY clock ASC, client_id ASC, op_id ASC
                """,
                (tenant_id, document_id),
            ).fetchall()
        return [CRDTOperation.model_validate_json(row["op_json"]) for row in rows]

    def replace_operations(self, tenant_id: str, document_id: str, operations: list[CRDTOperation]) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "DELETE FROM open_notion_collab_crdt_ops_f22 WHERE tenant_id = ? AND document_id = ?",
                (tenant_id, document_id),
            )
            for op in operations:
                self._conn.execute(
                    """
                    INSERT INTO open_notion_collab_crdt_ops_f22 (
                        tenant_id, document_id, op_id, client_id, clock, op_json
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        tenant_id,
                        document_id,
                        op.op_id,
                        op.client_id,
                        op.clock,
                        op.model_dump_json(),
                    ),
                )

    def get_idempotency_record(self, tenant_id: str, idempotency_key: str) -> tuple[str, dict[str, Any]] | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT request_hash, response_json
                FROM open_notion_collab_crdt_idempotency_f22
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        parsed = json.loads(row["response_json"])
        if not isinstance(parsed, dict):
            return None
        return str(row["request_hash"]), parsed

    def save_idempotency_record(
        self,
        tenant_id: str,
        idempotency_key: str,
        request_hash: str,
        response_payload: dict[str, Any],
    ) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO open_notion_collab_crdt_idempotency_f22 (
                    tenant_id, idempotency_key, request_hash, response_json, created_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    tenant_id,
                    idempotency_key,
                    request_hash,
                    json.dumps(response_payload, sort_keys=True),
                    datetime.now(UTC).isoformat(),
                ),
            )

    def get_latest_audit_entry(self, tenant_id: str) -> AuditEntry | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT * FROM open_notion_collab_crdt_audit_f22
                WHERE tenant_id = ?
                ORDER BY seq DESC
                LIMIT 1
                """,
                (tenant_id,),
            ).fetchone()
        if row is None:
            return None
        return self._row_to_audit_entry(row)

    def append_audit_entry(self, entry: AuditEntry) -> AuditEntry:
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO open_notion_collab_crdt_audit_f22 (
                    seq, entry_id, tenant_id, document_id, actor, action,
                    payload_hash, prev_hash, entry_hash, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry.seq,
                    entry.entry_id,
                    entry.tenant_id,
                    entry.document_id,
                    entry.actor,
                    entry.action.value,
                    entry.payload_hash,
                    entry.prev_hash,
                    entry.entry_hash,
                    entry.timestamp,
                ),
            )
        return entry

    def next_audit_seq(self) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT COALESCE(MAX(seq), 0) AS max_seq FROM open_notion_collab_crdt_audit_f22"
            ).fetchone()
        return int(row["max_seq"]) + 1 if row is not None else 1

    @staticmethod
    def _row_to_audit_entry(row: sqlite3.Row) -> AuditEntry:
        return AuditEntry.model_validate(
            {
                "seq": row["seq"],
                "entry_id": row["entry_id"],
                "tenant_id": row["tenant_id"],
                "document_id": row["document_id"],
                "actor": row["actor"],
                "action": row["action"],
                "payload_hash": row["payload_hash"],
                "prev_hash": row["prev_hash"],
                "entry_hash": row["entry_hash"],
                "timestamp": row["timestamp"],
            }
        )

    def load_audit_entries(self, tenant_id: str) -> list[AuditEntry]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM open_notion_collab_crdt_audit_f22
                WHERE tenant_id = ?
                ORDER BY seq ASC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_audit_entry(row) for row in rows]

    def close(self) -> None:
        with self._lock:
            self._conn.close()


class OTelMetricsCollector:
    """In-process OpenTelemetry-compatible metrics snapshot collector."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._counters: dict[str, int] = defaultdict(int)
        self._histograms: dict[str, list[float]] = defaultdict(list)
        self._gauges: dict[str, float] = {}

    def inc(self, name: str, value: int = 1) -> None:
        with self._lock:
            self._counters[name] += value

    def observe_ms(self, name: str, value_ms: float) -> None:
        with self._lock:
            bucket = self._histograms[name]
            bucket.append(float(value_ms))
            if len(bucket) > 5000:
                del bucket[: len(bucket) - 5000]

    def set_gauge(self, name: str, value: float) -> None:
        with self._lock:
            self._gauges[name] = float(value)

    @staticmethod
    def _percentile(sorted_vals: list[float], pct: float) -> float:
        if not sorted_vals:
            return 0.0
        idx = min(len(sorted_vals) - 1, max(0, int(round((pct / 100.0) * (len(sorted_vals) - 1)))))
        return round(sorted_vals[idx], 4)

    def snapshot(self, relay_mode: RelayMode) -> MetricsSnapshot:
        with self._lock:
            counters = dict(self._counters)
            gauges = dict(self._gauges)
            hist_summary: dict[str, dict[str, float]] = {}
            for name, samples in self._histograms.items():
                ordered = sorted(samples)
                hist_summary[name] = {
                    "count": float(len(ordered)),
                    "p50_ms": self._percentile(ordered, 50.0),
                    "p95_ms": self._percentile(ordered, 95.0),
                    "p99_ms": self._percentile(ordered, 99.0),
                    "max_ms": round(ordered[-1], 4) if ordered else 0.0,
                }
        return MetricsSnapshot(
            service=OWNER_SERVICE,
            feature_id=FEATURE_ID,
            relay_mode=relay_mode,
            counters=counters,
            histograms_ms=hist_summary,
            gauges=gauges,
            timestamp=datetime.now(UTC).isoformat(),
        )
