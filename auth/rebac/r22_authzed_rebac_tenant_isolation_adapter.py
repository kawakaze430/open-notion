"""SQLite fallback state store and Authzed ReBAC thin adapter with sliding-window circuit breaker."""

from __future__ import annotations

import json
import time
import uuid
import hashlib
import sqlite3
import threading
from collections import deque
from collections.abc import Callable
from typing import Any

from .contracts import CLOUDEVENT_TYPE, PRIMARY_TABLE_NAME, AuthzedGrpcTransportProtocol
from .r22_authzed_rebac_tenant_isolation_schema import (
    GENESIS_HASH,
    CircuitBreakerState,
    OutboxStatus,
    UpstreamRebacError,
    canonical_json,
    utc_now_iso,
)

PERMISSION_IMPLICATIONS: dict[str, frozenset[str]] = {
    "owner": frozenset({"owner", "admin", "editor", "writer", "viewer", "read", "write", "delete"}),
    "admin": frozenset({"admin", "editor", "writer", "viewer", "read", "write", "delete"}),
    "editor": frozenset({"editor", "writer", "viewer", "read", "write"}),
    "writer": frozenset({"writer", "viewer", "read", "write"}),
    "viewer": frozenset({"viewer", "read"}),
    "member": frozenset({"member", "viewer", "read"}),
}


def parse_zed_token_sequence(zed_token: str | None) -> int:
    """Extract numeric sequence from a ZedToken formatted as zt_<seq>_<hash>."""
    if not zed_token:
        return 0
    parts = zed_token.split("_")
    if len(parts) < 2 or parts[0] != "zt":
        return 0
    try:
        return int(parts[1])
    except ValueError:
        return 0


class SQLiteFallbackStateStore:
    """Thread-safe SQLite store for incidents, ReBAC mirror, outbox, audit chain, and idempotency."""

    def __init__(self, db_path: str = ":memory:") -> None:
        self.db_path = db_path
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            if db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._init_schema()

    def _init_schema(self) -> None:
        self._conn.executescript(
            f"""
            CREATE TABLE IF NOT EXISTS {PRIMARY_TABLE_NAME} (
                record_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                title TEXT NOT NULL,
                category TEXT NOT NULL,
                severity TEXT NOT NULL,
                status TEXT NOT NULL,
                actor_subject_id TEXT NOT NULL,
                zed_token TEXT,
                details_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                record_hash TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_f09_incidents_tenant
                ON {PRIMARY_TABLE_NAME} (tenant_id, created_at);

            CREATE TABLE IF NOT EXISTS open_notion_rebac_tuples_f09 (
                tenant_id TEXT NOT NULL,
                resource_type TEXT NOT NULL,
                resource_id TEXT NOT NULL,
                relation TEXT NOT NULL,
                subject_type TEXT NOT NULL,
                subject_id TEXT NOT NULL,
                zed_token TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (
                    tenant_id,
                    resource_type,
                    resource_id,
                    relation,
                    subject_type,
                    subject_id
                )
            );

            CREATE TABLE IF NOT EXISTS open_notion_rebac_outbox_f09 (
                outbox_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                operation TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                status TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                delivered_at TEXT,
                last_error TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_f09_outbox_tenant_status
                ON open_notion_rebac_outbox_f09 (tenant_id, status, created_at);

            CREATE TABLE IF NOT EXISTS open_notion_audit_log_f09 (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                audit_id TEXT UNIQUE NOT NULL,
                tenant_id TEXT NOT NULL,
                record_id TEXT,
                action TEXT NOT NULL,
                actor_subject_id TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_f09_audit_tenant_seq
                ON open_notion_audit_log_f09 (tenant_id, seq);

            CREATE TABLE IF NOT EXISTS open_notion_idempotency_f09 (
                tenant_id TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                request_hash TEXT NOT NULL,
                status_code INTEGER NOT NULL,
                response_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (tenant_id, idempotency_key)
            );

            CREATE TABLE IF NOT EXISTS open_notion_zed_tokens_f09 (
                tenant_id TEXT PRIMARY KEY,
                zed_token TEXT NOT NULL,
                seq INTEGER NOT NULL,
                updated_at TEXT NOT NULL
            );
            """
        )
        self._conn.commit()

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        with self._lock:
            self._conn.close()

    def create_incident(self, record: dict[str, Any]) -> dict[str, Any]:
        """Insert a reliability incident record into open_notion_reliability_incidents_f09."""
        with self._lock:
            self._conn.execute(
                f"""
                INSERT INTO {PRIMARY_TABLE_NAME} (
                    record_id, tenant_id, title, category, severity, status,
                    actor_subject_id, zed_token, details_json, created_at,
                    prev_hash, record_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record["record_id"],
                    record["tenant_id"],
                    record["title"],
                    record["category"],
                    record["severity"],
                    record["status"],
                    record["actor_subject_id"],
                    record.get("zed_token"),
                    canonical_json(record.get("details", {})),
                    record["created_at"],
                    record["prev_hash"],
                    record["record_hash"],
                ),
            )
            self._conn.commit()
        return record

    def _row_to_incident(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "record_id": str(row["record_id"]),
            "tenant_id": str(row["tenant_id"]),
            "title": str(row["title"]),
            "category": str(row["category"]),
            "severity": str(row["severity"]),
            "status": str(row["status"]),
            "actor_subject_id": str(row["actor_subject_id"]),
            "zed_token": row["zed_token"],
            "details": json.loads(str(row["details_json"])),
            "created_at": str(row["created_at"]),
            "prev_hash": str(row["prev_hash"]),
            "record_hash": str(row["record_hash"]),
        }

    def get_incident(self, record_id: str) -> dict[str, Any] | None:
        """Fetch an incident by record_id (caller must enforce tenant isolation)."""
        with self._lock:
            row = self._conn.execute(
                f"SELECT * FROM {PRIMARY_TABLE_NAME} WHERE record_id = ?",
                (record_id,),
            ).fetchone()
        if row is None:
            return None
        return self._row_to_incident(row)

    def list_incidents(self, tenant_id: str, limit: int = 100) -> list[dict[str, Any]]:
        """List incidents strictly belonging to tenant_id, newest first."""
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT * FROM {PRIMARY_TABLE_NAME}
                WHERE tenant_id = ?
                ORDER BY created_at DESC, rowid DESC
                LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
        return [self._row_to_incident(row) for row in rows]

    def get_latest_incident_hash(self, tenant_id: str) -> str:
        """Return the most recent record_hash for tenant_id, or GENESIS_HASH."""
        with self._lock:
            row = self._conn.execute(
                f"""
                SELECT record_hash FROM {PRIMARY_TABLE_NAME}
                WHERE tenant_id = ?
                ORDER BY rowid DESC
                LIMIT 1
                """,
                (tenant_id,),
            ).fetchone()
        return str(row["record_hash"]) if row is not None else GENESIS_HASH

    def delete_incident(self, record_id: str, tenant_id: str) -> bool:
        """Delete an incident belonging to tenant_id."""
        with self._lock:
            cursor = self._conn.execute(
                f"DELETE FROM {PRIMARY_TABLE_NAME} WHERE record_id = ? AND tenant_id = ?",
                (record_id, tenant_id),
            )
            self._conn.commit()
            return cursor.rowcount > 0

    def upsert_tuples(self, tenant_id: str, tuples: list[dict[str, str]], zed_token: str) -> None:
        """Persist relationship tuples in the local SQLite mirror."""
        now_iso = utc_now_iso()
        with self._lock:
            self._conn.executemany(
                """
                INSERT INTO open_notion_rebac_tuples_f09 (
                    tenant_id, resource_type, resource_id, relation,
                    subject_type, subject_id, zed_token, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(
                    tenant_id, resource_type, resource_id, relation, subject_type, subject_id
                ) DO UPDATE SET zed_token = excluded.zed_token, updated_at = excluded.updated_at
                """,
                [
                    (
                        tenant_id,
                        t["resource_type"],
                        t["resource_id"],
                        t["relation"],
                        t["subject_type"],
                        t["subject_id"],
                        zed_token,
                        now_iso,
                    )
                    for t in tuples
                ],
            )
            self._conn.commit()

    def remove_tuples(self, tenant_id: str, tuples: list[dict[str, str]]) -> None:
        """Remove relationship tuples from the local SQLite mirror."""
        with self._lock:
            self._conn.executemany(
                """
                DELETE FROM open_notion_rebac_tuples_f09
                WHERE tenant_id = ?
                  AND resource_type = ?
                  AND resource_id = ?
                  AND relation = ?
                  AND subject_type = ?
                  AND subject_id = ?
                """,
                [
                    (
                        tenant_id,
                        t["resource_type"],
                        t["resource_id"],
                        t["relation"],
                        t["subject_type"],
                        t["subject_id"],
                    )
                    for t in tuples
                ],
            )
            self._conn.commit()

    def save_zed_token(self, tenant_id: str, zed_token: str) -> None:
        """Record the latest ZedToken for a tenant if its sequence advances."""
        seq = parse_zed_token_sequence(zed_token)
        now_iso = utc_now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO open_notion_zed_tokens_f09 (tenant_id, zed_token, seq, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(tenant_id) DO UPDATE SET
                    zed_token = CASE WHEN excluded.seq >= open_notion_zed_tokens_f09.seq
                        THEN excluded.zed_token ELSE open_notion_zed_tokens_f09.zed_token END,
                    seq = MAX(open_notion_zed_tokens_f09.seq, excluded.seq),
                    updated_at = excluded.updated_at
                """,
                (tenant_id, zed_token, seq, now_iso),
            )
            self._conn.commit()

    def get_latest_zed_token(self, tenant_id: str) -> str | None:
        """Return the latest recorded ZedToken for tenant_id, if any."""
        with self._lock:
            row = self._conn.execute(
                "SELECT zed_token FROM open_notion_zed_tokens_f09 WHERE tenant_id = ?",
                (tenant_id,),
            ).fetchone()
        return str(row["zed_token"]) if row is not None else None

    def get_latest_audit_hash(self, tenant_id: str) -> str:
        """Return the latest audit entry hash for tenant_id, or GENESIS_HASH."""
        with self._lock:
            row = self._conn.execute(
                """
                SELECT entry_hash FROM open_notion_audit_log_f09
                WHERE tenant_id = ?
                ORDER BY seq DESC
                LIMIT 1
                """,
                (tenant_id,),
            ).fetchone()
        return str(row["entry_hash"]) if row is not None else GENESIS_HASH

    def append_audit_entry(self, entry: dict[str, Any]) -> dict[str, Any]:
        """Append a tamper-evident hash-chained audit entry."""
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO open_notion_audit_log_f09 (
                    audit_id, tenant_id, record_id, action, actor_subject_id,
                    payload_json, created_at, prev_hash, entry_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry["audit_id"],
                    entry["tenant_id"],
                    entry.get("record_id"),
                    entry["action"],
                    entry["actor_subject_id"],
                    canonical_json(entry.get("payload", {})),
                    entry["created_at"],
                    entry["prev_hash"],
                    entry["entry_hash"],
                ),
            )
            self._conn.commit()
        return entry

    def list_audit_entries(self, tenant_id: str) -> list[dict[str, Any]]:
        """List all audit log entries for tenant_id in chain order."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM open_notion_audit_log_f09
                WHERE tenant_id = ?
                ORDER BY seq ASC
                """,
                (tenant_id,),
            ).fetchall()
        return [
            {
                "seq": int(row["seq"]),
                "audit_id": str(row["audit_id"]),
                "tenant_id": str(row["tenant_id"]),
                "record_id": row["record_id"],
                "action": str(row["action"]),
                "actor_subject_id": str(row["actor_subject_id"]),
                "payload": json.loads(str(row["payload_json"])),
                "created_at": str(row["created_at"]),
                "prev_hash": str(row["prev_hash"]),
                "entry_hash": str(row["entry_hash"]),
            }
            for row in rows
        ]

    def enqueue_outbox(self, entry: dict[str, Any]) -> dict[str, Any]:
        """Insert a transactional outbox entry for deferred replay."""
        outbox_id = entry.get("outbox_id") or f"obx_{uuid.uuid4().hex[:16]}"
        created_at = entry.get("created_at") or utc_now_iso()
        status = entry.get("status") or OutboxStatus.PENDING.value
        full_entry: dict[str, Any] = {
            "outbox_id": outbox_id,
            "tenant_id": entry["tenant_id"],
            "event_type": entry.get("event_type", CLOUDEVENT_TYPE),
            "operation": entry["operation"],
            "payload": entry.get("payload", {}),
            "status": status,
            "attempts": int(entry.get("attempts", 0)),
            "created_at": created_at,
            "delivered_at": entry.get("delivered_at"),
            "last_error": entry.get("last_error"),
        }
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO open_notion_rebac_outbox_f09 (
                    outbox_id, tenant_id, event_type, operation, payload_json,
                    status, attempts, created_at, delivered_at, last_error
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    full_entry["outbox_id"],
                    full_entry["tenant_id"],
                    full_entry["event_type"],
                    full_entry["operation"],
                    canonical_json(full_entry["payload"]),
                    full_entry["status"],
                    full_entry["attempts"],
                    full_entry["created_at"],
                    full_entry["delivered_at"],
                    full_entry["last_error"],
                ),
            )
            self._conn.commit()
        return full_entry

    def list_outbox_entries(
        self,
        tenant_id: str | None = None,
        statuses: tuple[str, ...] = ("PENDING", "FAILED"),
    ) -> list[dict[str, Any]]:
        """List outbox entries filtered by optional tenant_id and status."""
        placeholders = ",".join("?" for _ in statuses)
        params: list[Any] = list(statuses)
        where_clause = f"status IN ({placeholders})"
        if tenant_id is not None:
            where_clause = f"tenant_id = ? AND {where_clause}"
            params = [tenant_id, *params]
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT * FROM open_notion_rebac_outbox_f09
                WHERE {where_clause}
                ORDER BY created_at ASC, rowid ASC
                """,
                params,
            ).fetchall()
        return [
            {
                "outbox_id": str(row["outbox_id"]),
                "tenant_id": str(row["tenant_id"]),
                "event_type": str(row["event_type"]),
                "operation": str(row["operation"]),
                "payload": json.loads(str(row["payload_json"])),
                "status": str(row["status"]),
                "attempts": int(row["attempts"]),
                "created_at": str(row["created_at"]),
                "delivered_at": row["delivered_at"],
                "last_error": row["last_error"],
            }
            for row in rows
        ]

    def update_outbox_status(
        self,
        outbox_id: str,
        status: str,
        attempts: int,
        delivered_at: str | None = None,
        last_error: str | None = None,
    ) -> None:
        """Update delivery status for a transactional outbox entry."""
        with self._lock:
            self._conn.execute(
                """
                UPDATE open_notion_rebac_outbox_f09
                SET status = ?, attempts = ?, delivered_at = ?, last_error = ?
                WHERE outbox_id = ?
                """,
                (status, attempts, delivered_at, last_error, outbox_id),
            )
            self._conn.commit()

    def outbox_counts(self) -> dict[str, int]:
        """Return counts of outbox entries grouped by status."""
        counts = {"PENDING": 0, "DELIVERED": 0, "FAILED": 0}
        with self._lock:
            rows = self._conn.execute(
                "SELECT status, COUNT(*) AS cnt FROM open_notion_rebac_outbox_f09 GROUP BY status"
            ).fetchall()
        for row in rows:
            status_key = str(row["status"])
            counts[status_key] = int(row["cnt"])
        return counts

    def get_idempotency_record(self, tenant_id: str, idempotency_key: str) -> dict[str, Any] | None:
        """Lookup a previously stored idempotency record for (tenant_id, idempotency_key)."""
        with self._lock:
            row = self._conn.execute(
                """
                SELECT request_hash, status_code, response_json, created_at
                FROM open_notion_idempotency_f09
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        return {
            "request_hash": str(row["request_hash"]),
            "status_code": int(row["status_code"]),
            "response": json.loads(str(row["response_json"])),
            "created_at": str(row["created_at"]),
        }

    def save_idempotency_record(
        self,
        tenant_id: str,
        idempotency_key: str,
        request_hash: str,
        status_code: int,
        response: dict[str, Any],
    ) -> None:
        """Store an idempotency record for (tenant_id, idempotency_key)."""
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO open_notion_idempotency_f09 (
                    tenant_id, idempotency_key, request_hash, status_code, response_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    tenant_id,
                    idempotency_key,
                    request_hash,
                    status_code,
                    canonical_json(response),
                    utc_now_iso(),
                ),
            )
            self._conn.commit()


class InMemoryAuthzedGrpcTransport:
    """In-memory Authzed SpiceDB gRPC transport with strict tenant partitioning and fault injection."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._tuples_by_tenant: dict[str, set[tuple[str, str, str, str, str]]] = {}
        self._seq: int = 0
        self._latest_token_by_tenant: dict[str, str] = {}
        self.always_fail: bool = False
        self.fail_next_calls: int = 0
        self.failure_message: str = "Authzed gRPC UNAVAILABLE"

    def _maybe_fail(self) -> None:
        if self.always_fail:
            raise UpstreamRebacError(self.failure_message)
        if self.fail_next_calls > 0:
            self.fail_next_calls -= 1
            raise UpstreamRebacError(self.failure_message)

    def _next_zed_token(self, tenant_id: str, seed: Any) -> str:
        self._seq += 1
        digest = hashlib.sha256(f"{tenant_id}:{self._seq}:{canonical_json(seed)}".encode()).hexdigest()[:12]
        token = f"zt_{self._seq:08d}_{digest}"
        self._latest_token_by_tenant[tenant_id] = token
        return token

    def write_relationships(self, tenant_id: str, tuples: list[dict[str, str]]) -> str:
        """Write relationship tuples strictly scoped to tenant_id."""
        with self._lock:
            self._maybe_fail()
            bucket = self._tuples_by_tenant.setdefault(tenant_id, set())
            for item in tuples:
                bucket.add(
                    (
                        item["resource_type"],
                        item["resource_id"],
                        item["relation"],
                        item["subject_type"],
                        item["subject_id"],
                    )
                )
            return self._next_zed_token(tenant_id, tuples)

    def delete_relationships(self, tenant_id: str, tuples: list[dict[str, str]]) -> str:
        """Delete relationship tuples strictly scoped to tenant_id."""
        with self._lock:
            self._maybe_fail()
            bucket = self._tuples_by_tenant.setdefault(tenant_id, set())
            for item in tuples:
                bucket.discard(
                    (
                        item["resource_type"],
                        item["resource_id"],
                        item["relation"],
                        item["subject_type"],
                        item["subject_id"],
                    )
                )
            return self._next_zed_token(tenant_id, tuples)

    def _relation_grants_permission(self, relation: str, permission: str) -> bool:
        if relation == permission:
            return True
        return permission in PERMISSION_IMPLICATIONS.get(relation, frozenset())

    def check_permission(
        self,
        tenant_id: str,
        resource_type: str,
        resource_id: str,
        permission: str,
        subject_type: str,
        subject_id: str,
        min_zed_token: str | None = None,
    ) -> tuple[bool, str]:
        """Evaluate permission strictly within tenant_id."""
        with self._lock:
            self._maybe_fail()
            current_token = self._latest_token_by_tenant.get(tenant_id) or self._next_zed_token(tenant_id, "init")
            if min_zed_token and parse_zed_token_sequence(current_token) < parse_zed_token_sequence(min_zed_token):
                raise UpstreamRebacError(f"ZedToken consistency lag: current={current_token}, required={min_zed_token}")
            bucket = self._tuples_by_tenant.get(tenant_id, set())
            for r_type, r_id, relation, s_type, s_id in bucket:
                if (
                    r_type == resource_type
                    and r_id == resource_id
                    and s_type == subject_type
                    and s_id == subject_id
                    and self._relation_grants_permission(relation, permission)
                ):
                    return True, current_token
            return False, current_token

    def lookup_resources(
        self,
        tenant_id: str,
        resource_type: str,
        permission: str,
        subject_type: str,
        subject_id: str,
        min_zed_token: str | None = None,
    ) -> tuple[list[str], str]:
        """Return sorted resource IDs accessible by subject within tenant_id."""
        with self._lock:
            self._maybe_fail()
            current_token = self._latest_token_by_tenant.get(tenant_id) or self._next_zed_token(tenant_id, "init")
            if min_zed_token and parse_zed_token_sequence(current_token) < parse_zed_token_sequence(min_zed_token):
                raise UpstreamRebacError(f"ZedToken consistency lag: current={current_token}, required={min_zed_token}")
            bucket = self._tuples_by_tenant.get(tenant_id, set())
            matched: set[str] = set()
            for r_type, r_id, relation, s_type, s_id in bucket:
                if (
                    r_type == resource_type
                    and s_type == subject_type
                    and s_id == subject_id
                    and self._relation_grants_permission(relation, permission)
                ):
                    matched.add(r_id)
            return sorted(matched), current_token


class SlidingWindowCircuitBreaker:
    """Sliding-window circuit breaker opening after 5 failures within a 30s window."""

    def __init__(
        self,
        failure_threshold: int = 5,
        window_seconds: float = 30.0,
        recovery_timeout_seconds: float = 30.0,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.failure_threshold = failure_threshold
        self.window_seconds = window_seconds
        self.recovery_timeout_seconds = recovery_timeout_seconds
        self._clock: Callable[[], float] = clock or time.monotonic
        self._lock = threading.RLock()
        self._failures: deque[float] = deque()
        self._state: CircuitBreakerState = CircuitBreakerState.CLOSED
        self._opened_at: float | None = None

    def _prune(self, now: float) -> None:
        cutoff = now - self.window_seconds
        while self._failures and self._failures[0] < cutoff:
            self._failures.popleft()

    @property
    def state(self) -> CircuitBreakerState:
        """Return current circuit breaker state (evaluating OPEN -> HALF_OPEN recovery)."""
        with self._lock:
            now = self._clock()
            self._prune(now)
            if (
                self._state == CircuitBreakerState.OPEN
                and self._opened_at is not None
                and (now - self._opened_at) >= self.recovery_timeout_seconds
            ):
                self._state = CircuitBreakerState.HALF_OPEN
            return self._state

    def failures_in_window(self) -> int:
        """Return the number of failures recorded within the active sliding window."""
        with self._lock:
            self._prune(self._clock())
            return len(self._failures)

    def allow_request(self) -> bool:
        """Return True if an upstream call is permitted under the current breaker state."""
        current = self.state
        return current in (CircuitBreakerState.CLOSED, CircuitBreakerState.HALF_OPEN)

    def record_success(self) -> None:
        """Reset breaker to CLOSED and clear failure window after a successful call."""
        with self._lock:
            self._failures.clear()
            self._state = CircuitBreakerState.CLOSED
            self._opened_at = None

    def record_failure(self) -> CircuitBreakerState:
        """Record an upstream failure and open the circuit if threshold is met."""
        with self._lock:
            now = self._clock()
            self._prune(now)
            if self._state == CircuitBreakerState.HALF_OPEN:
                self._state = CircuitBreakerState.OPEN
                self._opened_at = now
                self._failures.append(now)
                return self._state

            self._failures.append(now)
            if len(self._failures) >= self.failure_threshold:
                self._state = CircuitBreakerState.OPEN
                self._opened_at = now
            return self._state


class AuthzedRebacThinAdapter:
    """Thin adapter for contracts.auth.rebac.grpc.v1 with circuit breaker and outbox durability."""

    def __init__(
        self,
        store: SQLiteFallbackStateStore,
        transport: AuthzedGrpcTransportProtocol | None = None,
        circuit_breaker: SlidingWindowCircuitBreaker | None = None,
    ) -> None:
        self.store = store
        self.transport: AuthzedGrpcTransportProtocol = transport or InMemoryAuthzedGrpcTransport()
        self.circuit_breaker = circuit_breaker or SlidingWindowCircuitBreaker(
            failure_threshold=5,
            window_seconds=30.0,
            recovery_timeout_seconds=30.0,
        )

    def _call_upstream(self, fn: Callable[[], Any]) -> Any:
        if not self.circuit_breaker.allow_request():
            raise UpstreamRebacError(
                f"Authzed ReBAC circuit breaker is {self.circuit_breaker.state.value}; failing closed"
            )
        try:
            result = fn()
        except Exception as exc:
            self.circuit_breaker.record_failure()
            if isinstance(exc, UpstreamRebacError):
                raise
            raise UpstreamRebacError(f"Authzed gRPC transport error: {exc}") from exc
        self.circuit_breaker.record_success()
        return result

    def write_relationships(
        self,
        tenant_id: str,
        tuples: list[dict[str, str]],
    ) -> tuple[str | None, dict[str, Any] | None]:
        """Write tuples upstream; on outage/open circuit, durably enqueue in transactional outbox."""
        try:
            zed_token: str = self._call_upstream(lambda: self.transport.write_relationships(tenant_id, tuples))
            self.store.upsert_tuples(tenant_id, tuples, zed_token)
            self.store.save_zed_token(tenant_id, zed_token)
            return zed_token, None
        except UpstreamRebacError as exc:
            outbox_entry = self.store.enqueue_outbox(
                {
                    "tenant_id": tenant_id,
                    "event_type": CLOUDEVENT_TYPE,
                    "operation": "write_relationships",
                    "payload": {"tuples": tuples},
                    "status": OutboxStatus.PENDING.value,
                    "last_error": exc.message,
                }
            )
            return None, outbox_entry

    def delete_relationships(
        self,
        tenant_id: str,
        tuples: list[dict[str, str]],
    ) -> tuple[str | None, dict[str, Any] | None]:
        """Delete tuples upstream; on outage/open circuit, durably enqueue in transactional outbox."""
        try:
            zed_token: str = self._call_upstream(lambda: self.transport.delete_relationships(tenant_id, tuples))
            self.store.remove_tuples(tenant_id, tuples)
            self.store.save_zed_token(tenant_id, zed_token)
            return zed_token, None
        except UpstreamRebacError as exc:
            outbox_entry = self.store.enqueue_outbox(
                {
                    "tenant_id": tenant_id,
                    "event_type": CLOUDEVENT_TYPE,
                    "operation": "delete_relationships",
                    "payload": {"tuples": tuples},
                    "status": OutboxStatus.PENDING.value,
                    "last_error": exc.message,
                }
            )
            return None, outbox_entry

    def check_permission(
        self,
        tenant_id: str,
        resource_type: str,
        resource_id: str,
        permission: str,
        subject_type: str,
        subject_id: str,
        min_zed_token: str | None = None,
    ) -> tuple[bool, str]:
        """Evaluate permission upstream through the sliding-window circuit breaker."""
        effective_token = min_zed_token or self.store.get_latest_zed_token(tenant_id)
        allowed, zed_token = self._call_upstream(
            lambda: self.transport.check_permission(
                tenant_id=tenant_id,
                resource_type=resource_type,
                resource_id=resource_id,
                permission=permission,
                subject_type=subject_type,
                subject_id=subject_id,
                min_zed_token=effective_token,
            )
        )
        self.store.save_zed_token(tenant_id, zed_token)
        return bool(allowed), str(zed_token)

    def lookup_resources(
        self,
        tenant_id: str,
        resource_type: str,
        permission: str,
        subject_type: str,
        subject_id: str,
        min_zed_token: str | None = None,
    ) -> tuple[list[str], str]:
        """Lookup accessible resources upstream through the sliding-window circuit breaker."""
        effective_token = min_zed_token or self.store.get_latest_zed_token(tenant_id)
        resources, zed_token = self._call_upstream(
            lambda: self.transport.lookup_resources(
                tenant_id=tenant_id,
                resource_type=resource_type,
                permission=permission,
                subject_type=subject_type,
                subject_id=subject_id,
                min_zed_token=effective_token,
            )
        )
        self.store.save_zed_token(tenant_id, zed_token)
        return list(resources), str(zed_token)

    def replay_outbox_entry(self, entry: dict[str, Any]) -> str | None:
        """Replay a single transactional outbox entry and update its delivery state."""
        outbox_id = str(entry["outbox_id"])
        tenant_id = str(entry["tenant_id"])
        operation = str(entry["operation"])
        payload = entry.get("payload", {})
        attempts = int(entry.get("attempts", 0)) + 1

        try:
            zed_token: str | None = None
            if operation == "write_relationships":
                tuples = list(payload.get("tuples", []))
                zed_token = self._call_upstream(lambda: self.transport.write_relationships(tenant_id, tuples))
                self.store.upsert_tuples(tenant_id, tuples, zed_token)
                self.store.save_zed_token(tenant_id, zed_token)
            elif operation == "delete_relationships":
                tuples = list(payload.get("tuples", []))
                zed_token = self._call_upstream(lambda: self.transport.delete_relationships(tenant_id, tuples))
                self.store.remove_tuples(tenant_id, tuples)
                self.store.save_zed_token(tenant_id, zed_token)
            elif operation == "record_incident":
                if not self.circuit_breaker.allow_request():
                    raise UpstreamRebacError("Circuit breaker OPEN during incident outbox replay")
            else:
                raise UpstreamRebacError(f"Unsupported outbox operation '{operation}'")

            self.store.update_outbox_status(
                outbox_id=outbox_id,
                status=OutboxStatus.DELIVERED.value,
                attempts=attempts,
                delivered_at=utc_now_iso(),
                last_error=None,
            )
            return zed_token
        except UpstreamRebacError as exc:
            self.store.update_outbox_status(
                outbox_id=outbox_id,
                status=OutboxStatus.FAILED.value,
                attempts=attempts,
                delivered_at=None,
                last_error=exc.message,
            )
            raise
