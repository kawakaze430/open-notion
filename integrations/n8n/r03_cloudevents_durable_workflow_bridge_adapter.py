"""SQLite durable outbox store and n8n CloudEvents thin dispatch adapter for R07-F13."""

from __future__ import annotations

import json
import hashlib
import sqlite3
import threading
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .contracts import OUTBOX_TABLE_NAME, SIGNATURE_HEADER, WorkflowWebhookTransportProtocol
from .r03_cloudevents_durable_workflow_bridge_schema import (
    GENESIS_AUDIT_HASH,
    AuditAction,
    AuditEntry,
    CloudEventEnvelope,
    DegradedMode,
    DeliveryTransportError,
    OutboxRecord,
    OutboxStatus,
    canonical_json_bytes,
    compute_audit_entry_hash,
    compute_payload_hash,
)

AUDIT_TABLE_NAME = f"{OUTBOX_TABLE_NAME}_audit"


class SQLiteFallbackStateStore:
    """Thread-safe SQLite transactional outbox and SHA-256 hash-chained audit store."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._db_path = str(db_path)
        self._lock = threading.RLock()
        if self._db_path != ":memory:":
            Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self.initialize()

    @property
    def db_path(self) -> str:
        """Return the configured SQLite database path."""
        return self._db_path

    def initialize(self) -> None:
        """Create transactional outbox and audit tables and indexes if absent."""
        with self._lock:
            if self._db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {OUTBOX_TABLE_NAME} (
                    record_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    workflow_key TEXT NOT NULL,
                    target_url TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    payload_hash TEXT NOT NULL,
                    cloudevent_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    attempt_count INTEGER NOT NULL DEFAULT 0,
                    max_retries INTEGER NOT NULL DEFAULT 3,
                    next_attempt_at TEXT NOT NULL,
                    lease_owner TEXT,
                    lease_expires_at TEXT,
                    signature_header TEXT NOT NULL,
                    last_http_status INTEGER,
                    last_error TEXT,
                    degraded_mode TEXT NOT NULL,
                    enqueue_latency_ms REAL NOT NULL DEFAULT 0.0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    delivered_at TEXT,
                    UNIQUE(tenant_id, idempotency_key)
                )
                """
            )
            self._conn.execute(
                f"""
                CREATE INDEX IF NOT EXISTS idx_{OUTBOX_TABLE_NAME}_poll
                ON {OUTBOX_TABLE_NAME} (tenant_id, status, next_attempt_at, created_at)
                """
            )
            self._conn.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {AUDIT_TABLE_NAME} (
                    entry_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    record_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    status TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    details_hash TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                f"""
                CREATE INDEX IF NOT EXISTS idx_{AUDIT_TABLE_NAME}_record
                ON {AUDIT_TABLE_NAME} (record_id, entry_id)
                """
            )
            self._conn.commit()

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        with self._lock:
            self._conn.close()

    def _row_to_record(self, row: sqlite3.Row) -> OutboxRecord:
        envelope = CloudEventEnvelope.model_validate_json(row["cloudevent_json"])
        return OutboxRecord(
            record_id=row["record_id"],
            tenant_id=row["tenant_id"],
            workflow_key=row["workflow_key"],
            target_url=row["target_url"],
            idempotency_key=row["idempotency_key"],
            payload_hash=row["payload_hash"],
            cloudevent=envelope,
            status=OutboxStatus(row["status"]),
            attempt_count=int(row["attempt_count"]),
            max_retries=int(row["max_retries"]),
            next_attempt_at=row["next_attempt_at"],
            lease_owner=row["lease_owner"],
            lease_expires_at=row["lease_expires_at"],
            signature_header=row["signature_header"],
            last_http_status=row["last_http_status"],
            last_error=row["last_error"],
            degraded_mode=DegradedMode(row["degraded_mode"]),
            enqueue_latency_ms=float(row["enqueue_latency_ms"]),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            delivered_at=row["delivered_at"],
        )

    def _row_to_audit_entry(self, row: sqlite3.Row) -> AuditEntry:
        return AuditEntry(
            entry_id=int(row["entry_id"]),
            record_id=row["record_id"],
            tenant_id=row["tenant_id"],
            action=AuditAction(row["action"]),
            actor=row["actor"],
            status=OutboxStatus(row["status"]),
            details=json.loads(row["details_json"]),
            details_hash=row["details_hash"],
            prev_hash=row["prev_hash"],
            entry_hash=row["entry_hash"],
            created_at=row["created_at"],
        )

    def _append_audit_locked(
        self,
        *,
        record_id: str,
        tenant_id: str,
        action: AuditAction,
        actor: str,
        status: OutboxStatus,
        details: dict[str, Any],
        created_at: str,
    ) -> None:
        cur = self._conn.execute(
            f"""
            SELECT entry_hash FROM {AUDIT_TABLE_NAME}
            WHERE record_id = ?
            ORDER BY entry_id DESC
            LIMIT 1
            """,
            (record_id,),
        )
        prev_row = cur.fetchone()
        prev_hash = str(prev_row["entry_hash"]) if prev_row is not None else GENESIS_AUDIT_HASH
        details_json = canonical_json_bytes(details).decode("utf-8")
        details_hash = compute_payload_hash(details)
        entry_hash = compute_audit_entry_hash(
            prev_hash=prev_hash,
            record_id=record_id,
            tenant_id=tenant_id,
            action=action.value,
            actor=actor,
            status=status.value,
            details_hash=details_hash,
            created_at=created_at,
        )
        self._conn.execute(
            f"""
            INSERT INTO {AUDIT_TABLE_NAME} (
                record_id, tenant_id, action, actor, status,
                details_json, details_hash, prev_hash, entry_hash, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record_id,
                tenant_id,
                action.value,
                actor,
                status.value,
                details_json,
                details_hash,
                prev_hash,
                entry_hash,
                created_at,
            ),
        )

    def enqueue_with_audit(
        self,
        record: OutboxRecord,
        actor: str,
        audit_details: dict[str, Any],
    ) -> OutboxRecord:
        """Atomically persist an outbox record and its initial ENQUEUED audit entry."""
        envelope_json = canonical_json_bytes(record.cloudevent.model_dump(mode="json")).decode("utf-8")
        with self._lock, self._conn:
            self._conn.execute(
                f"""
                INSERT INTO {OUTBOX_TABLE_NAME} (
                    record_id, tenant_id, workflow_key, target_url, idempotency_key,
                    payload_hash, cloudevent_json, status, attempt_count, max_retries,
                    next_attempt_at, lease_owner, lease_expires_at, signature_header,
                    last_http_status, last_error, degraded_mode, enqueue_latency_ms,
                    created_at, updated_at, delivered_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.record_id,
                    record.tenant_id,
                    record.workflow_key,
                    record.target_url,
                    record.idempotency_key,
                    record.payload_hash,
                    envelope_json,
                    record.status.value,
                    record.attempt_count,
                    record.max_retries,
                    record.next_attempt_at,
                    record.lease_owner,
                    record.lease_expires_at,
                    record.signature_header,
                    record.last_http_status,
                    record.last_error,
                    record.degraded_mode.value,
                    record.enqueue_latency_ms,
                    record.created_at,
                    record.updated_at,
                    record.delivered_at,
                ),
            )
            self._append_audit_locked(
                record_id=record.record_id,
                tenant_id=record.tenant_id,
                action=AuditAction.ENQUEUED,
                actor=actor,
                status=record.status,
                details=audit_details,
                created_at=record.created_at,
            )
        return record

    def update_enqueue_latency(self, record_id: str, latency_ms: float) -> None:
        """Persist measured enqueue latency on the outbox record."""
        with self._lock, self._conn:
            self._conn.execute(
                f"UPDATE {OUTBOX_TABLE_NAME} SET enqueue_latency_ms = ? WHERE record_id = ?",
                (latency_ms, record_id),
            )

    def get_record(self, record_id: str) -> OutboxRecord | None:
        """Fetch an outbox record by record_id."""
        with self._lock:
            cur = self._conn.execute(
                f"SELECT * FROM {OUTBOX_TABLE_NAME} WHERE record_id = ?",
                (record_id,),
            )
            row = cur.fetchone()
            return self._row_to_record(row) if row is not None else None

    def get_by_idempotency_key(self, tenant_id: str, idempotency_key: str) -> OutboxRecord | None:
        """Fetch an outbox record by tenant_id and idempotency_key."""
        with self._lock:
            cur = self._conn.execute(
                f"""
                SELECT * FROM {OUTBOX_TABLE_NAME}
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            )
            row = cur.fetchone()
            return self._row_to_record(row) if row is not None else None

    def list_records(
        self,
        tenant_id: str,
        status: OutboxStatus | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[OutboxRecord]:
        """List outbox records strictly scoped to tenant_id."""
        with self._lock:
            if status is not None:
                cur = self._conn.execute(
                    f"""
                    SELECT * FROM {OUTBOX_TABLE_NAME}
                    WHERE tenant_id = ? AND status = ?
                    ORDER BY created_at DESC, record_id ASC
                    LIMIT ? OFFSET ?
                    """,
                    (tenant_id, status.value, limit, offset),
                )
            else:
                cur = self._conn.execute(
                    f"""
                    SELECT * FROM {OUTBOX_TABLE_NAME}
                    WHERE tenant_id = ?
                    ORDER BY created_at DESC, record_id ASC
                    LIMIT ? OFFSET ?
                    """,
                    (tenant_id, limit, offset),
                )
            return [self._row_to_record(row) for row in cur.fetchall()]

    def acquire_due_leases(
        self,
        tenant_id: str,
        worker_id: str,
        now_iso: str,
        lease_expires_iso: str,
        batch_size: int,
        actor: str,
    ) -> list[OutboxRecord]:
        """Deterministically acquire leases for due ENQUEUED or expired DISPATCHING records."""
        leased: list[OutboxRecord] = []
        with self._lock, self._conn:
            cur = self._conn.execute(
                f"""
                SELECT * FROM {OUTBOX_TABLE_NAME}
                WHERE tenant_id = ?
                  AND (
                    (status = ? AND next_attempt_at <= ?)
                    OR (status = ? AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?)
                  )
                ORDER BY next_attempt_at ASC, created_at ASC, record_id ASC
                LIMIT ?
                """,
                (
                    tenant_id,
                    OutboxStatus.ENQUEUED.value,
                    now_iso,
                    OutboxStatus.DISPATCHING.value,
                    now_iso,
                    batch_size,
                ),
            )
            rows = cur.fetchall()
            for row in rows:
                record_id = str(row["record_id"])
                updated = self._conn.execute(
                    f"""
                    UPDATE {OUTBOX_TABLE_NAME}
                    SET status = ?, lease_owner = ?, lease_expires_at = ?, updated_at = ?
                    WHERE record_id = ?
                      AND (
                        (status = ? AND next_attempt_at <= ?)
                        OR (status = ? AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?)
                      )
                    """,
                    (
                        OutboxStatus.DISPATCHING.value,
                        worker_id,
                        lease_expires_iso,
                        now_iso,
                        record_id,
                        OutboxStatus.ENQUEUED.value,
                        now_iso,
                        OutboxStatus.DISPATCHING.value,
                        now_iso,
                    ),
                )
                if updated.rowcount != 1:
                    continue
                self._append_audit_locked(
                    record_id=record_id,
                    tenant_id=tenant_id,
                    action=AuditAction.LEASE_ACQUIRED,
                    actor=actor,
                    status=OutboxStatus.DISPATCHING,
                    details={"worker_id": worker_id, "lease_expires_at": lease_expires_iso},
                    created_at=now_iso,
                )
                refreshed = self._conn.execute(
                    f"SELECT * FROM {OUTBOX_TABLE_NAME} WHERE record_id = ?",
                    (record_id,),
                ).fetchone()
                if refreshed is not None:
                    leased.append(self._row_to_record(refreshed))
        return leased

    def mark_delivered(
        self,
        record_id: str,
        worker_id: str,
        http_status: int,
        now_iso: str,
        actor: str,
        degraded_mode: DegradedMode,
    ) -> bool:
        """Transition a fenced DISPATCHING record to DELIVERED with audit entry."""
        with self._lock, self._conn:
            row = self._conn.execute(
                f"SELECT tenant_id, attempt_count FROM {OUTBOX_TABLE_NAME} WHERE record_id = ?",
                (record_id,),
            ).fetchone()
            if row is None:
                return False
            new_attempts = int(row["attempt_count"]) + 1
            cur = self._conn.execute(
                f"""
                UPDATE {OUTBOX_TABLE_NAME}
                SET status = ?, attempt_count = ?, lease_owner = NULL, lease_expires_at = NULL,
                    last_http_status = ?, last_error = NULL, degraded_mode = ?,
                    updated_at = ?, delivered_at = ?
                WHERE record_id = ? AND status = ? AND lease_owner = ?
                """,
                (
                    OutboxStatus.DELIVERED.value,
                    new_attempts,
                    http_status,
                    degraded_mode.value,
                    now_iso,
                    now_iso,
                    record_id,
                    OutboxStatus.DISPATCHING.value,
                    worker_id,
                ),
            )
            if cur.rowcount != 1:
                return False
            self._append_audit_locked(
                record_id=record_id,
                tenant_id=str(row["tenant_id"]),
                action=AuditAction.DELIVERED,
                actor=actor,
                status=OutboxStatus.DELIVERED,
                details={"worker_id": worker_id, "http_status": http_status, "attempt_count": new_attempts},
                created_at=now_iso,
            )
            return True

    def mark_retry_or_dead_letter(
        self,
        record_id: str,
        worker_id: str,
        new_status: OutboxStatus,
        attempt_count: int,
        next_attempt_at: str,
        http_status: int | None,
        error_message: str,
        now_iso: str,
        actor: str,
        audit_action: AuditAction,
        degraded_mode: DegradedMode,
    ) -> bool:
        """Transition a fenced DISPATCHING record to ENQUEUED retry or DEAD_LETTERED."""
        with self._lock, self._conn:
            row = self._conn.execute(
                f"SELECT tenant_id FROM {OUTBOX_TABLE_NAME} WHERE record_id = ?",
                (record_id,),
            ).fetchone()
            if row is None:
                return False
            cur = self._conn.execute(
                f"""
                UPDATE {OUTBOX_TABLE_NAME}
                SET status = ?, attempt_count = ?, next_attempt_at = ?,
                    lease_owner = NULL, lease_expires_at = NULL,
                    last_http_status = ?, last_error = ?, degraded_mode = ?,
                    updated_at = ?
                WHERE record_id = ? AND status = ? AND lease_owner = ?
                """,
                (
                    new_status.value,
                    attempt_count,
                    next_attempt_at,
                    http_status,
                    error_message,
                    degraded_mode.value,
                    now_iso,
                    record_id,
                    OutboxStatus.DISPATCHING.value,
                    worker_id,
                ),
            )
            if cur.rowcount != 1:
                return False
            self._append_audit_locked(
                record_id=record_id,
                tenant_id=str(row["tenant_id"]),
                action=audit_action,
                actor=actor,
                status=new_status,
                details={
                    "worker_id": worker_id,
                    "attempt_count": attempt_count,
                    "http_status": http_status,
                    "error": error_message,
                    "next_attempt_at": next_attempt_at,
                    "degraded_mode": degraded_mode.value,
                },
                created_at=now_iso,
            )
            return True

    def requeue_dead_letter(
        self,
        record_id: str,
        now_iso: str,
        actor: str,
    ) -> OutboxRecord | None:
        """Requeue a DEAD_LETTERED record back to ENQUEUED and append audit entry."""
        with self._lock, self._conn:
            row = self._conn.execute(
                f"SELECT tenant_id, status FROM {OUTBOX_TABLE_NAME} WHERE record_id = ?",
                (record_id,),
            ).fetchone()
            if row is None or row["status"] != OutboxStatus.DEAD_LETTERED.value:
                return None
            cur = self._conn.execute(
                f"""
                UPDATE {OUTBOX_TABLE_NAME}
                SET status = ?, attempt_count = 0, next_attempt_at = ?,
                    lease_owner = NULL, lease_expires_at = NULL,
                    last_error = NULL, updated_at = ?
                WHERE record_id = ? AND status = ?
                """,
                (
                    OutboxStatus.ENQUEUED.value,
                    now_iso,
                    now_iso,
                    record_id,
                    OutboxStatus.DEAD_LETTERED.value,
                ),
            )
            if cur.rowcount != 1:
                return None
            self._append_audit_locked(
                record_id=record_id,
                tenant_id=str(row["tenant_id"]),
                action=AuditAction.DLQ_REPLAYED,
                actor=actor,
                status=OutboxStatus.ENQUEUED,
                details={"requeued_at": now_iso},
                created_at=now_iso,
            )
            refreshed = self._conn.execute(
                f"SELECT * FROM {OUTBOX_TABLE_NAME} WHERE record_id = ?",
                (record_id,),
            ).fetchone()
            return self._row_to_record(refreshed) if refreshed is not None else None

    def get_audit_entries(self, record_id: str) -> list[AuditEntry]:
        """Return all hash-chained audit entries for a record ordered by entry_id."""
        with self._lock:
            cur = self._conn.execute(
                f"""
                SELECT * FROM {AUDIT_TABLE_NAME}
                WHERE record_id = ?
                ORDER BY entry_id ASC
                """,
                (record_id,),
            )
            return [self._row_to_audit_entry(row) for row in cur.fetchall()]

    def count_by_status(self, tenant_id: str | None = None) -> dict[str, int]:
        """Return counts grouped by OutboxStatus."""
        counts = {status.value: 0 for status in OutboxStatus}
        with self._lock:
            if tenant_id is not None:
                cur = self._conn.execute(
                    f"""
                    SELECT status, COUNT(*) AS cnt
                    FROM {OUTBOX_TABLE_NAME}
                    WHERE tenant_id = ?
                    GROUP BY status
                    """,
                    (tenant_id,),
                )
            else:
                cur = self._conn.execute(
                    f"""
                    SELECT status, COUNT(*) AS cnt
                    FROM {OUTBOX_TABLE_NAME}
                    GROUP BY status
                    """
                )
            for row in cur.fetchall():
                counts[str(row["status"])] = int(row["cnt"])
        return counts

    def health_check(self) -> bool:
        """Verify SQLite connectivity via a lightweight query."""
        try:
            with self._lock:
                cur = self._conn.execute("SELECT 1")
                return cur.fetchone() is not None
        except sqlite3.Error:
            return False


class UrllibWebhookTransport:
    """Standard-library HTTP POST webhook transport for n8n CloudEvents delivery."""

    def send(
        self,
        target_url: str,
        headers: dict[str, str],
        payload: bytes,
        timeout_seconds: float,
    ) -> tuple[int, str]:
        """Deliver signed CloudEvent bytes to target_url."""
        req = urllib.request.Request(target_url, data=payload, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
                status_code = int(getattr(resp, "status", 200))
                body = resp.read().decode("utf-8", errors="replace")
                return status_code, body
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace") if exc.fp is not None else str(exc)
            return int(exc.code), body
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise DeliveryTransportError(f"Webhook target unreachable: {exc}") from exc


@dataclass(frozen=True)
class DeliveryOutcome:
    """Outcome of a single CloudEvent webhook delivery attempt."""

    delivered: bool
    http_status: int | None
    error: str | None
    unreachable: bool
    degraded_mode: DegradedMode


class N8nCloudEventsThinAdapter:
    """Thin adapter for dispatching signed CloudEvents 1.0 payloads to n8n webhooks."""

    def __init__(
        self,
        transport: WorkflowWebhookTransportProtocol | None = None,
        *,
        timeout_seconds: float = 5.0,
        base_backoff_seconds: float = 2.0,
        max_backoff_seconds: float = 300.0,
        jitter_ratio: float = 0.25,
    ) -> None:
        self._transport: WorkflowWebhookTransportProtocol = transport or UrllibWebhookTransport()
        self._timeout_seconds = timeout_seconds
        self._base_backoff_seconds = base_backoff_seconds
        self._max_backoff_seconds = max_backoff_seconds
        self._jitter_ratio = jitter_ratio
        self._degraded_mode = DegradedMode.NORMAL
        self._lock = threading.RLock()

    @property
    def degraded_mode(self) -> DegradedMode:
        """Return current adapter degraded fallback state."""
        with self._lock:
            return self._degraded_mode

    def compute_backoff_seconds(self, record_id: str, attempt_count: int) -> float:
        """Compute deterministic exponential backoff with bounded jitter."""
        exponent = max(0, attempt_count - 1)
        base_delay = min(self._max_backoff_seconds, self._base_backoff_seconds * (2**exponent))
        seed = hashlib.sha256(f"{record_id}:{attempt_count}".encode()).digest()
        unit = int.from_bytes(seed[:4], "big") / float(0xFFFFFFFF)
        jitter = base_delay * self._jitter_ratio * unit
        return round(base_delay + jitter, 3)

    def build_headers(self, record: OutboxRecord) -> dict[str, str]:
        """Build CloudEvents 1.0 + HMAC-SHA256 webhook headers."""
        ce = record.cloudevent
        return {
            "Content-Type": "application/cloudevents+json; charset=utf-8",
            "ce-specversion": ce.specversion,
            "ce-id": ce.id,
            "ce-source": ce.source,
            "ce-type": ce.type,
            "ce-time": ce.time,
            SIGNATURE_HEADER: record.signature_header,
            "X-Idempotency-Key": record.idempotency_key,
            "X-Tenant-Id": record.tenant_id,
        }

    def dispatch_record(self, record: OutboxRecord) -> DeliveryOutcome:
        """Send a leased outbox record to its n8n/workflow target."""
        payload = canonical_json_bytes(record.cloudevent.model_dump(mode="json"))
        headers = self.build_headers(record)
        try:
            http_status, body = self._transport.send(
                target_url=record.target_url,
                headers=headers,
                payload=payload,
                timeout_seconds=self._timeout_seconds,
            )
        except DeliveryTransportError as exc:
            with self._lock:
                self._degraded_mode = DegradedMode.DEGRADED_SQLITE_RETENTION
            return DeliveryOutcome(
                delivered=False,
                http_status=None,
                error=exc.detail,
                unreachable=True,
                degraded_mode=DegradedMode.DEGRADED_SQLITE_RETENTION,
            )

        if 200 <= http_status < 300:
            with self._lock:
                self._degraded_mode = DegradedMode.NORMAL
            return DeliveryOutcome(
                delivered=True,
                http_status=http_status,
                error=None,
                unreachable=False,
                degraded_mode=DegradedMode.NORMAL,
            )

        error_snippet = body[:256] if body else f"HTTP {http_status}"
        return DeliveryOutcome(
            delivered=False,
            http_status=http_status,
            error=f"Target returned HTTP {http_status}: {error_snippet}",
            unreachable=False,
            degraded_mode=self.degraded_mode,
        )
