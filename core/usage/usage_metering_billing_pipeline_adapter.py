from __future__ import annotations

import json
import sqlite3
import threading
from typing import Any

from .contracts import SQLITE_TABLE_NAME, BillingBackendProtocol
from .usage_metering_billing_pipeline_schema import (
    AuditEvent,
    BillingBreakdown,
    PricingRates,
    QuotaPolicy,
    UsageMetrics,
    UsagePipelineRecord,
)


class SQLiteFallbackStateStore:
    """Thread-safe SQLite state store backing primary persistence and degraded fallback."""

    def __init__(self, db_path: str = ":memory:") -> None:
        self._db_path = db_path
        self._lock = threading.RLock()
        self._table = SQLITE_TABLE_NAME
        self._idempotency_table = f"{SQLITE_TABLE_NAME}_idempotency"
        self._audit_table = f"{SQLITE_TABLE_NAME}_audit"
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    @property
    def connection(self) -> sqlite3.Connection:
        return self._conn

    @property
    def table_name(self) -> str:
        return self._table

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {self._table} (
                    record_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    workload_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    degraded_mode INTEGER NOT NULL DEFAULT 0,
                    audit_head_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                )
                """
            )
            cur.execute(
                f"""
                CREATE INDEX IF NOT EXISTS idx_{self._table}_tenant_created
                ON {self._table} (tenant_id, created_at DESC)
                """
            )
            cur.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {self._idempotency_table} (
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    payload_hash TEXT NOT NULL,
                    response_json TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, idempotency_key)
                )
                """
            )
            cur.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {self._audit_table} (
                    record_id TEXT NOT NULL,
                    seq INTEGER NOT NULL,
                    event_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    PRIMARY KEY (record_id, seq)
                )
                """
            )
            self._conn.commit()

    def save_record(self, record: UsagePipelineRecord) -> None:
        payload_json = record.model_dump_json()
        with self._lock:
            self._conn.execute(
                f"""
                INSERT OR REPLACE INTO {self._table} (
                    record_id, tenant_id, workload_id, status,
                    degraded_mode, audit_head_hash, created_at, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.record_id,
                    record.tenant_id,
                    record.workload_id,
                    record.status.value,
                    1 if record.degraded_mode else 0,
                    record.audit_head_hash,
                    record.created_at,
                    payload_json,
                ),
            )
            self._conn.commit()

    def get_record(self, record_id: str) -> UsagePipelineRecord | None:
        with self._lock:
            row = self._conn.execute(
                f"SELECT payload_json FROM {self._table} WHERE record_id = ?",
                (record_id,),
            ).fetchone()
        if row is None:
            return None
        return UsagePipelineRecord.model_validate_json(str(row["payload_json"]))

    def list_records(self, tenant_id: str, limit: int = 50, offset: int = 0) -> list[UsagePipelineRecord]:
        safe_limit = max(1, min(int(limit), 500))
        safe_offset = max(0, int(offset))
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT payload_json FROM {self._table}
                WHERE tenant_id = ?
                ORDER BY created_at DESC, record_id DESC
                LIMIT ? OFFSET ?
                """,
                (tenant_id, safe_limit, safe_offset),
            ).fetchall()
        return [UsagePipelineRecord.model_validate_json(str(row["payload_json"])) for row in rows]

    def count_records(self, tenant_id: str | None = None) -> int:
        with self._lock:
            if tenant_id is None:
                row = self._conn.execute(f"SELECT COUNT(*) AS cnt FROM {self._table}").fetchone()
            else:
                row = self._conn.execute(
                    f"SELECT COUNT(*) AS cnt FROM {self._table} WHERE tenant_id = ?",
                    (tenant_id,),
                ).fetchone()
        return int(row["cnt"]) if row is not None else 0

    def get_idempotency_entry(self, tenant_id: str, idempotency_key: str) -> tuple[str, dict[str, Any]] | None:
        with self._lock:
            row = self._conn.execute(
                f"""
                SELECT payload_hash, response_json FROM {self._idempotency_table}
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        return str(row["payload_hash"]), json.loads(str(row["response_json"]))

    def save_idempotency_entry(
        self,
        tenant_id: str,
        idempotency_key: str,
        payload_hash: str,
        response_body: dict[str, Any],
    ) -> None:
        with self._lock:
            self._conn.execute(
                f"""
                INSERT OR REPLACE INTO {self._idempotency_table} (
                    tenant_id, idempotency_key, payload_hash, response_json
                ) VALUES (?, ?, ?, ?)
                """,
                (tenant_id, idempotency_key, payload_hash, json.dumps(response_body, sort_keys=True)),
            )
            self._conn.commit()

    def append_audit_event(self, event: AuditEvent) -> None:
        with self._lock:
            self._conn.execute(
                f"""
                INSERT INTO {self._audit_table} (
                    record_id, seq, event_id, tenant_id, action,
                    timestamp, prev_hash, event_hash, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.record_id,
                    event.seq,
                    event.event_id,
                    event.tenant_id,
                    event.action,
                    event.timestamp,
                    event.prev_hash,
                    event.event_hash,
                    json.dumps(event.payload, sort_keys=True),
                ),
            )
            self._conn.commit()

    def list_audit_events(self, record_id: str) -> list[AuditEvent]:
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT record_id, seq, event_id, tenant_id, action,
                       timestamp, prev_hash, event_hash, payload_json
                FROM {self._audit_table}
                WHERE record_id = ?
                ORDER BY seq ASC
                """,
                (record_id,),
            ).fetchall()
        events: list[AuditEvent] = []
        for row in rows:
            events.append(
                AuditEvent(
                    seq=int(row["seq"]),
                    event_id=str(row["event_id"]),
                    record_id=str(row["record_id"]),
                    tenant_id=str(row["tenant_id"]),
                    action=str(row["action"]),
                    timestamp=str(row["timestamp"]),
                    prev_hash=str(row["prev_hash"]),
                    event_hash=str(row["event_hash"]),
                    payload=json.loads(str(row["payload_json"])),
                )
            )
        return events

    def health_check(self) -> dict[str, Any]:
        with self._lock:
            row = self._conn.execute("SELECT 1 AS ok").fetchone()
            record_count = self.count_records()
        return {
            "ok": bool(row is not None and int(row["ok"]) == 1),
            "db_path": self._db_path,
            "table": self._table,
            "record_count": record_count,
        }

    def close(self) -> None:
        with self._lock:
            self._conn.close()


class BillingMeteringAdapter:
    """Billing calculation and backend dispatch adapter with graceful SQLite fallback."""

    def __init__(
        self,
        state_store: SQLiteFallbackStateStore | None = None,
        primary_backend: BillingBackendProtocol | None = None,
        force_degraded: bool = False,
    ) -> None:
        self.state_store: SQLiteFallbackStateStore = state_store or SQLiteFallbackStateStore()
        self.primary_backend: BillingBackendProtocol | None = primary_backend
        self._force_degraded: bool = force_degraded

    @property
    def is_degraded(self) -> bool:
        if self._force_degraded:
            return True
        if self.primary_backend is None:
            return False
        try:
            return not self.primary_backend.is_available()
        except Exception:
            return True

    def set_force_degraded(self, degraded: bool) -> None:
        self._force_degraded = degraded

    def compute_billing(
        self,
        metrics: UsageMetrics,
        policy: QuotaPolicy,
        rates: PricingRates,
    ) -> BillingBreakdown:
        """Deterministically calculate base and overage billing costs in USD."""
        dimensions: tuple[tuple[str, float, float, float, float], ...] = (
            ("tokens", float(metrics.tokens), float(policy.soft_limit_tokens), 1000.0, rates.per_1k_tokens_usd),
            (
                "api_calls",
                float(metrics.api_calls),
                float(policy.soft_limit_api_calls),
                1000.0,
                rates.per_1k_api_calls_usd,
            ),
            (
                "storage_gb_hours",
                float(metrics.storage_gb_hours),
                float(policy.soft_limit_storage_gb_hours),
                1.0,
                rates.per_storage_gb_hour_usd,
            ),
            (
                "compute_ms",
                float(metrics.compute_ms),
                float(policy.soft_limit_compute_ms),
                1000.0,
                rates.per_1k_compute_ms_usd,
            ),
        )

        total_base = 0.0
        total_overage = 0.0
        line_items: dict[str, float] = {}

        for name, value, soft_limit, divisor, unit_rate in dimensions:
            base_units = min(value, soft_limit)
            overage_units = max(0.0, value - soft_limit)
            base_cost = (base_units / divisor) * unit_rate
            overage_cost = (overage_units / divisor) * unit_rate * rates.overage_multiplier
            total_base += base_cost
            total_overage += overage_cost
            line_items[name] = round(base_cost + overage_cost, 6)

        base_rounded = round(total_base, 6)
        overage_rounded = round(total_overage, 6)
        return BillingBreakdown(
            base_cost_usd=base_rounded,
            overage_cost_usd=overage_rounded,
            total_cost_usd=round(base_rounded + overage_rounded, 6),
            currency="USD",
            line_items=line_items,
        )

    def dispatch_to_primary(self, tenant_id: str, record: UsagePipelineRecord) -> bool:
        """Attempt primary backend dispatch; return True if degraded fallback was triggered."""
        if self._force_degraded:
            return True
        if self.primary_backend is None:
            return False
        try:
            if not self.primary_backend.is_available():
                return True
            self.primary_backend.record_usage_event(tenant_id, record.model_dump(mode="json"))
            return False
        except Exception:
            return True
