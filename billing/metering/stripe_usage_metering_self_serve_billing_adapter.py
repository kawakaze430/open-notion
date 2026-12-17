"""Stripe billing adapter and SQLite fallback state store for R07-F20."""

from __future__ import annotations

import json
import hashlib
import sqlite3
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict

from .contracts import (
    AUDIT_GENESIS_HASH,
    SQLITE_AUDIT_TABLE_NAME,
    SQLITE_IDEMPOTENCY_TABLE_NAME,
    SQLITE_TABLE_NAME,
    SQLITE_USAGE_TABLE_NAME,
    BillingWindowGranularity,
    MeterDimension,
    PlanTier,
    StripeSyncStatus,
    SubscriptionStatus,
)
from .stripe_usage_metering_self_serve_billing_schema import (
    AuditIntegrityReport,
    AuditTrailEntry,
    EntitlementRecord,
    WindowedUsageBucket,
)


class StripeUnavailableError(RuntimeError):
    """Raised when the upstream Stripe API cannot be reached."""


class StripeSyncReceipt(BaseModel):
    """Receipt returned after syncing a metered usage record to Stripe."""

    model_config = ConfigDict(frozen=True)

    usage_record_id: str
    subscription_item_id: str
    quantity: float
    synced_at: str


class StripeSubscriptionReceipt(BaseModel):
    """Receipt returned after creating or updating a Stripe subscription."""

    model_config = ConfigDict(frozen=True)

    customer_id: str
    subscription_id: str
    price_id: str
    invoice_id: str
    status: SubscriptionStatus


def canonical_json(payload: dict[str, Any]) -> str:
    """Serialize a dictionary deterministically for SHA-256 hashing."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def compute_sha256_hex(raw: str) -> str:
    """Compute SHA-256 hex digest for UTF-8 text."""
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def compute_audit_entry_hash(
    *,
    previous_hash: str,
    event_id: str,
    tenant_id: str,
    actor: str,
    action: str,
    payload_hash: str,
    created_at: str,
) -> str:
    """Compute deterministic SHA-256 chain hash for an audit trail entry."""
    material = f"{previous_hash}|{event_id}|{tenant_id}|{actor}|{action}|{payload_hash}|{created_at}"
    return compute_sha256_hex(material)


class InMemoryStripeBillingAdapter:
    """Deterministic Stripe API adapter with toggleable outage mode for fallback testing."""

    def __init__(self, *, available: bool = True) -> None:
        self._lock = threading.RLock()
        self._available = available
        self._customers: dict[str, str] = {}
        self._subscriptions: dict[str, dict[str, Any]] = {}
        self._usage_records: list[dict[str, Any]] = []

    @property
    def available(self) -> bool:
        """Return whether the Stripe adapter is currently reachable."""
        with self._lock:
            return self._available

    def set_available(self, available: bool) -> None:
        """Toggle Stripe API availability to exercise degraded fallback behavior."""
        with self._lock:
            self._available = available

    def health_check(self) -> bool:
        """Return True if Stripe API is reachable."""
        return self.available

    def list_synced_usage_records(self) -> list[dict[str, Any]]:
        """Return a shallow copy of usage records synced to Stripe."""
        with self._lock:
            return list(self._usage_records)

    def sync_usage_record(
        self,
        *,
        tenant_id: str,
        subscription_item_id: str,
        dimension: MeterDimension,
        quantity: float,
        window_start: str,
        idempotency_key: str | None = None,
    ) -> StripeSyncReceipt:
        """Sync a windowed usage increment to Stripe's metered billing API."""
        with self._lock:
            if not self._available:
                raise StripeUnavailableError("Stripe billing API is currently unavailable.")

            synced_at = datetime.now(UTC).isoformat()
            usage_record_id = f"mbur_{uuid4().hex[:16]}"
            self._usage_records.append(
                {
                    "usage_record_id": usage_record_id,
                    "tenant_id": tenant_id,
                    "subscription_item_id": subscription_item_id,
                    "dimension": dimension.value,
                    "quantity": quantity,
                    "window_start": window_start,
                    "idempotency_key": idempotency_key,
                    "synced_at": synced_at,
                }
            )
            return StripeSyncReceipt(
                usage_record_id=usage_record_id,
                subscription_item_id=subscription_item_id,
                quantity=quantity,
                synced_at=synced_at,
            )

    def upsert_subscription(
        self,
        *,
        tenant_id: str,
        target_tier: PlanTier,
        price_id: str,
        customer_id: str | None = None,
        prorate: bool = True,
        idempotency_key: str | None = None,
    ) -> StripeSubscriptionReceipt:
        """Create or update a tenant's Stripe subscription and generate an invoice."""
        with self._lock:
            if not self._available:
                raise StripeUnavailableError("Stripe subscription API is currently unavailable.")

            resolved_customer = customer_id or self._customers.get(tenant_id) or f"cus_{uuid4().hex[:14]}"
            self._customers[tenant_id] = resolved_customer

            existing = self._subscriptions.get(tenant_id)
            subscription_id = str(existing["subscription_id"]) if existing is not None else f"sub_{uuid4().hex[:14]}"
            invoice_id = f"in_{uuid4().hex[:14]}"
            self._subscriptions[tenant_id] = {
                "customer_id": resolved_customer,
                "subscription_id": subscription_id,
                "tier": target_tier.value,
                "price_id": price_id,
                "invoice_id": invoice_id,
                "prorate": prorate,
                "idempotency_key": idempotency_key,
            }
            return StripeSubscriptionReceipt(
                customer_id=resolved_customer,
                subscription_id=subscription_id,
                price_id=price_id,
                invoice_id=invoice_id,
                status=SubscriptionStatus.ACTIVE,
            )


class SQLiteFallbackStateStore:
    """Thread-safe SQLite state store for entitlements, usage windows, audit trail, and idempotency."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._lock = threading.RLock()
        self._db_path = str(db_path)
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._initialize_schema()

    @property
    def connection(self) -> sqlite3.Connection:
        """Expose underlying SQLite connection for diagnostics and integrity testing."""
        return self._conn

    def _initialize_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {SQLITE_TABLE_NAME} (
                    tenant_id TEXT PRIMARY KEY,
                    entitlement_id TEXT NOT NULL,
                    plan_tier TEXT NOT NULL,
                    subscription_status TEXT NOT NULL,
                    stripe_customer_id TEXT NOT NULL,
                    stripe_subscription_id TEXT NOT NULL,
                    stripe_price_id TEXT NOT NULL,
                    monthly_price_cents INTEGER NOT NULL,
                    quotas_json TEXT NOT NULL,
                    features_json TEXT NOT NULL,
                    degraded_mode INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL,
                    version INTEGER NOT NULL DEFAULT 1
                )
                """
            )
            cur.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {SQLITE_USAGE_TABLE_NAME} (
                    bucket_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    dimension TEXT NOT NULL,
                    window_granularity TEXT NOT NULL,
                    window_start TEXT NOT NULL,
                    window_end TEXT NOT NULL,
                    total_quantity REAL NOT NULL,
                    record_count INTEGER NOT NULL,
                    stripe_sync_status TEXT NOT NULL,
                    stripe_usage_record_id TEXT,
                    updated_at TEXT NOT NULL
                )
                """
            )
            cur.execute(
                f"""
                CREATE INDEX IF NOT EXISTS idx_r07_f20_usage_tenant_dim
                ON {SQLITE_USAGE_TABLE_NAME} (tenant_id, dimension, window_granularity)
                """
            )
            cur.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {SQLITE_AUDIT_TABLE_NAME} (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    payload_hash TEXT NOT NULL,
                    previous_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            cur.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {SQLITE_IDEMPOTENCY_TABLE_NAME} (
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

    def save_entitlement(self, record: EntitlementRecord) -> EntitlementRecord:
        """Persist or update a tenant's entitlement record in SQLite."""
        with self._lock:
            self._conn.execute(
                f"""
                INSERT INTO {SQLITE_TABLE_NAME} (
                    tenant_id,
                    entitlement_id,
                    plan_tier,
                    subscription_status,
                    stripe_customer_id,
                    stripe_subscription_id,
                    stripe_price_id,
                    monthly_price_cents,
                    quotas_json,
                    features_json,
                    degraded_mode,
                    updated_at,
                    version
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(tenant_id) DO UPDATE SET
                    entitlement_id = excluded.entitlement_id,
                    plan_tier = excluded.plan_tier,
                    subscription_status = excluded.subscription_status,
                    stripe_customer_id = excluded.stripe_customer_id,
                    stripe_subscription_id = excluded.stripe_subscription_id,
                    stripe_price_id = excluded.stripe_price_id,
                    monthly_price_cents = excluded.monthly_price_cents,
                    quotas_json = excluded.quotas_json,
                    features_json = excluded.features_json,
                    degraded_mode = excluded.degraded_mode,
                    updated_at = excluded.updated_at,
                    version = excluded.version
                """,
                (
                    record.tenant_id,
                    record.entitlement_id,
                    record.plan_tier.value,
                    record.subscription_status.value,
                    record.stripe_customer_id,
                    record.stripe_subscription_id,
                    record.stripe_price_id,
                    record.monthly_price_cents,
                    json.dumps(record.quotas, sort_keys=True),
                    json.dumps(record.features, sort_keys=True),
                    1 if record.degraded_mode else 0,
                    record.updated_at,
                    record.version,
                ),
            )
            self._conn.commit()
            return record

    def get_entitlement(self, tenant_id: str) -> EntitlementRecord | None:
        """Load a tenant's entitlement record from SQLite."""
        with self._lock:
            row = self._conn.execute(
                f"SELECT * FROM {SQLITE_TABLE_NAME} WHERE tenant_id = ?",
                (tenant_id,),
            ).fetchone()
            if row is None:
                return None
            return EntitlementRecord.model_validate(
                {
                    "entitlement_id": row["entitlement_id"],
                    "tenant_id": row["tenant_id"],
                    "plan_tier": row["plan_tier"],
                    "subscription_status": row["subscription_status"],
                    "stripe_customer_id": row["stripe_customer_id"],
                    "stripe_subscription_id": row["stripe_subscription_id"],
                    "stripe_price_id": row["stripe_price_id"],
                    "monthly_price_cents": row["monthly_price_cents"],
                    "quotas": json.loads(row["quotas_json"]),
                    "features": json.loads(row["features_json"]),
                    "degraded_mode": bool(row["degraded_mode"]),
                    "updated_at": row["updated_at"],
                    "version": row["version"],
                }
            )

    def upsert_usage_bucket(self, bucket: WindowedUsageBucket) -> WindowedUsageBucket:
        """Insert or update an aggregated usage window bucket."""
        with self._lock:
            self._conn.execute(
                f"""
                INSERT INTO {SQLITE_USAGE_TABLE_NAME} (
                    bucket_id,
                    tenant_id,
                    dimension,
                    window_granularity,
                    window_start,
                    window_end,
                    total_quantity,
                    record_count,
                    stripe_sync_status,
                    stripe_usage_record_id,
                    updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(bucket_id) DO UPDATE SET
                    total_quantity = excluded.total_quantity,
                    record_count = excluded.record_count,
                    stripe_sync_status = excluded.stripe_sync_status,
                    stripe_usage_record_id = excluded.stripe_usage_record_id,
                    updated_at = excluded.updated_at
                """,
                (
                    bucket.bucket_id,
                    bucket.tenant_id,
                    bucket.dimension.value,
                    bucket.window_granularity.value,
                    bucket.window_start,
                    bucket.window_end,
                    bucket.total_quantity,
                    bucket.record_count,
                    bucket.stripe_sync_status.value,
                    bucket.stripe_usage_record_id,
                    bucket.updated_at,
                ),
            )
            self._conn.commit()
            return bucket

    def get_usage_bucket(self, bucket_id: str) -> WindowedUsageBucket | None:
        """Fetch a single usage bucket by ID."""
        with self._lock:
            row = self._conn.execute(
                f"SELECT * FROM {SQLITE_USAGE_TABLE_NAME} WHERE bucket_id = ?",
                (bucket_id,),
            ).fetchone()
            if row is None:
                return None
            return self._row_to_usage_bucket(row)

    def list_usage_buckets(
        self,
        tenant_id: str,
        *,
        dimension: MeterDimension | None = None,
        window_granularity: BillingWindowGranularity | None = None,
        sync_status: StripeSyncStatus | None = None,
    ) -> list[WindowedUsageBucket]:
        """List usage buckets for a tenant with optional filters."""
        clauses = ["tenant_id = ?"]
        params: list[Any] = [tenant_id]
        if dimension is not None:
            clauses.append("dimension = ?")
            params.append(dimension.value)
        if window_granularity is not None:
            clauses.append("window_granularity = ?")
            params.append(window_granularity.value)
        if sync_status is not None:
            clauses.append("stripe_sync_status = ?")
            params.append(sync_status.value)

        where_sql = " AND ".join(clauses)
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT * FROM {SQLITE_USAGE_TABLE_NAME}
                WHERE {where_sql}
                ORDER BY window_start ASC, bucket_id ASC
                """,
                tuple(params),
            ).fetchall()
            return [self._row_to_usage_bucket(row) for row in rows]

    def count_pending_sync_buckets(self, tenant_id: str | None = None) -> int:
        """Count usage buckets queued for Stripe fallback replay."""
        with self._lock:
            if tenant_id is None:
                row = self._conn.execute(
                    f"SELECT COUNT(*) AS cnt FROM {SQLITE_USAGE_TABLE_NAME} WHERE stripe_sync_status = ?",
                    (StripeSyncStatus.PENDING_FALLBACK.value,),
                ).fetchone()
            else:
                row = self._conn.execute(
                    f"""
                    SELECT COUNT(*) AS cnt FROM {SQLITE_USAGE_TABLE_NAME}
                    WHERE tenant_id = ? AND stripe_sync_status = ?
                    """,
                    (tenant_id, StripeSyncStatus.PENDING_FALLBACK.value),
                ).fetchone()
            return int(row["cnt"]) if row is not None else 0

    def append_audit_entry(
        self,
        *,
        event_id: str,
        tenant_id: str,
        actor: str,
        action: str,
        payload: dict[str, Any],
        created_at: str,
    ) -> AuditTrailEntry:
        """Append a SHA-256 hash-chained audit entry scoped to a tenant."""
        with self._lock:
            prev_row = self._conn.execute(
                f"""
                SELECT entry_hash FROM {SQLITE_AUDIT_TABLE_NAME}
                WHERE tenant_id = ?
                ORDER BY sequence DESC
                LIMIT 1
                """,
                (tenant_id,),
            ).fetchone()
            previous_hash = str(prev_row["entry_hash"]) if prev_row is not None else AUDIT_GENESIS_HASH
            payload_hash = compute_sha256_hex(canonical_json(payload))
            entry_hash = compute_audit_entry_hash(
                previous_hash=previous_hash,
                event_id=event_id,
                tenant_id=tenant_id,
                actor=actor,
                action=action,
                payload_hash=payload_hash,
                created_at=created_at,
            )
            cur = self._conn.execute(
                f"""
                INSERT INTO {SQLITE_AUDIT_TABLE_NAME} (
                    event_id,
                    tenant_id,
                    actor,
                    action,
                    payload_hash,
                    previous_hash,
                    entry_hash,
                    created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    tenant_id,
                    actor,
                    action,
                    payload_hash,
                    previous_hash,
                    entry_hash,
                    created_at,
                ),
            )
            self._conn.commit()
            sequence = int(cur.lastrowid or 0)
            return AuditTrailEntry(
                sequence=sequence,
                event_id=event_id,
                tenant_id=tenant_id,
                actor=actor,
                action=action,
                payload_hash=payload_hash,
                previous_hash=previous_hash,
                entry_hash=entry_hash,
                created_at=created_at,
            )

    def list_audit_entries(self, tenant_id: str | None = None) -> list[AuditTrailEntry]:
        """List audit trail entries in sequence order."""
        with self._lock:
            if tenant_id is None:
                rows = self._conn.execute(f"SELECT * FROM {SQLITE_AUDIT_TABLE_NAME} ORDER BY sequence ASC").fetchall()
            else:
                rows = self._conn.execute(
                    f"""
                    SELECT * FROM {SQLITE_AUDIT_TABLE_NAME}
                    WHERE tenant_id = ?
                    ORDER BY sequence ASC
                    """,
                    (tenant_id,),
                ).fetchall()
            return [self._row_to_audit_entry(row) for row in rows]

    def verify_audit_chain(self, tenant_id: str | None = None) -> AuditIntegrityReport:
        """Verify SHA-256 hash-chain continuity and tamper evidence for audit entries."""
        entries = self.list_audit_entries(tenant_id=tenant_id)
        expected_prev_by_tenant: dict[str, str] = {}
        head_hash = AUDIT_GENESIS_HASH
        checked = 0

        for entry in entries:
            checked += 1
            expected_prev = expected_prev_by_tenant.get(entry.tenant_id, AUDIT_GENESIS_HASH)
            if entry.previous_hash != expected_prev:
                return AuditIntegrityReport(
                    tenant_id=tenant_id,
                    valid=False,
                    checked_entries=checked,
                    broken_at_sequence=entry.sequence,
                    error_detail="Previous hash link mismatch detected.",
                    head_hash=head_hash,
                    verified_at=datetime.now(UTC).isoformat(),
                )
            recomputed = compute_audit_entry_hash(
                previous_hash=entry.previous_hash,
                event_id=entry.event_id,
                tenant_id=entry.tenant_id,
                actor=entry.actor,
                action=entry.action,
                payload_hash=entry.payload_hash,
                created_at=entry.created_at,
            )
            if entry.entry_hash != recomputed:
                return AuditIntegrityReport(
                    tenant_id=tenant_id,
                    valid=False,
                    checked_entries=checked,
                    broken_at_sequence=entry.sequence,
                    error_detail="Entry hash tamper mismatch detected.",
                    head_hash=head_hash,
                    verified_at=datetime.now(UTC).isoformat(),
                )
            expected_prev_by_tenant[entry.tenant_id] = entry.entry_hash
            head_hash = entry.entry_hash

        return AuditIntegrityReport(
            tenant_id=tenant_id,
            valid=True,
            checked_entries=checked,
            broken_at_sequence=None,
            error_detail=None,
            head_hash=head_hash,
            verified_at=datetime.now(UTC).isoformat(),
        )

    def get_idempotency_record(
        self,
        tenant_id: str,
        idempotency_key: str,
    ) -> tuple[str, dict[str, Any]] | None:
        """Fetch stored request hash and response payload for an idempotency key."""
        with self._lock:
            row = self._conn.execute(
                f"""
                SELECT request_hash, response_json FROM {SQLITE_IDEMPOTENCY_TABLE_NAME}
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
            if row is None:
                return None
            return str(row["request_hash"]), json.loads(row["response_json"])

    def save_idempotency_record(
        self,
        tenant_id: str,
        idempotency_key: str,
        request_hash: str,
        response_payload: dict[str, Any],
        created_at: str,
    ) -> None:
        """Persist an idempotency key record in SQLite."""
        with self._lock:
            self._conn.execute(
                f"""
                INSERT OR REPLACE INTO {SQLITE_IDEMPOTENCY_TABLE_NAME} (
                    tenant_id,
                    idempotency_key,
                    request_hash,
                    response_json,
                    created_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    tenant_id,
                    idempotency_key,
                    request_hash,
                    json.dumps(response_payload, sort_keys=True),
                    created_at,
                ),
            )
            self._conn.commit()

    def close(self) -> None:
        """Close the underlying SQLite database connection."""
        with self._lock:
            self._conn.close()

    @staticmethod
    def _row_to_usage_bucket(row: sqlite3.Row) -> WindowedUsageBucket:
        return WindowedUsageBucket.model_validate(
            {
                "bucket_id": row["bucket_id"],
                "tenant_id": row["tenant_id"],
                "dimension": row["dimension"],
                "window_granularity": row["window_granularity"],
                "window_start": row["window_start"],
                "window_end": row["window_end"],
                "total_quantity": float(row["total_quantity"]),
                "record_count": int(row["record_count"]),
                "stripe_sync_status": row["stripe_sync_status"],
                "stripe_usage_record_id": row["stripe_usage_record_id"],
                "updated_at": row["updated_at"],
            }
        )

    @staticmethod
    def _row_to_audit_entry(row: sqlite3.Row) -> AuditTrailEntry:
        return AuditTrailEntry.model_validate(
            {
                "sequence": int(row["sequence"]),
                "event_id": row["event_id"],
                "tenant_id": row["tenant_id"],
                "actor": row["actor"],
                "action": row["action"],
                "payload_hash": row["payload_hash"],
                "previous_hash": row["previous_hash"],
                "entry_hash": row["entry_hash"],
                "created_at": row["created_at"],
            }
        )
