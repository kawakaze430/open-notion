from __future__ import annotations

import json
import hashlib
from datetime import UTC, date, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .contracts import CLOUDEVENT_TYPE, ENDPOINT_PATH, REFERENCE_ROW_COUNT, TARGET_P95_READ_MS


class HashAlgorithm(StrEnum):
    """Deterministic tenant hash algorithms supported for Postgres hash partitioning."""

    CRC32 = "crc32"
    SHA256 = "sha256"


class TimeGranularity(StrEnum):
    """Time-range sub-partition granularity."""

    MONTHLY = "monthly"
    DAILY = "daily"


class IndexStrategy(StrEnum):
    """Indexing strategy evaluated by the <90ms P95 read SLA estimator."""

    BTREE = "btree"
    BTREE_COVERING = "btree_covering"
    BRIN = "brin"


class BackupMode(StrEnum):
    """Object-store backup & PITR snapshot strategy."""

    PITR_CONTINUOUS = "pitr_continuous"
    S3_SNAPSHOT = "s3_snapshot"
    HYBRID_PITR_S3 = "hybrid_pitr_s3"


class StorageBackend(StrEnum):
    """Active persistence backend mode."""

    POSTGRES_S3 = "postgres_s3"
    SQLITE_LOCAL_FALLBACK = "sqlite_local_fallback"


class PartitionRecordStatus(StrEnum):
    """Lifecycle status of a partition & backup catalog entry."""

    PLANNED = "planned"
    APPLIED = "applied"
    VERIFIED = "verified"
    DEGRADED = "degraded"


class DomainError(Exception):
    """Base domain error for R07-F17."""


class RecordNotFoundError(DomainError):
    """Raised when a partition catalog record does not exist (HTTP 404)."""


class IdempotencyConflictError(DomainError):
    """Raised when an Idempotency-Key is reused with a different payload (HTTP 409)."""


class ReadSLAViolationError(DomainError):
    """Raised when estimated P95 indexed read latency exceeds the <90ms SLA gate (HTTP 422)."""


class IntegrityVerificationError(DomainError):
    """Raised when audit chain or backup checksum verification fails."""


def canonical_json(payload: Any) -> str:
    """Serialize any JSON-compatible value into deterministic canonical JSON."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def sha256_hex(data: str | bytes) -> str:
    """Compute a lowercase hexadecimal SHA-256 digest."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


class QueryPruningSpec(BaseModel):
    """Optional query predicate used to evaluate partition pruning effectiveness."""

    model_config = ConfigDict(extra="forbid")

    query_tenant_id: str | None = Field(default=None, min_length=1, max_length=128)
    query_start: date | None = None
    query_end: date | None = None

    @model_validator(mode="after")
    def _validate_range(self) -> QueryPruningSpec:
        if self.query_start and self.query_end and self.query_end < self.query_start:
            msg = "query_end must be greater than or equal to query_start"
            raise ValueError(msg)
        return self


class PartitionBackupRequest(BaseModel):
    """Input payload for planning, applying, and backing up a partitioned Postgres table."""

    model_config = ConfigDict(extra="forbid")

    table_name: str = Field(..., min_length=1, max_length=63, pattern=r"^[a-z][a-z0-9_]{0,62}$")
    tenant_id: str | None = Field(default=None, min_length=1, max_length=128)
    hash_algorithm: HashAlgorithm = HashAlgorithm.SHA256
    hash_bucket_count: int = Field(default=32, ge=1, le=256)
    time_granularity: TimeGranularity = TimeGranularity.MONTHLY
    window_start: date
    window_end: date
    total_rows: int = Field(default=REFERENCE_ROW_COUNT, ge=1, le=10_000_000_000)
    index_strategy: IndexStrategy = IndexStrategy.BTREE_COVERING
    cache_hit_ratio: float = Field(default=0.95, ge=0.0, le=1.0)
    backup_mode: BackupMode = BackupMode.HYBRID_PITR_S3
    s3_bucket: str = Field(default="strataiq-r07-backups", min_length=3, max_length=63)
    s3_prefix: str = Field(default="open_notion/pg_snapshots", min_length=1, max_length=128)
    pitr_retention_days: int = Field(default=35, ge=1, le=3650)
    enforce_read_sla: bool = Field(default=True)
    pruning_query: QueryPruningSpec | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("s3_bucket")
    @classmethod
    def _validate_bucket(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if ".." in cleaned or "/" in cleaned or " " in cleaned:
            msg = "s3_bucket must be a valid bucket name without slashes or spaces"
            raise ValueError(msg)
        return cleaned

    @model_validator(mode="after")
    def _validate_dates(self) -> PartitionBackupRequest:
        if self.window_end < self.window_start:
            msg = "window_end must be on or after window_start"
            raise ValueError(msg)
        return self


class PartitionBackupUpdateRequest(BaseModel):
    """Partial update payload for adjusting retention, pruning query, or triggering a fresh backup."""

    model_config = ConfigDict(extra="forbid")

    pitr_retention_days: int | None = Field(default=None, ge=1, le=3650)
    cache_hit_ratio: float | None = Field(default=None, ge=0.0, le=1.0)
    index_strategy: IndexStrategy | None = None
    enforce_read_sla: bool | None = None
    pruning_query: QueryPruningSpec | None = None
    trigger_backup_refresh: bool = False
    metadata: dict[str, Any] | None = None


class PartitionSlice(BaseModel):
    """Single deterministic (hash_bucket, time_range) Postgres leaf partition."""

    model_config = ConfigDict(extra="forbid")

    partition_name: str
    hash_bucket: int
    range_start: date
    range_end: date
    ddl_sql: str
    pruned: bool = False


class PruningSummary(BaseModel):
    """Summary of partition pruning effectiveness for a query predicate."""

    model_config = ConfigDict(extra="forbid")

    total_partitions: int
    scanned_partition_count: int
    pruned_partition_count: int
    pruning_ratio: float
    target_hash_bucket: int | None = None
    scanned_partitions: list[str] = Field(default_factory=list)


class ReadSLAAssessment(BaseModel):
    """Estimated indexed read latency model targeting <90ms P95 at 50M rows."""

    model_config = ConfigDict(extra="forbid")

    target_p95_read_ms: float = TARGET_P95_READ_MS
    reference_row_count: int = REFERENCE_ROW_COUNT
    evaluated_row_count: int
    rows_per_partition: int
    scanned_partition_count: int
    index_strategy: IndexStrategy
    cache_hit_ratio: float
    estimated_p95_read_ms: float
    sla_compliant: bool
    recommendation: str


class BackupSnapshotManifest(BaseModel):
    """PITR + S3 object-store snapshot backup metadata and checksum proof."""

    model_config = ConfigDict(extra="forbid")

    snapshot_id: str
    backup_mode: BackupMode
    s3_uri: str
    wal_lsn_start: str
    wal_lsn_end: str
    pitr_earliest_utc: str
    pitr_target_utc: str
    retention_days: int
    estimated_size_bytes: int
    checksum_sha256: str
    restore_verified: bool
    estimated_rto_seconds: int
    rpo_seconds: int
    stored_in_fallback: bool = False


class AuditEntry(BaseModel):
    """Tamper-evident SHA-256 hash-chained audit trail record."""

    model_config = ConfigDict(extra="forbid")

    sequence: int
    record_id: str
    tenant_id: str
    actor_id: str
    event_type: str
    timestamp: str
    payload_hash: str
    prev_hash: str
    entry_hash: str


class VerificationReport(BaseModel):
    """Result of verifying audit chain integrity, backup checksum, and PITR restorability."""

    model_config = ConfigDict(extra="forbid")

    record_id: str
    tenant_id: str
    verified_at: str
    valid: bool
    audit_chain_valid: bool
    backup_checksum_valid: bool
    pitr_restorable: bool
    checked_entries: int
    tampered_indices: list[int] = Field(default_factory=list)
    expected_checksum_sha256: str
    observed_checksum_sha256: str | None = None
    details: list[str] = Field(default_factory=list)


class PartitionCatalogRecord(BaseModel):
    """Primary persisted entity stored in open_notion_storage_partition_catalog_f17."""

    model_config = ConfigDict(extra="forbid")

    record_id: str
    tenant_id: str
    table_name: str
    status: PartitionRecordStatus
    hash_algorithm: HashAlgorithm
    hash_bucket_count: int
    tenant_hash_bucket: int
    time_granularity: TimeGranularity
    window_start: date
    window_end: date
    total_rows: int
    index_strategy: IndexStrategy
    cache_hit_ratio: float
    parent_ddl_sql: str
    index_ddl_sql: list[str]
    partitions: list[PartitionSlice]
    pruning_summary: PruningSummary
    read_sla: ReadSLAAssessment
    backup_manifest: BackupSnapshotManifest
    storage_backend: StorageBackend
    degraded_mode: bool = False
    fallback_reason: str | None = None
    idempotency_key: str | None = None
    idempotent_replay: bool = False
    audit_head_hash: str
    created_at: str
    updated_at: str
    metadata: dict[str, Any] = Field(default_factory=dict)


class CloudEventEnvelope(BaseModel):
    """CloudEvents 1.0 envelope for R07-F17 emissions and SSE streaming."""

    model_config = ConfigDict(extra="forbid")

    specversion: str = "1.0"
    id: str
    source: str = ENDPOINT_PATH
    type: str = CLOUDEVENT_TYPE
    subject: str
    time: str = Field(default_factory=lambda: datetime.now(tz=UTC).isoformat())
    datacontenttype: str = "application/json"
    data: dict[str, Any]


class HealthResponse(BaseModel):
    """Health and OTel-compatible metrics snapshot for /healthz/."""

    model_config = ConfigDict(extra="forbid")

    status: str
    feature_id: str
    contract_version: str
    storage_backend: StorageBackend
    degraded_mode: bool
    fallback_reason: str | None = None
    metrics: dict[str, Any]
