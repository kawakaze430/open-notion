from __future__ import annotations

import json
import hashlib
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .contracts import (
    CLOUDEVENT_SOURCE,
    CLOUDEVENT_TYPE,
    CONTRACT_ID,
    CONTRACT_VERSION,
    FEATURE_ID,
    HYBRID_SEARCH_SLA_P95_MS,
)

GENESIS_HASH = "0" * 64


class HybridSearchError(Exception):
    """Base domain exception for the R07-F14 hybrid search adapter."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int = 400,
        error_code: str = "hybrid_search_error",
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.error_code = error_code
        self.details = details or {}


class ValidationDomainError(HybridSearchError):
    """Raised when domain-level input validation fails (HTTP 400)."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(message, status_code=400, error_code="validation_error", details=details)


class TenantIsolationError(HybridSearchError):
    """Raised on cross-tenant access attempts or IDOR violations (HTTP 403)."""

    def __init__(self, message: str = "Cross-tenant access denied", *, details: dict[str, Any] | None = None) -> None:
        super().__init__(message, status_code=403, error_code="tenant_isolation_violation", details=details)


class NotFoundDomainError(HybridSearchError):
    """Raised when a requested checkpoint or resource does not exist (HTTP 404)."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(message, status_code=404, error_code="not_found", details=details)


class ConflictDomainError(HybridSearchError):
    """Raised when a state conflict occurs (HTTP 409)."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str = "conflict",
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message, status_code=409, error_code=error_code, details=details)


class IdempotencyConflictError(ConflictDomainError):
    """Raised when an Idempotency-Key is reused with a different request payload (HTTP 409)."""

    def __init__(self, idempotency_key: str) -> None:
        super().__init__(
            f"Idempotency-Key {idempotency_key!r} was already used with a different payload",
            error_code="idempotency_conflict",
            details={"idempotency_key": idempotency_key},
        )


class IntegrityVerificationError(ConflictDomainError):
    """Raised when audit hash chain verification detects tampering (HTTP 409)."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(message, error_code="integrity_verification_failed", details=details)


class BackendUnavailableError(HybridSearchError):
    """Raised when the search backend is unavailable and no fallback can serve the request (HTTP 503)."""

    def __init__(self, message: str = "Hybrid search backend unavailable") -> None:
        super().__init__(message, status_code=503, error_code="backend_unavailable")


def canonical_json(payload: Any) -> str:
    """Serialize any JSON-compatible value into deterministic canonical JSON."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str)


def sha256_hex(data: str | bytes) -> str:
    """Return lowercase hexadecimal SHA-256 digest."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def compute_payload_hash(payload: Any) -> str:
    """Compute SHA-256 digest of a payload's canonical JSON representation."""
    return sha256_hex(canonical_json(payload))


def compute_audit_chain_hash(
    *,
    previous_hash: str,
    sequence: int,
    record_id: str,
    tenant_id: str,
    action: str,
    actor: str,
    payload_hash: str,
    timestamp: str,
) -> str:
    """Compute tamper-evident SHA-256 chain link hash for an audit trail entry."""
    material = canonical_json(
        {
            "action": action,
            "actor": actor,
            "payload_hash": payload_hash,
            "previous_hash": previous_hash,
            "record_id": record_id,
            "sequence": sequence,
            "tenant_id": tenant_id,
            "timestamp": timestamp,
        }
    )
    return sha256_hex(material)


class SearchMode(StrEnum):
    """Execution mode for hybrid lexical-vector search."""

    HYBRID = "hybrid"
    LEXICAL = "lexical"
    VECTOR = "vector"
    DEGRADED_LEXICAL = "degraded_lexical"


class CheckpointStatus(StrEnum):
    """Lifecycle status for incremental search sync checkpoints."""

    ACTIVE = "active"
    SYNCING = "syncing"
    DEGRADED = "degraded"
    FAILED = "failed"


class ActionType(StrEnum):
    """Supported POST operations on the thin adapter endpoint."""

    INDEX_DOCUMENT = "index_document"
    HYBRID_SEARCH = "hybrid_search"
    SYNC_CHECKPOINT = "sync_checkpoint"


class DocumentUpsertRequest(BaseModel):
    """Request payload to index or update a tenant-scoped document."""

    model_config = ConfigDict(extra="forbid")

    document_id: str = Field(..., min_length=1, max_length=256)
    title: str = Field(..., min_length=1, max_length=512)
    body: str = Field(..., min_length=1)
    embedding: list[float] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
    tags: list[str] = Field(default_factory=list)

    @field_validator("document_id", "title", "body")
    @classmethod
    def _strip_non_empty(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("Field must not be blank")
        return stripped


class IndexedDocument(BaseModel):
    """Persisted document with int8-quantized embedding vector."""

    model_config = ConfigDict(extra="ignore")

    document_id: str
    tenant_id: str
    title: str
    body: str
    embedding_int8: list[int] = Field(default_factory=list)
    embedding_scale: float = 1.0
    metadata: dict[str, Any] = Field(default_factory=dict)
    tags: list[str] = Field(default_factory=list)
    updated_at: str


class HybridSearchQuery(BaseModel):
    """Query payload for BM25 + int8-quantized ANN + RRF hybrid search."""

    model_config = ConfigDict(extra="forbid")

    query: str = Field(..., min_length=1, max_length=1024)
    query_embedding: list[float] | None = None
    top_k: int = Field(default=10, ge=1, le=100)
    rrf_k: int = Field(default=60, ge=1, le=1000)
    lexical_weight: float = Field(default=0.5, ge=0.0, le=1.0)
    vector_weight: float = Field(default=0.5, ge=0.0, le=1.0)
    metadata_filters: dict[str, Any] = Field(default_factory=dict)
    mode: SearchMode = SearchMode.HYBRID


class SearchHit(BaseModel):
    """Single ranked document hit returned by the hybrid search engine."""

    document_id: str
    tenant_id: str
    title: str
    snippet: str
    bm25_score: float
    bm25_rank: int | None = None
    vector_score: float
    vector_rank: int | None = None
    rrf_score: float
    metadata: dict[str, Any] = Field(default_factory=dict)


class HybridSearchResponse(BaseModel):
    """Structured response for a hybrid lexical-vector search query."""

    query: str
    tenant_id: str
    mode_used: SearchMode
    degraded_mode: bool
    latency_ms: float
    sla_target_ms: float = HYBRID_SEARCH_SLA_P95_MS
    sla_met: bool
    total_candidates: int
    hits: list[SearchHit] = Field(default_factory=list)


class SyncCheckpointRequest(BaseModel):
    """Request payload to create or advance an incremental sync checkpoint."""

    model_config = ConfigDict(extra="forbid")

    record_id: str | None = Field(default=None, min_length=1, max_length=128)
    index_name: str = Field(default="open_notion_hybrid_v1", min_length=1, max_length=128)
    watermark: str = Field(..., min_length=1, max_length=256)
    cursor: str = Field(..., min_length=1, max_length=256)
    documents_synced: int = Field(default=0, ge=0)
    status: CheckpointStatus = CheckpointStatus.ACTIVE
    metadata: dict[str, Any] = Field(default_factory=dict)


class SyncCheckpointRecord(BaseModel):
    """Persisted checkpoint stored in open_notion_search_sync_checkpoints_f14."""

    model_config = ConfigDict(extra="ignore")

    record_id: str
    tenant_id: str
    index_name: str
    watermark: str
    cursor: str
    documents_synced: int
    status: CheckpointStatus
    degraded_mode: bool = False
    metadata: dict[str, Any] = Field(default_factory=dict)
    created_at: str
    updated_at: str
    audit_hash: str


class AdapterOperationRequest(BaseModel):
    """Unified thin-adapter POST payload for indexing, searching, or checkpointing."""

    model_config = ConfigDict(extra="forbid")

    action: ActionType
    contract_version: str = CONTRACT_VERSION
    document: DocumentUpsertRequest | None = None
    search: HybridSearchQuery | None = None
    checkpoint: SyncCheckpointRequest | None = None


class AuditEntry(BaseModel):
    """Single entry in the SHA-256 hash-chained audit trail."""

    entry_id: str
    sequence: int
    record_id: str
    tenant_id: str
    action: str
    actor: str
    payload_hash: str
    previous_hash: str
    entry_hash: str
    timestamp: str


class AuditVerificationResult(BaseModel):
    """Result of verifying a record's SHA-256 audit hash chain."""

    record_id: str
    tenant_id: str
    valid: bool
    entries_checked: int
    head_hash: str | None = None
    tampered_entry_id: str | None = None
    reason: str | None = None


class CloudEventEnvelope(BaseModel):
    """CloudEvents 1.0 envelope for R07-F14 adapter telemetry and SSE streams."""

    specversion: str = "1.0"
    id: str
    source: str = CLOUDEVENT_SOURCE
    type: str = CLOUDEVENT_TYPE
    subject: str
    time: str
    datacontenttype: str = "application/json"
    data: dict[str, Any] = Field(default_factory=dict)


class OTelMetricsSnapshot(BaseModel):
    """OpenTelemetry-compatible runtime metrics snapshot."""

    feature_id: str = FEATURE_ID
    contract_id: str = CONTRACT_ID
    total_searches: int = 0
    total_indexed_documents: int = 0
    total_checkpoints: int = 0
    degraded_fallback_count: int = 0
    idempotency_replays: int = 0
    latency_p50_ms: float = 0.0
    latency_p95_ms: float = 0.0
    latency_max_ms: float = 0.0
    sla_target_ms: float = HYBRID_SEARCH_SLA_P95_MS
    sla_breach_count: int = 0


class HealthCheckResponse(BaseModel):
    """Health and readiness response for the R07-F14 endpoint."""

    status: str
    feature_id: str = FEATURE_ID
    contract_id: str = CONTRACT_ID
    contract_version: str = CONTRACT_VERSION
    backend_available: bool
    degraded_mode: bool
    sqlite_ok: bool
    metrics: OTelMetricsSnapshot
