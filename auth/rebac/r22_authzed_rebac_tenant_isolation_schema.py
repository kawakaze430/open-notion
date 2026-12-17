"""Pydantic v2 schemas, canonical JSON + SHA-256 helpers, and domain exceptions for R07-F09."""

from __future__ import annotations

import json
import uuid
import hashlib
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from .contracts import CLOUDEVENT_SOURCE, CLOUDEVENT_TYPE, CONTRACT_VERSION, TARGET_AVAILABILITY_SLA


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp string."""
    return datetime.now(tz=UTC).isoformat().replace("+00:00", "Z")


def canonical_json(data: Any) -> str:
    """Serialize any JSON-compatible value into deterministic canonical JSON."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str)


def sha256_canonical(data: Any) -> str:
    """Compute hex SHA-256 digest of the canonical JSON representation of data."""
    return hashlib.sha256(canonical_json(data).encode("utf-8")).hexdigest()


def compute_chained_hash(prev_hash: str, payload: dict[str, Any]) -> str:
    """Compute a tamper-evident SHA-256 hash chaining prev_hash with payload."""
    return sha256_canonical({"prev_hash": prev_hash, "payload": payload})


GENESIS_HASH: str = "0" * 64


class DomainError(Exception):
    """Base domain exception with structured HTTP mapping metadata."""

    status_code: int = 400
    error_code: str = "DOMAIN_ERROR"

    def __init__(self, message: str, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.details: dict[str, Any] = details or {}


class ValidationDomainError(DomainError):
    """Raised when input fails domain validation."""

    status_code: int = 400
    error_code: str = "VALIDATION_ERROR"


class ResourceNotFoundError(DomainError):
    """Raised when a requested incident or entity does not exist."""

    status_code: int = 404
    error_code: str = "NOT_FOUND"


class IdempotencyConflictError(DomainError):
    """Raised when an Idempotency-Key is reused with a different request payload."""

    status_code: int = 409
    error_code: str = "IDEMPOTENCY_CONFLICT"


class RateLimitExceededError(DomainError):
    """Raised when a tenant exhausts its adaptive token bucket."""

    status_code: int = 429
    error_code: str = "RATE_LIMIT_EXCEEDED"

    def __init__(self, message: str, retry_after_seconds: float) -> None:
        super().__init__(message, details={"retry_after_seconds": round(retry_after_seconds, 3)})
        self.retry_after_seconds = retry_after_seconds


class UpstreamRebacError(DomainError):
    """Raised when the upstream Authzed gRPC backend fails or circuit breaker is open."""

    status_code: int = 503
    error_code: str = "AUTHZED_UPSTREAM_UNAVAILABLE"


class CircuitBreakerState(StrEnum):
    """Sliding-window circuit breaker states."""

    CLOSED = "CLOSED"
    OPEN = "OPEN"
    HALF_OPEN = "HALF_OPEN"


class IncidentSeverity(StrEnum):
    """Severity levels for reliability incidents in open_notion_reliability_incidents_f09."""

    INFO = "INFO"
    WARNING = "WARNING"
    CRITICAL = "CRITICAL"


class IncidentStatus(StrEnum):
    """Lifecycle status of a reliability incident record."""

    OPEN = "OPEN"
    MITIGATED = "MITIGATED"
    RESOLVED = "RESOLVED"


class OutboxStatus(StrEnum):
    """Delivery state for transactional outbox entries."""

    PENDING = "PENDING"
    DELIVERED = "DELIVERED"
    FAILED = "FAILED"


class ConsistencyMode(StrEnum):
    """Authzed ZedToken consistency requirement."""

    MINIMIZE_LATENCY = "MINIMIZE_LATENCY"
    AT_LEAST_AS_FRESH = "AT_LEAST_AS_FRESH"
    FULLY_CONSISTENT = "FULLY_CONSISTENT"


class RebacActionType(StrEnum):
    """Supported POST actions on the R07-F09 endpoint."""

    CREATE_INCIDENT = "create_incident"
    WRITE_RELATIONSHIPS = "write_relationships"
    DELETE_RELATIONSHIPS = "delete_relationships"
    CHECK_PERMISSION = "check_permission"
    LOOKUP_RESOURCES = "lookup_resources"
    REPLAY_OUTBOX = "replay_outbox"


class RelationshipTuple(BaseModel):
    """A single Authzed ReBAC relationship tuple scoped to a tenant."""

    model_config = ConfigDict(extra="forbid")

    resource_type: str = Field(min_length=1, max_length=128)
    resource_id: str = Field(min_length=1, max_length=256)
    relation: str = Field(min_length=1, max_length=128)
    subject_type: str = Field(min_length=1, max_length=128)
    subject_id: str = Field(min_length=1, max_length=256)

    def to_transport_dict(self) -> dict[str, str]:
        """Convert to a plain string dictionary for the gRPC transport protocol."""
        return {
            "resource_type": self.resource_type,
            "resource_id": self.resource_id,
            "relation": self.relation,
            "subject_type": self.subject_type,
            "subject_id": self.subject_id,
        }


class WriteRelationshipsRequest(BaseModel):
    """Request payload for writing ReBAC relationship tuples."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str | None = None
    tuples: list[RelationshipTuple] = Field(min_length=1)


class DeleteRelationshipsRequest(BaseModel):
    """Request payload for deleting ReBAC relationship tuples."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str | None = None
    tuples: list[RelationshipTuple] = Field(min_length=1)


class CheckPermissionRequest(BaseModel):
    """Request payload for evaluating a ReBAC permission check."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str | None = None
    resource_type: str = Field(min_length=1, max_length=128)
    resource_id: str = Field(min_length=1, max_length=256)
    permission: str = Field(min_length=1, max_length=128)
    subject_type: str = Field(default="user", min_length=1, max_length=128)
    subject_id: str = Field(min_length=1, max_length=256)
    consistency: ConsistencyMode = ConsistencyMode.AT_LEAST_AS_FRESH
    min_zed_token: str | None = None


class CheckPermissionResponse(BaseModel):
    """Result of a ReBAC permission check with fail-closed semantics."""

    model_config = ConfigDict(extra="forbid")

    allowed: bool
    decision: str
    tenant_id: str
    resource_type: str
    resource_id: str
    permission: str
    subject_type: str
    subject_id: str
    zed_token: str | None = None
    fail_closed: bool = False
    incident_id: str | None = None
    circuit_breaker_state: CircuitBreakerState = CircuitBreakerState.CLOSED


class LookupResourcesRequest(BaseModel):
    """Request payload for listing resources accessible to a subject."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str | None = None
    resource_type: str = Field(min_length=1, max_length=128)
    permission: str = Field(min_length=1, max_length=128)
    subject_type: str = Field(default="user", min_length=1, max_length=128)
    subject_id: str = Field(min_length=1, max_length=256)
    min_zed_token: str | None = None


class LookupResourcesResponse(BaseModel):
    """Accessible resource IDs for a subject within a single tenant."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str
    resource_type: str
    permission: str
    subject_type: str
    subject_id: str
    resource_ids: list[str]
    zed_token: str | None = None
    fail_closed: bool = False
    incident_id: str | None = None


class RelationshipMutationResponse(BaseModel):
    """Response for write_relationships or delete_relationships."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str
    operation: str
    tuple_count: int
    zed_token: str | None = None
    queued_in_outbox: bool = False
    outbox_id: str | None = None
    incident_id: str | None = None


class CreateIncidentRequest(BaseModel):
    """Request payload for creating a reliability incident record."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str | None = None
    title: str = Field(min_length=1, max_length=256)
    category: str = Field(default="rebac_reliability", min_length=1, max_length=128)
    severity: IncidentSeverity = IncidentSeverity.WARNING
    status: IncidentStatus = IncidentStatus.OPEN
    zed_token: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)


class ReliabilityIncidentRecord(BaseModel):
    """Primary entity persisted in open_notion_reliability_incidents_f09."""

    model_config = ConfigDict(extra="forbid")

    record_id: str = Field(default_factory=lambda: f"inc_{uuid.uuid4().hex[:16]}")
    tenant_id: str
    title: str
    category: str
    severity: IncidentSeverity
    status: IncidentStatus
    actor_subject_id: str
    zed_token: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)
    created_at: str = Field(default_factory=utc_now_iso)
    prev_hash: str = GENESIS_HASH
    record_hash: str = ""


class OutboxReplayResult(BaseModel):
    """Summary of transactional outbox replay execution."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str
    processed: int
    delivered: int
    failed: int
    remaining_pending: int
    zed_tokens: list[str] = Field(default_factory=list)


class AuditVerificationResult(BaseModel):
    """Result of tamper-evident SHA-256 hash chain verification."""

    model_config = ConfigDict(extra="forbid")

    record_id: str
    tenant_id: str
    valid: bool
    record_hash_valid: bool
    audit_chain_valid: bool
    checked_audit_entries: int
    reason: str = "OK"


class CloudEventEnvelope(BaseModel):
    """CloudEvents 1.0 structured envelope for R07-F09 events."""

    model_config = ConfigDict(extra="forbid")

    specversion: str = "1.0"
    id: str = Field(default_factory=lambda: uuid.uuid4().hex)
    source: str = CLOUDEVENT_SOURCE
    type: str = CLOUDEVENT_TYPE
    subject: str
    time: str = Field(default_factory=utc_now_iso)
    datacontenttype: str = "application/json"
    tenantid: str
    contractversion: str = CONTRACT_VERSION
    data: dict[str, Any]


class MetricsSnapshot(BaseModel):
    """OTel-compatible reliability and ReBAC metrics snapshot."""

    model_config = ConfigDict(extra="forbid")

    service: str = "r22-authzed-rebac-tenant-isolation"
    contract_version: str = CONTRACT_VERSION
    target_availability_sla: float = TARGET_AVAILABILITY_SLA
    observed_availability: float = 1.0
    circuit_breaker_state: CircuitBreakerState = CircuitBreakerState.CLOSED
    circuit_breaker_failures_in_window: int = 0
    requests_total: int = 0
    authz_checks_total: int = 0
    authz_allowed_total: int = 0
    authz_denied_total: int = 0
    fail_closed_total: int = 0
    rate_limited_total: int = 0
    outbox_pending: int = 0
    outbox_delivered: int = 0
    outbox_failed: int = 0
    active_tenants: int = 0
