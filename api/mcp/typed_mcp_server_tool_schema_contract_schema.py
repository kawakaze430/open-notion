from __future__ import annotations

import json
import hashlib
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from .contracts import (
    CLOUDEVENT_SOURCE,
    CLOUDEVENT_TYPE,
    CONTRACT_ID,
    CONTRACT_VERSION,
    FEATURE_ID,
    PRIMARY_TABLE,
    SLA_PROXY_OVERHEAD_MS,
)

GENESIS_HASH = "0" * 64


class ToolSensitivity(str, Enum):
    """Classification of MCP tool side effects."""

    READ_ONLY = "READ_ONLY"
    MUTATING = "MUTATING"
    SENSITIVE = "SENSITIVE"


class InvocationStatus(str, Enum):
    """Lifecycle states for an MCP tool invocation."""

    PENDING_APPROVAL = "PENDING_APPROVAL"
    APPROVED = "APPROVED"
    EXECUTED = "EXECUTED"
    REJECTED = "REJECTED"
    DEGRADED_FALLBACK = "DEGRADED_FALLBACK"
    FAILED = "FAILED"


class ApprovalAction(str, Enum):
    """Human-in-the-loop (HITL) approval decisions."""

    APPROVE = "APPROVE"
    REJECT = "REJECT"


class DegradedReason(str, Enum):
    """Reason code when an invocation executes in degraded fallback mode."""

    NONE = "NONE"
    DOWNSTREAM_UNAVAILABLE = "DOWNSTREAM_UNAVAILABLE"
    CIRCUIT_OPEN = "CIRCUIT_OPEN"


class MCPContractError(Exception):
    """Base domain exception for R07-F12 with HTTP status and error code metadata."""

    status_code: int = 500
    error_code: str = "MCP_CONTRACT_ERROR"

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.details: dict[str, Any] = details or {}


class ValidationContractError(MCPContractError):
    """Raised when tool arguments or contract headers fail strict schema validation."""

    status_code: int = 400
    error_code: str = "SCHEMA_VALIDATION_ERROR"


class CapabilityDeniedError(MCPContractError):
    """Raised when R22 capability token verification fails closed."""

    status_code: int = 403
    error_code: str = "R22_CAPABILITY_DENIED"


class TenantIsolationError(MCPContractError):
    """Raised when a cross-tenant IDOR attempt is detected."""

    status_code: int = 403
    error_code: str = "TENANT_ISOLATION_VIOLATION"


class RecordNotFoundError(MCPContractError):
    """Raised when an invocation record cannot be found."""

    status_code: int = 404
    error_code: str = "RECORD_NOT_FOUND"


class ToolNotFoundError(MCPContractError):
    """Raised when a requested MCP tool is not registered in the contract registry."""

    status_code: int = 404
    error_code: str = "TOOL_NOT_FOUND"


class IdempotencyConflictError(MCPContractError):
    """Raised when an idempotency key is reused with a different request payload."""

    status_code: int = 409
    error_code: str = "IDEMPOTENCY_CONFLICT"


class InvalidStateTransitionError(MCPContractError):
    """Raised when an HITL state machine transition is not allowed."""

    status_code: int = 409
    error_code: str = "INVALID_STATE_TRANSITION"


class DownstreamUnavailableError(MCPContractError):
    """Raised by downstream MCP server clients when unreachable."""

    status_code: int = 503
    error_code: str = "DOWNSTREAM_UNAVAILABLE"


def canonical_json(payload: Any) -> str:
    """Serialize any JSON-compatible value into deterministic canonical JSON."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def sha256_hex(data: str) -> str:
    """Compute lowercase hexadecimal SHA-256 digest of a UTF-8 string."""
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def compute_payload_hash(payload: dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 fingerprint for idempotency comparison."""
    return sha256_hex(canonical_json(payload))


def compute_audit_entry_hash(prev_hash: str, event_payload: dict[str, Any]) -> str:
    """Compute tamper-evident SHA-256 hash chaining previous hash with canonical event payload."""
    material = f"{prev_hash}:{canonical_json(event_payload)}"
    return sha256_hex(material)


class ToolSchemaDefinition(BaseModel):
    """Registered MCP tool definition with strict JSON-Schema input contract."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=1, max_length=128)
    description: str = Field(..., min_length=1, max_length=512)
    version: str = Field(default="1.0.0")
    required_capability: str = Field(..., min_length=1, max_length=128)
    sensitivity: ToolSensitivity = Field(default=ToolSensitivity.READ_ONLY)
    requires_hitl: bool = Field(default=False)
    input_schema: dict[str, Any]


class ToolInvocationRequest(BaseModel):
    """Inbound request payload to invoke a typed MCP tool."""

    model_config = ConfigDict(extra="forbid")

    tool_name: str = Field(..., min_length=1, max_length=128)
    arguments: dict[str, Any] = Field(default_factory=dict)
    r22_capability_token: str = Field(..., min_length=1)
    idempotency_key: str | None = Field(default=None, max_length=128)
    contract_version: str = Field(default=CONTRACT_VERSION)
    dry_run: bool = Field(default=False)


class ApprovalTransitionRequest(BaseModel):
    """HITL approval or rejection payload for a pending MCP tool invocation."""

    model_config = ConfigDict(extra="forbid")

    action: ApprovalAction
    reason: str = Field(default="", max_length=512)
    execute_on_approve: bool = Field(default=True)


class AuditEntry(BaseModel):
    """Single hash-chained entry in a tool invocation's tamper-evident audit trail."""

    model_config = ConfigDict(extra="forbid")

    seq: int = Field(..., ge=1)
    timestamp: str
    event_type: str
    actor: str
    tenant_id: str
    invocation_id: str
    status: InvocationStatus
    details: dict[str, Any] = Field(default_factory=dict)
    prev_hash: str
    entry_hash: str


class ToolInvocationRecord(BaseModel):
    """Persisted record of a typed MCP tool invocation and its audit trail."""

    model_config = ConfigDict(extra="forbid")

    record_id: str
    tenant_id: str
    tool_name: str
    arguments: dict[str, Any]
    status: InvocationStatus
    requires_hitl: bool
    created_by: str
    approved_by: str | None = None
    rejection_reason: str | None = None
    idempotency_key: str | None = None
    request_hash: str
    result: dict[str, Any] | None = None
    degraded: bool = False
    degraded_reason: DegradedReason = DegradedReason.NONE
    proxy_overhead_ms: float = 0.0
    sla_met: bool = True
    created_at: str
    updated_at: str
    audit_chain: list[AuditEntry] = Field(default_factory=list)


class AuditVerificationResult(BaseModel):
    """Integrity verification result for an invocation's SHA-256 hash chain."""

    model_config = ConfigDict(extra="forbid")

    record_id: str
    tenant_id: str
    valid: bool
    entries_checked: int
    broken_at_seq: int | None = None
    reason: str | None = None
    head_hash: str


class CloudEventEnvelope(BaseModel):
    """CloudEvents 1.0 envelope emitted for R07-F12 lifecycle transitions."""

    model_config = ConfigDict(extra="forbid")

    specversion: str = Field(default="1.0")
    id: str
    source: str = Field(default=CLOUDEVENT_SOURCE)
    type: str = Field(default=CLOUDEVENT_TYPE)
    time: str
    datacontenttype: str = Field(default="application/json")
    subject: str
    data: dict[str, Any]


class OTelMetricsSnapshot(BaseModel):
    """OpenTelemetry-compatible metrics snapshot for R07-F12 proxy operations."""

    model_config = ConfigDict(extra="forbid")

    feature_id: str = Field(default=FEATURE_ID)
    contract_id: str = Field(default=CONTRACT_ID)
    total_invocations: int
    executed_count: int
    pending_approval_count: int
    rejected_count: int
    degraded_count: int
    denied_count: int
    validation_error_count: int
    avg_proxy_overhead_ms: float
    max_proxy_overhead_ms: float
    sla_target_ms: float = Field(default=SLA_PROXY_OVERHEAD_MS)
    sla_compliance_rate: float


class HealthCheckResponse(BaseModel):
    """Liveness, degraded-mode, and metrics payload for the /healthz/ endpoint."""

    model_config = ConfigDict(extra="forbid")

    status: str
    feature_id: str = Field(default=FEATURE_ID)
    contract_id: str = Field(default=CONTRACT_ID)
    contract_version: str = Field(default=CONTRACT_VERSION)
    downstream_healthy: bool
    degraded_mode: bool
    sqlite_table: str = Field(default=PRIMARY_TABLE)
    registered_tools: list[str]
    metrics: OTelMetricsSnapshot
