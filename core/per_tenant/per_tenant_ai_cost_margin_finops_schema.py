from __future__ import annotations

import json
import math
from enum import IntEnum, StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

BASE_ROUTE_PATH = "/api/v2/open_notion/per-tenant-ai-cost-margin-finops"
DOMAIN_EVENT_TYPE = "com.strataiq.r07.per_tenant_ai_cost_margin_finops.v1"
OTEL_CONTRACT_ID = "contracts.telemetry.otel.v1"
FLAGS_CONTRACT_ID = "contracts.flags.eval.v1"
WS_BINARY_CONTRACT_ID = "contracts.ws.binary_frame.per_tenant_finops.v1"
GENESIS_AUDIT_CHECKSUM = "0" * 64
OTEL_BUFFER_CAPACITY = 1000
DEFAULT_COMPACTION_THRESHOLD = 64
MAX_DELTAS_PER_REQUEST = 500
MAX_PAYLOAD_BYTES = 2 * 1024 * 1024
BINARY_FRAME_MAGIC = b"R07F"
BINARY_FRAME_VERSION = 1

SAFE_IDENTIFIER_PATTERN = r"^[A-Za-z0-9._:-]{1,128}$"
ACCEPTED_SCHEMA_VERSIONS: frozenset[str] = frozenset({"v2", "2.0", "2.0.0"})


class StateStatus(StrEnum):
    PENDING = "pending"
    VALIDATED = "validated"
    RECONCILING = "reconciling"
    COMPACTED = "compacted"
    COMPLETED = "completed"
    DEGRADED_COMPLETED = "degraded_completed"
    FAILED = "failed"


ALLOWED_STATE_TRANSITIONS: dict[StateStatus, frozenset[StateStatus]] = {
    StateStatus.PENDING: frozenset({StateStatus.VALIDATED, StateStatus.FAILED}),
    StateStatus.VALIDATED: frozenset({StateStatus.RECONCILING, StateStatus.FAILED}),
    StateStatus.RECONCILING: frozenset(
        {
            StateStatus.COMPACTED,
            StateStatus.COMPLETED,
            StateStatus.DEGRADED_COMPLETED,
            StateStatus.FAILED,
        }
    ),
    StateStatus.COMPACTED: frozenset(
        {
            StateStatus.COMPLETED,
            StateStatus.DEGRADED_COMPLETED,
            StateStatus.FAILED,
        }
    ),
    StateStatus.COMPLETED: frozenset(),
    StateStatus.DEGRADED_COMPLETED: frozenset(),
    StateStatus.FAILED: frozenset(),
}


class BinaryFrameType(IntEnum):
    DELTA_PUSH = 1
    DELTA_ACK = 2
    SNAPSHOT_SYNC = 3
    RECONNECT_CATCHUP = 4
    HEARTBEAT = 5
    ERROR = 6


def _validate_vector_clock_values(value: dict[str, int]) -> dict[str, int]:
    for node_id, clock_val in value.items():
        if not node_id:
            raise ValueError("vector_clock keys must be non-empty strings")
        if clock_val < 0:
            raise ValueError(f"vector_clock value for '{node_id}' must be >= 0")
    return value


class FinOpsDeltaEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    delta_id: str = Field(..., pattern=SAFE_IDENTIFIER_PATTERN)
    node_id: str = Field(..., pattern=SAFE_IDENTIFIER_PATTERN)
    lamport_clock: int = Field(..., ge=1)
    vector_clock: dict[str, int] = Field(default_factory=dict)
    model_id: str = Field(..., min_length=1)
    provider: str = Field(default="openai", min_length=1)
    input_tokens: int = Field(..., ge=0)
    output_tokens: int = Field(..., ge=0)
    cost_usd: float = Field(..., ge=0.0)
    revenue_usd: float = Field(..., ge=0.0)
    operation_type: str = Field(default="inference", min_length=1)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("vector_clock")
    @classmethod
    def validate_vector_clock(cls, value: dict[str, int]) -> dict[str, int]:
        return _validate_vector_clock_values(value)

    @field_validator("cost_usd", "revenue_usd")
    @classmethod
    def validate_finite_amount(cls, value: float) -> float:
        if not math.isfinite(value):
            raise ValueError("monetary values must be finite numbers")
        return value


class FinOpsSyncRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = Field(default="v2")
    sync_batch_id: str = Field(..., pattern=SAFE_IDENTIFIER_PATTERN)
    deltas: list[FinOpsDeltaEntry] = Field(..., min_length=1, max_length=MAX_DELTAS_PER_REQUEST)
    client_vector_clock: dict[str, int] = Field(default_factory=dict)
    force_compact: bool = False
    stream: bool = False

    @field_validator("schema_version")
    @classmethod
    def validate_schema_version(cls, value: str) -> str:
        if value not in ACCEPTED_SCHEMA_VERSIONS:
            accepted = ", ".join(sorted(ACCEPTED_SCHEMA_VERSIONS))
            raise ValueError(f"Unsupported schema_version '{value}'; expected one of: {accepted}")
        return value

    @field_validator("client_vector_clock")
    @classmethod
    def validate_client_vector_clock(cls, value: dict[str, int]) -> dict[str, int]:
        return _validate_vector_clock_values(value)


class ModelCostBreakdown(BaseModel):
    model_id: str
    provider: str
    delta_count: int
    input_tokens: int
    output_tokens: int
    cost_usd: float
    revenue_usd: float
    gross_margin_usd: float
    gross_margin_pct: float


class FinOpsCompactedSnapshot(BaseModel):
    tenant_id: str
    lamport_clock: int
    vector_clock: dict[str, int]
    total_deltas_applied: int
    compacted_delta_count: int
    total_input_tokens: int
    total_output_tokens: int
    total_cost_usd: float
    total_revenue_usd: float
    gross_margin_usd: float
    gross_margin_pct: float
    per_model_breakdown: list[ModelCostBreakdown]
    snapshot_checksum: str


class ReconnectCatchupRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    since_lamport: int = Field(default=0, ge=0)
    client_vector_clock: dict[str, int] = Field(default_factory=dict)
    limit: int = Field(default=500, ge=1, le=2000)

    @field_validator("client_vector_clock")
    @classmethod
    def validate_client_vector_clock(cls, value: dict[str, int]) -> dict[str, int]:
        return _validate_vector_clock_values(value)


class ReconnectCatchupResponse(BaseModel):
    tenant_id: str
    from_lamport: int
    current_lamport: int
    vector_clock: dict[str, int]
    missed_deltas: list[FinOpsDeltaEntry]
    snapshot: FinOpsCompactedSnapshot
    catchup_complete: bool


class StateTransitionRecord(BaseModel):
    from_status: StateStatus | None
    to_status: StateStatus
    timestamp: str
    previous_audit_checksum: str
    audit_checksum: str
    reason: str = ""


class StateTransitionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_status: StateStatus
    reason: str = ""


class DomainEventEnvelope(BaseModel):
    event_id: str
    event_type: str = DOMAIN_EVENT_TYPE
    spec_version: str = "1.0.0"
    tenant_id: str
    record_id: str
    correlation_id: str
    occurred_at: str
    payload: dict[str, Any]


class OpenNotionCoreF03StateRecord(BaseModel):
    id: str
    tenant_id: str
    idempotency_key: str
    status: StateStatus
    payload_json: dict[str, Any]
    payload_sha256: str
    audit_checksum: str
    previous_audit_checksum: str
    version: int
    lamport_clock: int
    vector_clock: dict[str, int]
    degraded_fallback_used: bool
    correlation_id: str
    transitions: list[StateTransitionRecord]
    created_at: str
    updated_at: str


class FinOpsSyncResponse(BaseModel):
    id: str
    tenant_id: str
    idempotency_key: str
    status: StateStatus
    audit_checksum: str
    previous_audit_checksum: str
    version: int
    lamport_clock: int
    vector_clock: dict[str, int]
    idempotent_replay: bool
    degraded_fallback_used: bool
    correlation_id: str
    snapshot: FinOpsCompactedSnapshot
    transitions: list[StateTransitionRecord]
    domain_event: DomainEventEnvelope


class SSEProgressEvent(BaseModel):
    event: str
    id: str
    data: dict[str, Any]

    def format_sse(self) -> str:
        serialized = json.dumps(self.data, sort_keys=True, separators=(",", ":"))
        return f"id: {self.id}\nevent: {self.event}\ndata: {serialized}\n\n"


class BinaryFrameEnvelope(BaseModel):
    contract_id: str = WS_BINARY_CONTRACT_ID
    version: int = BINARY_FRAME_VERSION
    frame_type: BinaryFrameType
    tenant_id: str
    session_id: str
    lamport_clock: int
    vector_clock: dict[str, int]
    payload: dict[str, Any]
    crc32: int = 0


class StructuredErrorEnvelope(BaseModel):
    code: str
    message: str
    retryable: bool
    degraded_fallback_used: bool
    correlation_id: str
    details: dict[str, Any] = Field(default_factory=dict)


class OTelTelemetrySpanV1(BaseModel):
    contract_id: str = OTEL_CONTRACT_ID
    trace_id: str
    span_id: str
    parent_span_id: str | None = None
    name: str
    start_time_unix_nano: int
    end_time_unix_nano: int
    attributes: dict[str, Any] = Field(default_factory=dict)
    status: str = "OK"


class FlagEvalRequestV1(BaseModel):
    contract_id: str = FLAGS_CONTRACT_ID
    flag_key: str
    tenant_id: str
    context: dict[str, Any] = Field(default_factory=dict)


class FlagEvalResultV1(BaseModel):
    contract_id: str = FLAGS_CONTRACT_ID
    flag_key: str
    enabled: bool
    source: str
    reason: str


class FinOpsError(Exception):
    def __init__(
        self,
        message: str,
        *,
        code: str = "OWN14_INTERNAL_ERROR",
        http_status: int = 500,
        retryable: bool = False,
        degraded_fallback_used: bool = False,
        correlation_id: str = "",
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.http_status = http_status
        self.retryable = retryable
        self.degraded_fallback_used = degraded_fallback_used
        self.correlation_id = correlation_id
        self.details: dict[str, Any] = dict(details) if details is not None else {}

    def to_envelope(self) -> StructuredErrorEnvelope:
        return StructuredErrorEnvelope(
            code=self.code,
            message=self.message,
            retryable=self.retryable,
            degraded_fallback_used=self.degraded_fallback_used,
            correlation_id=self.correlation_id,
            details=self.details,
        )


class IdempotencyConflictError(FinOpsError):
    def __init__(
        self,
        message: str = "Idempotency key conflict with differing payload",
        *,
        degraded_fallback_used: bool = False,
        correlation_id: str = "",
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            message,
            code="OWN14_IDEMPOTENCY_CONFLICT",
            http_status=409,
            retryable=False,
            degraded_fallback_used=degraded_fallback_used,
            correlation_id=correlation_id,
            details=details,
        )


class InvalidStateTransitionError(FinOpsError):
    def __init__(
        self,
        message: str = "Requested state transition is not permitted",
        *,
        degraded_fallback_used: bool = False,
        correlation_id: str = "",
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            message,
            code="OWN14_INVALID_STATE_TRANSITION",
            http_status=409,
            retryable=False,
            degraded_fallback_used=degraded_fallback_used,
            correlation_id=correlation_id,
            details=details,
        )


class ChecksumVerificationError(FinOpsError):
    def __init__(
        self,
        message: str = "Audit or snapshot checksum verification failed",
        *,
        degraded_fallback_used: bool = False,
        correlation_id: str = "",
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            message,
            code="OWN14_CHECKSUM_MISMATCH",
            http_status=409,
            retryable=False,
            degraded_fallback_used=degraded_fallback_used,
            correlation_id=correlation_id,
            details=details,
        )


class BinaryFrameDecodeError(FinOpsError):
    def __init__(
        self,
        message: str = "Failed to decode binary WebSocket frame",
        *,
        degraded_fallback_used: bool = False,
        correlation_id: str = "",
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            message,
            code="OWN14_INVALID_BINARY_FRAME",
            http_status=400,
            retryable=False,
            degraded_fallback_used=degraded_fallback_used,
            correlation_id=correlation_id,
            details=details,
        )


class AuthenticationRequiredError(FinOpsError):
    def __init__(
        self,
        message: str = "Authentication credentials are required",
        *,
        degraded_fallback_used: bool = False,
        correlation_id: str = "",
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            message,
            code="OWN14_UNAUTHENTICATED",
            http_status=401,
            retryable=False,
            degraded_fallback_used=degraded_fallback_used,
            correlation_id=correlation_id,
            details=details,
        )


class TenantAuthorizationError(FinOpsError):
    def __init__(
        self,
        message: str = "Access to requested tenant resource is forbidden",
        *,
        degraded_fallback_used: bool = False,
        correlation_id: str = "",
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            message,
            code="OWN14_FORBIDDEN",
            http_status=403,
            retryable=False,
            degraded_fallback_used=degraded_fallback_used,
            correlation_id=correlation_id,
            details=details,
        )


class RecordNotFoundError(FinOpsError):
    def __init__(
        self,
        message: str = "Requested FinOps state record was not found",
        *,
        degraded_fallback_used: bool = False,
        correlation_id: str = "",
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            message,
            code="OWN14_NOT_FOUND",
            http_status=404,
            retryable=False,
            degraded_fallback_used=degraded_fallback_used,
            correlation_id=correlation_id,
            details=details,
        )


class ProviderUnavailableError(FinOpsError):
    def __init__(
        self,
        message: str = "Primary persistence provider is unavailable",
        *,
        degraded_fallback_used: bool = False,
        correlation_id: str = "",
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            message,
            code="OWN14_PROVIDER_UNAVAILABLE",
            http_status=503,
            retryable=True,
            degraded_fallback_used=degraded_fallback_used,
            correlation_id=correlation_id,
            details=details,
        )


__all__ = [
    "ACCEPTED_SCHEMA_VERSIONS",
    "ALLOWED_STATE_TRANSITIONS",
    "BASE_ROUTE_PATH",
    "BINARY_FRAME_MAGIC",
    "BINARY_FRAME_VERSION",
    "DEFAULT_COMPACTION_THRESHOLD",
    "DOMAIN_EVENT_TYPE",
    "FLAGS_CONTRACT_ID",
    "GENESIS_AUDIT_CHECKSUM",
    "MAX_DELTAS_PER_REQUEST",
    "MAX_PAYLOAD_BYTES",
    "OTEL_BUFFER_CAPACITY",
    "OTEL_CONTRACT_ID",
    "SAFE_IDENTIFIER_PATTERN",
    "WS_BINARY_CONTRACT_ID",
    "AuthenticationRequiredError",
    "BinaryFrameDecodeError",
    "BinaryFrameEnvelope",
    "BinaryFrameType",
    "ChecksumVerificationError",
    "DomainEventEnvelope",
    "FinOpsCompactedSnapshot",
    "FinOpsDeltaEntry",
    "FinOpsError",
    "FinOpsSyncRequest",
    "FinOpsSyncResponse",
    "FlagEvalRequestV1",
    "FlagEvalResultV1",
    "IdempotencyConflictError",
    "InvalidStateTransitionError",
    "ModelCostBreakdown",
    "OTelTelemetrySpanV1",
    "OpenNotionCoreF03StateRecord",
    "ProviderUnavailableError",
    "ReconnectCatchupRequest",
    "ReconnectCatchupResponse",
    "RecordNotFoundError",
    "SSEProgressEvent",
    "StateStatus",
    "StateTransitionRecord",
    "StateTransitionRequest",
    "StructuredErrorEnvelope",
    "TenantAuthorizationError",
]
