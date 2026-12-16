"""Schema definitions, constants, and typed exceptions for R07-F02 Streaming LLM Quality Evaluators."""

from __future__ import annotations

import re
import json
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

DOMAIN_EVENT_TYPE = "com.strataiq.r07.streaming_llm_quality_evaluators.v1"
OTEL_CONTRACT_ID = "contracts.telemetry.otel.v1"
FLAGS_CONTRACT_ID = "contracts.flags.eval.v1"
GRPC_CONTRACT_ID = "contracts.grpc.streaming_llm_quality_evaluators.v1"
GENESIS_AUDIT_CHECKSUM = "0" * 64
OTEL_BUFFER_CAPACITY = 1000
DEFAULT_MAX_QUEUE_SIZE = 256
DEFAULT_HIGH_WATERMARK = 0.8
DEFAULT_LOW_WATERMARK = 0.4
DEFAULT_CACHE_CAPACITY = 4096
MAX_BATCH_ITEMS = 1000
MAX_PAYLOAD_BYTES = 2 * 1024 * 1024
BASE_ROUTE_PATH = "/api/v2/open_notion/streaming-llm-quality-evaluators"

SAFE_IDENTIFIER_PATTERN = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
SUPPORTED_SCHEMA_VERSIONS: frozenset[str] = frozenset({"v2", "2.0", "2.0.0"})


class StateStatus(StrEnum):
    """Lifecycle states for a streaming LLM quality evaluation record."""

    PENDING = "pending"
    VALIDATED = "validated"
    STREAMING = "streaming"
    EVALUATING = "evaluating"
    COMPLETED = "completed"
    DEGRADED_COMPLETED = "degraded_completed"
    FAILED = "failed"


ALLOWED_STATE_TRANSITIONS: dict[StateStatus, frozenset[StateStatus]] = {
    StateStatus.PENDING: frozenset({StateStatus.VALIDATED, StateStatus.FAILED}),
    StateStatus.VALIDATED: frozenset({StateStatus.STREAMING, StateStatus.EVALUATING, StateStatus.FAILED}),
    StateStatus.STREAMING: frozenset(
        {
            StateStatus.EVALUATING,
            StateStatus.COMPLETED,
            StateStatus.DEGRADED_COMPLETED,
            StateStatus.FAILED,
        }
    ),
    StateStatus.EVALUATING: frozenset(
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


class EvaluatorMetric(StrEnum):
    """Supported deterministic quality evaluation metrics."""

    COHERENCE = "coherence"
    GROUNDEDNESS = "groundedness"
    RELEVANCE = "relevance"
    TOXICITY_SAFETY = "toxicity_safety"
    FORMAT_COMPLIANCE = "format_compliance"


def _validate_safe_identifier(value: str, field_name: str) -> str:
    if not SAFE_IDENTIFIER_PATTERN.fullmatch(value):
        raise ValueError(f"{field_name} must match {SAFE_IDENTIFIER_PATTERN.pattern}")
    return value


class EvaluationSample(BaseModel):
    """Single prompt/response sample submitted for deterministic quality evaluation."""

    model_config = ConfigDict(extra="forbid")

    sample_id: str
    prompt: str
    response: str
    reference_context: str | None = None
    expected_format: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("sample_id")
    @classmethod
    def validate_sample_id(cls, value: str) -> str:
        return _validate_safe_identifier(value, "sample_id")


class StreamingEvalRequest(BaseModel):
    """Batch or streaming evaluation request payload."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = "v2"
    batch_id: str
    rubric_version: str = "1.0.0"
    metrics: list[EvaluatorMetric] = Field(default_factory=lambda: list(EvaluatorMetric), min_length=1)
    samples: list[EvaluationSample] = Field(..., min_length=1, max_length=MAX_BATCH_ITEMS)
    pass_threshold: float = Field(default=0.7, ge=0.0, le=1.0)
    stream: bool = False
    max_concurrency: int = Field(default=8, ge=1, le=64)

    @field_validator("schema_version")
    @classmethod
    def validate_schema_version(cls, value: str) -> str:
        if value not in SUPPORTED_SCHEMA_VERSIONS:
            allowed = ", ".join(sorted(SUPPORTED_SCHEMA_VERSIONS))
            raise ValueError(f"schema_version must be one of: {allowed}")
        return value

    @field_validator("batch_id")
    @classmethod
    def validate_batch_id(cls, value: str) -> str:
        return _validate_safe_identifier(value, "batch_id")

    @field_validator("rubric_version")
    @classmethod
    def validate_rubric_version(cls, value: str) -> str:
        return _validate_safe_identifier(value, "rubric_version")

    @field_validator("metrics")
    @classmethod
    def deduplicate_metrics(cls, value: list[EvaluatorMetric]) -> list[EvaluatorMetric]:
        seen: set[EvaluatorMetric] = set()
        deduped: list[EvaluatorMetric] = []
        for metric in value:
            if metric not in seen:
                seen.add(metric)
                deduped.append(metric)
        return deduped


class SampleEvaluationScore(BaseModel):
    """Deterministic score breakdown for a single evaluated sample."""

    sample_id: str
    content_sha256: str
    metric_scores: dict[str, float]
    composite_score: float
    passed: bool
    cache_hit: bool
    zero_copy_bytes: int


class BackpressureMetrics(BaseModel):
    """Runtime telemetry captured by the adaptive backpressure controller."""

    queue_capacity: int
    peak_queue_depth: int
    active_workers_peak: int
    backpressure_events: int
    throttled_chunks: int
    zero_copy_slices_processed: int
    total_bytes_inspected: int


class BatchEvaluationSummary(BaseModel):
    """Aggregated summary of a completed batch evaluation."""

    batch_id: str
    rubric_version: str
    total_samples: int
    passed_samples: int
    failed_samples: int
    mean_composite_score: float
    cache_hits: int
    cache_misses: int
    cache_hit_ratio: float
    scores: list[SampleEvaluationScore]
    backpressure: BackpressureMetrics
    evaluation_checksum: str


class StateTransitionRecord(BaseModel):
    """Single immutable step in the SHA-256 chained audit trail."""

    from_status: StateStatus | None
    to_status: StateStatus
    timestamp: str
    previous_audit_checksum: str
    audit_checksum: str
    reason: str = ""


class StateTransitionRequest(BaseModel):
    """Request to advance an existing evaluation record to a new lifecycle state."""

    model_config = ConfigDict(extra="forbid")

    target_status: StateStatus
    reason: str = ""


class DomainEventEnvelope(BaseModel):
    """Versioned domain event emitted upon evaluation completion."""

    event_id: str
    event_type: str = DOMAIN_EVENT_TYPE
    spec_version: str = "1.0.0"
    tenant_id: str
    record_id: str
    correlation_id: str
    occurred_at: str
    payload: dict[str, Any]


class OpenNotionCoreF02StateRecord(BaseModel):
    """Persisted state record for R07-F02 with tamper-evident SHA-256 audit chain."""

    id: str
    tenant_id: str
    idempotency_key: str
    status: StateStatus
    payload_json: dict[str, Any]
    payload_sha256: str
    audit_checksum: str
    previous_audit_checksum: str
    version: int
    degraded_fallback_used: bool
    correlation_id: str
    transitions: list[StateTransitionRecord]
    created_at: str
    updated_at: str


class StreamingEvalResponse(BaseModel):
    """External response envelope returned for batch evaluation operations."""

    id: str
    tenant_id: str
    idempotency_key: str
    status: StateStatus
    audit_checksum: str
    previous_audit_checksum: str
    version: int
    idempotent_replay: bool
    degraded_fallback_used: bool
    correlation_id: str
    summary: BatchEvaluationSummary
    transitions: list[StateTransitionRecord]
    domain_event: DomainEventEnvelope


class SSEProgressEvent(BaseModel):
    """Server-Sent Event frame emitted during streaming evaluation."""

    event: str
    id: str
    data: dict[str, Any]

    def format_sse(self) -> str:
        """Render the event in wire-compatible SSE format."""
        serialized = json.dumps(self.data, separators=(",", ":"), sort_keys=True)
        return f"id: {self.id}\nevent: {self.event}\ndata: {serialized}\n\n"


class StreamEvalChunkRequest(BaseModel):
    """Single inbound chunk for bidirectional streaming evaluation."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str
    session_id: str
    sequence_no: int = Field(ge=0)
    rubric_version: str = "1.0.0"
    metrics: list[EvaluatorMetric] = Field(default_factory=lambda: list(EvaluatorMetric), min_length=1)
    sample: EvaluationSample
    pass_threshold: float = Field(default=0.7, ge=0.0, le=1.0)
    is_final: bool = False
    correlation_id: str = ""

    @field_validator("rubric_version")
    @classmethod
    def validate_rubric_version(cls, value: str) -> str:
        return _validate_safe_identifier(value, "rubric_version")

    @field_validator("metrics")
    @classmethod
    def deduplicate_metrics(cls, value: list[EvaluatorMetric]) -> list[EvaluatorMetric]:
        seen: set[EvaluatorMetric] = set()
        deduped: list[EvaluatorMetric] = []
        for metric in value:
            if metric not in seen:
                seen.add(metric)
                deduped.append(metric)
        return deduped


class StreamEvalChunkResponse(BaseModel):
    """Single outbound chunk emitted by bidirectional streaming evaluation."""

    session_id: str
    sequence_no: int
    sample_id: str
    score: SampleEvaluationScore
    queue_depth: int
    backpressure_active: bool
    recommended_delay_ms: int
    running_audit_checksum: str
    is_final: bool
    domain_event: DomainEventEnvelope | None = None


class StructuredErrorEnvelope(BaseModel):
    """Canonical structured error payload returned across REST, SSE, and gRPC."""

    code: str
    message: str
    retryable: bool
    degraded_fallback_used: bool
    correlation_id: str
    details: dict[str, Any] = Field(default_factory=dict)


class OTelTelemetrySpanV1(BaseModel):
    """OpenTelemetry span contract record buffered in bounded memory."""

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
    """Feature flag evaluation request contract."""

    contract_id: str = FLAGS_CONTRACT_ID
    flag_key: str
    tenant_id: str
    context: dict[str, Any] = Field(default_factory=dict)


class FlagEvalResultV1(BaseModel):
    """Feature flag evaluation result contract."""

    contract_id: str = FLAGS_CONTRACT_ID
    flag_key: str
    enabled: bool
    source: str
    reason: str


class EvaluatorError(Exception):
    """Base domain exception for R07-F02 Streaming LLM Quality Evaluators."""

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
        """Convert this exception into a structured API error envelope."""
        return StructuredErrorEnvelope(
            code=self.code,
            message=self.message,
            retryable=self.retryable,
            degraded_fallback_used=self.degraded_fallback_used,
            correlation_id=self.correlation_id,
            details=self.details,
        )


class IdempotencyConflictError(EvaluatorError):
    """Raised when an idempotency key is reused with a mismatched payload digest."""

    def __init__(
        self,
        message: str = "Idempotency key conflict: payload digest mismatch",
        *,
        correlation_id: str = "",
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            message,
            code="OWN14_IDEMPOTENCY_CONFLICT",
            http_status=409,
            retryable=False,
            degraded_fallback_used=False,
            correlation_id=correlation_id,
            details=details,
        )


class InvalidStateTransitionError(EvaluatorError):
    """Raised when an evaluation record attempts a disallowed lifecycle transition."""

    def __init__(
        self,
        message: str = "Invalid state transition requested",
        *,
        correlation_id: str = "",
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            message,
            code="OWN14_INVALID_STATE_TRANSITION",
            http_status=409,
            retryable=False,
            degraded_fallback_used=False,
            correlation_id=correlation_id,
            details=details,
        )


class ChecksumVerificationError(EvaluatorError):
    """Raised when a persisted record fails SHA-256 payload or audit chain verification."""

    def __init__(
        self,
        message: str = "Audit checksum or payload hash verification failed",
        *,
        correlation_id: str = "",
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            message,
            code="OWN14_CHECKSUM_MISMATCH",
            http_status=409,
            retryable=False,
            degraded_fallback_used=False,
            correlation_id=correlation_id,
            details=details,
        )


class BackpressureOverloadError(EvaluatorError):
    """Raised when the adaptive backpressure queue reaches hard saturation."""

    def __init__(
        self,
        message: str = "Streaming evaluator backpressure queue saturated",
        *,
        correlation_id: str = "",
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            message,
            code="OWN14_BACKPRESSURE_OVERLOAD",
            http_status=429,
            retryable=True,
            degraded_fallback_used=False,
            correlation_id=correlation_id,
            details=details,
        )


class AuthenticationRequiredError(EvaluatorError):
    """Raised when a request lacks required authentication or tenant identity."""

    def __init__(
        self,
        message: str = "Authentication credentials are required",
        *,
        correlation_id: str = "",
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            message,
            code="OWN14_UNAUTHENTICATED",
            http_status=401,
            retryable=False,
            degraded_fallback_used=False,
            correlation_id=correlation_id,
            details=details,
        )


class TenantAuthorizationError(EvaluatorError):
    """Raised when a caller attempts to access another tenant's evaluation record."""

    def __init__(
        self,
        message: str = "Forbidden: tenant is not authorized to access this resource",
        *,
        correlation_id: str = "",
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            message,
            code="OWN14_FORBIDDEN",
            http_status=403,
            retryable=False,
            degraded_fallback_used=False,
            correlation_id=correlation_id,
            details=details,
        )


class RecordNotFoundError(EvaluatorError):
    """Raised when a requested evaluation record does not exist for the tenant."""

    def __init__(
        self,
        message: str = "Evaluation record not found",
        *,
        correlation_id: str = "",
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            message,
            code="OWN14_NOT_FOUND",
            http_status=404,
            retryable=False,
            degraded_fallback_used=False,
            correlation_id=correlation_id,
            details=details,
        )


class ProviderUnavailableError(EvaluatorError):
    """Raised when persistence or a downstream provider is unavailable and fallback is disallowed."""

    def __init__(
        self,
        message: str = "Underlying provider is unavailable",
        *,
        correlation_id: str = "",
        degraded_fallback_used: bool = False,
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
