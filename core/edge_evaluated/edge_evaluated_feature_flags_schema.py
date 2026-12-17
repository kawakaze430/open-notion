from __future__ import annotations

import json
import hashlib
from collections.abc import Mapping
from enum import Enum
from typing import Any, Final

from pydantic import BaseModel, ConfigDict, Field, field_validator

FEATURE_ID: Final[str] = "R07-F06"
FEATURE_NAME: Final[str] = "Edge-Evaluated Feature Flags"
OWNER_CODE: Final[str] = "OWN-14"
OWNERSHIP_ROLE: Final[str] = "CANONICAL-OWNER"
FREEZE_WINDOW: Final[str] = "Q1-27"

BASE_ROUTE_PATH: Final[str] = "/api/v2/open_notion/edge-evaluated-feature-flags"
DOMAIN_EVENT_TYPE: Final[str] = "com.strataiq.r07.edge_evaluated_feature_flags.v1"
ENTITY_TABLE_NAME: Final[str] = "open_notion_core_f06_state_f06"

RRF_K: Final[int] = 60
MAX_QUERY_MEMORY_BYTES: Final[int] = 512 * 1024 * 1024
DEFAULT_PAGE_SIZE: Final[int] = 25
MAX_PAGE_SIZE: Final[int] = 200

CONNECT_TIMEOUT_MS: Final[int] = 1500
READ_TIMEOUT_MS: Final[int] = 5000
TOTAL_TIMEOUT_MS: Final[int] = 30000
SLA_P95_COMPLEX_QUERY_MS: Final[float] = 120.0
SLA_FALLBACK_MAX_MS: Final[float] = 500.0

GENESIS_AUDIT_HASH: Final[str] = "0" * 64


class ExecutionStatus(str, Enum):
    PENDING = "PENDING"
    PLANNING = "PLANNING"
    COMPLETED = "COMPLETED"
    DEGRADED_COMPLETED = "DEGRADED_COMPLETED"
    FAILED = "FAILED"


class EnvironmentScope(str, Enum):
    PRODUCTION = "production"
    STAGING = "staging"
    DEVELOPMENT = "development"
    EDGE_CANARY = "edge_canary"


class PredicateOperator(str, Enum):
    EQ = "eq"
    NEQ = "neq"
    IN = "in"
    GTE = "gte"
    LTE = "lte"
    CONTAINS = "contains"


class CircuitState(str, Enum):
    CLOSED = "CLOSED"
    OPEN = "OPEN"
    HALF_OPEN = "HALF_OPEN"


def canonical_json_bytes(payload: Any) -> bytes:
    """Serialize payload into deterministic canonical UTF-8 JSON bytes."""
    serialized = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    )
    return serialized.encode("utf-8")


def compute_sha256_hex(data: bytes) -> str:
    """Compute lowercase hexadecimal SHA-256 digest of bytes."""
    return hashlib.sha256(data).hexdigest()


def compute_audit_checksum(
    previous_checksum: str,
    tenant_id: str,
    record_id: str,
    status: str,
    payload: Mapping[str, Any],
) -> str:
    """Compute chained SHA-256 audit checksum for a state transition."""
    envelope = {
        "previous_checksum": previous_checksum,
        "tenant_id": tenant_id,
        "record_id": record_id,
        "status": status,
        "payload": dict(payload),
    }
    return compute_sha256_hex(canonical_json_bytes(envelope))


class EdgeFlagError(Exception):
    """Base domain exception for R07-F06 Edge-Evaluated Feature Flags."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "OWN14_INTERNAL_ERROR",
        status_code: int = 500,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.status_code = status_code
        self.details: dict[str, Any] = details or {}

    def to_dict(self) -> dict[str, Any]:
        return {
            "error": {
                "code": self.code,
                "message": self.message,
                "details": self.details,
            }
        }


class ValidationDomainError(EdgeFlagError):
    """Raised when input parameters or pagination cursors fail validation."""

    def __init__(
        self,
        message: str,
        *,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            message,
            code="OWN14_VALIDATION_ERROR",
            status_code=422,
            details=details,
        )


class IdempotencyConflictError(EdgeFlagError):
    """Raised on same-tenant Idempotency-Key reuse with a different payload."""

    def __init__(
        self,
        message: str,
        *,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            message,
            code="OWN14_IDEMPOTENCY_CONFLICT",
            status_code=409,
            details=details,
        )


class RecordNotFoundError(EdgeFlagError):
    """Raised when a requested record does not exist in the caller's tenant."""

    def __init__(
        self,
        message: str,
        *,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            message,
            code="OWN14_RECORD_NOT_FOUND",
            status_code=404,
            details=details,
        )


class ProviderUnavailableError(EdgeFlagError):
    """Raised when the primary provider is unavailable and fallback is disabled."""

    def __init__(
        self,
        message: str,
        *,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            message,
            code="OWN14_PROVIDER_UNAVAILABLE",
            status_code=503,
            details=details,
        )


class MemoryBudgetExceededError(EdgeFlagError):
    """Raised when estimated query working memory exceeds the configured cap."""

    def __init__(
        self,
        message: str,
        *,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            message,
            code="OWN14_MEMORY_BUDGET_EXCEEDED",
            status_code=422,
            details=details,
        )


class AuditIntegrityError(EdgeFlagError):
    """Raised when an audit checksum chain fails verification."""

    def __init__(
        self,
        message: str,
        *,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            message,
            code="OWN14_AUDIT_INTEGRITY_ERROR",
            status_code=500,
            details=details,
        )


ScalarValue = str | int | float | bool
PredicateValue = ScalarValue | list[str]


class StrictBaseModel(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)


class PredicateClause(StrictBaseModel):
    field: str = Field(min_length=1, max_length=128)
    operator: PredicateOperator = PredicateOperator.EQ
    value: PredicateValue


class FeatureFlagDefinition(StrictBaseModel):
    flag_id: str = Field(min_length=1, max_length=128)
    flag_key: str = Field(min_length=1, max_length=256)
    tenant_id: str = Field(min_length=1, max_length=128)
    environment: EnvironmentScope = EnvironmentScope.PRODUCTION
    enabled: bool = True
    rollout_percentage: float = Field(default=100.0, ge=0.0, le=100.0)
    tags: list[str] = Field(default_factory=list)
    cohorts: list[str] = Field(default_factory=list)
    targeting_rules: list[PredicateClause] = Field(default_factory=list)
    default_variant: str = Field(default="control", min_length=1, max_length=128)
    active_variant: str = Field(default="treatment", min_length=1, max_length=128)
    priority: int = Field(default=100, ge=0, le=10000)


class QueryPlanStep(StrictBaseModel):
    order: int = Field(ge=1)
    field: str = Field(min_length=1, max_length=128)
    operator: PredicateOperator
    estimated_selectivity: float = Field(ge=0.0, le=1.0)
    estimated_cost: float = Field(ge=0.0)
    pushed_down: bool = True


class QueryExecutionPlan(StrictBaseModel):
    steps: list[QueryPlanStep] = Field(default_factory=list)
    total_estimated_cost: float = Field(ge=0.0)
    prefilter_bitmap_size: int = Field(ge=0)
    candidate_count_before_filter: int = Field(ge=0)
    candidate_count_after_prefilter: int = Field(ge=0)
    memory_budget_bytes: int = Field(ge=1)
    estimated_memory_bytes: int = Field(ge=0)


class RankedFlagEvaluation(StrictBaseModel):
    flag_id: str
    flag_key: str
    evaluated_variant: str
    enabled: bool
    bucket_value: float = Field(ge=0.0, lt=100.0)
    rrf_score: float = Field(ge=0.0)
    lexical_rank: int = Field(ge=1)
    specificity_rank: int = Field(ge=1)
    cohort_affinity_rank: int = Field(ge=1)
    matched_cohorts: list[str] = Field(default_factory=list)


class AuditTransition(StrictBaseModel):
    from_status: ExecutionStatus | None = None
    to_status: ExecutionStatus
    timestamp: str
    checksum: str = Field(min_length=64, max_length=64)


class EdgeFlagQueryRequest(StrictBaseModel):
    query_text: str = Field(default="", max_length=512)
    subject_key: str = Field(min_length=1, max_length=256)
    environment: EnvironmentScope = EnvironmentScope.PRODUCTION
    attributes: dict[str, ScalarValue] = Field(default_factory=dict)
    cohorts: list[str] = Field(default_factory=list)
    predicates: list[PredicateClause] = Field(default_factory=list)
    allowed_flag_ids: list[str] | None = None
    page_size: int = Field(default=DEFAULT_PAGE_SIZE, ge=1, le=MAX_PAGE_SIZE)
    cursor: str | None = Field(default=None, max_length=512)
    memory_budget_bytes: int = Field(
        default=MAX_QUERY_MEMORY_BYTES,
        ge=4096,
        le=MAX_QUERY_MEMORY_BYTES,
    )
    stream: bool = False
    strict_provider: bool = False

    @field_validator("subject_key")
    @classmethod
    def _validate_subject_key(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("subject_key must not be blank")
        return stripped


class EdgeFlagQueryResponse(StrictBaseModel):
    record_id: str
    tenant_id: str
    idempotency_key: str
    status: ExecutionStatus
    replayed: bool = False
    degraded: bool = False
    event_type: str = DOMAIN_EVENT_TYPE
    plan: QueryExecutionPlan
    results: list[RankedFlagEvaluation] = Field(default_factory=list)
    total_matched: int = Field(ge=0)
    next_cursor: str | None = None
    audit_checksum: str = Field(min_length=64, max_length=64)
    audit_chain: list[AuditTransition] = Field(default_factory=list)
    elapsed_ms: float = Field(ge=0.0)
    created_at: str


class StateRecord(StrictBaseModel):
    id: str
    tenant_id: str
    idempotency_key: str
    status: ExecutionStatus
    request_hash: str
    payload_json: str
    audit_checksum: str
    created_at: str
    updated_at: str


class SSEEventEnvelope(StrictBaseModel):
    event: str
    id: str
    event_type: str = DOMAIN_EVENT_TYPE
    data: dict[str, Any]

    def to_sse_bytes(self) -> bytes:
        payload = json.dumps(
            {
                "event_type": self.event_type,
                "data": self.data,
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            default=str,
        )
        frame = f"event: {self.event}\nid: {self.id}\ndata: {payload}\n\n"
        return frame.encode("utf-8")


class HealthStatusResponse(StrictBaseModel):
    status: str
    feature_id: str = FEATURE_ID
    owner: str = OWNER_CODE
    circuit_state: CircuitState
    fallback_store_ok: bool
    otel_buffered_spans: int = Field(ge=0)
    active_flags: dict[str, bool]
    timestamp: str
