from __future__ import annotations

import json
import hashlib
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .contracts import (
    CANONICAL_ABI_VERSION,
    CANONICAL_OWNER,
    CLOUDEVENT_TYPE,
    ENDPOINT_PATH,
    FEATURE_ID,
    SQLITE_TABLE_NAME,
)

GENESIS_HASH: str = "0" * 64


def canonical_json(payload: Any) -> str:
    """Serialize any JSON-compatible value into deterministic canonical JSON."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def sha256_hex(data: str | bytes) -> str:
    """Return lowercase hexadecimal SHA-256 digest."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def compute_payload_hash(payload: dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 fingerprint for idempotency checks."""
    return sha256_hex(canonical_json(payload))


def compute_audit_chain_hash(prev_hash: str, event_payload: dict[str, Any]) -> str:
    """Compute SHA-256 hash-chain link over previous hash and canonical event payload."""
    material = f"{prev_hash}:{canonical_json(event_payload)}"
    return sha256_hex(material)


class UsageMetricType(str, Enum):
    TOKENS = "tokens"
    API_CALLS = "api_calls"
    STORAGE_GB_HOURS = "storage_gb_hours"
    COMPUTE_MS = "compute_ms"


class QuotaDecision(str, Enum):
    ALLOWED = "allowed"
    SOFT_LIMIT_WARNING = "soft_limit_warning"
    BURST_ALLOWED = "burst_allowed"
    HARD_LIMIT_DENIED = "hard_limit_denied"


class PipelineStatus(str, Enum):
    ACTIVE = "active"
    DEGRADED = "degraded"
    THROTTLED = "throttled"
    COMPLETED = "completed"


class IsolateHookStage(str, Enum):
    INIT = "init"
    METER = "meter"
    ENFORCE_QUOTA = "enforce_quota"
    FLUSH = "flush"


class ABIVersion(str, Enum):
    V1 = "1.0.0"
    V2 = "2.0.0"


class UsagePipelineError(Exception):
    """Base domain exception with HTTP status code and structured error code."""

    status_code: int = 400
    code: str = "USAGE_PIPELINE_ERROR"

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        code: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        if status_code is not None:
            self.status_code = status_code
        if code is not None:
            self.code = code
        self.details: dict[str, Any] = details or {}


class RecordNotFoundError(UsagePipelineError):
    status_code: int = 404
    code: str = "RECORD_NOT_FOUND"


class IdempotencyConflictError(UsagePipelineError):
    status_code: int = 409
    code: str = "IDEMPOTENCY_CONFLICT"


class QuotaExceededError(UsagePipelineError):
    status_code: int = 429
    code: str = "QUOTA_EXCEEDED"


class ABICompatibilityError(UsagePipelineError):
    status_code: int = 400
    code: str = "ABI_INCOMPATIBLE"


class AuditIntegrityError(UsagePipelineError):
    status_code: int = 409
    code: str = "AUDIT_INTEGRITY_VIOLATION"


class UsageMetrics(BaseModel):
    """Per-tenant metered resource consumption."""

    model_config = ConfigDict(extra="forbid")

    tokens: int = Field(default=0, ge=0)
    api_calls: int = Field(default=0, ge=0)
    storage_gb_hours: float = Field(default=0.0, ge=0.0)
    compute_ms: float = Field(default=0.0, ge=0.0)


class QuotaPolicy(BaseModel):
    """Deterministic soft/hard limits and burst allowance configuration."""

    model_config = ConfigDict(extra="forbid")

    soft_limit_tokens: int = Field(default=100_000, ge=1)
    hard_limit_tokens: int = Field(default=200_000, ge=1)
    soft_limit_api_calls: int = Field(default=1_000, ge=1)
    hard_limit_api_calls: int = Field(default=2_000, ge=1)
    soft_limit_storage_gb_hours: float = Field(default=100.0, gt=0.0)
    hard_limit_storage_gb_hours: float = Field(default=200.0, gt=0.0)
    soft_limit_compute_ms: float = Field(default=60_000.0, gt=0.0)
    hard_limit_compute_ms: float = Field(default=120_000.0, gt=0.0)
    burst_allowance_ratio: float = Field(default=0.15, ge=0.0, le=1.0)
    enforce_hard_limit: bool = Field(default=True)

    @model_validator(mode="after")
    def _validate_bounds(self) -> QuotaPolicy:
        if self.soft_limit_tokens > self.hard_limit_tokens:
            raise ValueError("soft_limit_tokens must be <= hard_limit_tokens")
        if self.soft_limit_api_calls > self.hard_limit_api_calls:
            raise ValueError("soft_limit_api_calls must be <= hard_limit_api_calls")
        if self.soft_limit_storage_gb_hours > self.hard_limit_storage_gb_hours:
            raise ValueError("soft_limit_storage_gb_hours must be <= hard_limit_storage_gb_hours")
        if self.soft_limit_compute_ms > self.hard_limit_compute_ms:
            raise ValueError("soft_limit_compute_ms must be <= hard_limit_compute_ms")
        return self


class PricingRates(BaseModel):
    """Unit pricing rates and overage multiplier for billing calculation."""

    model_config = ConfigDict(extra="forbid")

    per_1k_tokens_usd: float = Field(default=0.002, ge=0.0)
    per_1k_api_calls_usd: float = Field(default=0.05, ge=0.0)
    per_storage_gb_hour_usd: float = Field(default=0.01, ge=0.0)
    per_1k_compute_ms_usd: float = Field(default=0.001, ge=0.0)
    overage_multiplier: float = Field(default=1.5, ge=1.0)


class MeteringRequest(BaseModel):
    """Canonical v2 usage metering and billing ingestion request."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str | None = Field(default=None)
    workload_id: str = Field(default="default-workload", min_length=1, max_length=128)
    abi_version: str = Field(default=CANONICAL_ABI_VERSION)
    metrics: UsageMetrics
    quota_policy: QuotaPolicy = Field(default_factory=QuotaPolicy)
    pricing_rates: PricingRates = Field(default_factory=PricingRates)
    metadata: dict[str, Any] = Field(default_factory=dict)


class BillingBreakdown(BaseModel):
    """Calculated base and overage billing charges."""

    model_config = ConfigDict(extra="forbid")

    base_cost_usd: float = Field(ge=0.0)
    overage_cost_usd: float = Field(ge=0.0)
    total_cost_usd: float = Field(ge=0.0)
    currency: str = Field(default="USD")
    line_items: dict[str, float] = Field(default_factory=dict)


class IsolateHookTrace(BaseModel):
    """Execution trace for a single deterministic isolate lifecycle hook."""

    model_config = ConfigDict(extra="forbid")

    stage: IsolateHookStage
    duration_ms: float = Field(ge=0.0)
    status: str = Field(default="ok")
    detail: str = Field(default="")


class QuotaEvaluation(BaseModel):
    """Deterministic quota enforcement outcome."""

    model_config = ConfigDict(extra="forbid")

    decision: QuotaDecision
    evaluation_ms: float = Field(ge=0.0)
    exceeded_dimensions: list[str] = Field(default_factory=list)
    burst_used: bool = Field(default=False)
    utilization_ratios: dict[str, float] = Field(default_factory=dict)


class AuditEvent(BaseModel):
    """Single tamper-evident SHA-256 hash-chained audit record."""

    model_config = ConfigDict(extra="forbid")

    seq: int = Field(ge=1)
    event_id: str
    record_id: str
    tenant_id: str
    action: str
    timestamp: str
    prev_hash: str
    event_hash: str
    payload: dict[str, Any] = Field(default_factory=dict)


class AuditVerificationResult(BaseModel):
    """Result of verifying the SHA-256 hash chain for a usage record."""

    model_config = ConfigDict(extra="forbid")

    record_id: str
    tenant_id: str
    valid: bool
    checked_events: int = Field(ge=0)
    head_hash: str
    broken_at_seq: int | None = None
    reason: str = "ok"


class CloudEventEnvelope(BaseModel):
    """CloudEvents 1.0 compliant event envelope."""

    model_config = ConfigDict(extra="forbid")

    specversion: str = Field(default="1.0")
    id: str
    source: str = Field(default=ENDPOINT_PATH)
    type: str = Field(default=CLOUDEVENT_TYPE)
    subject: str
    time: str
    datacontenttype: str = Field(default="application/json")
    data: dict[str, Any] = Field(default_factory=dict)


class UsagePipelineRecord(BaseModel):
    """Persisted usage metering, quota, billing, and audit record."""

    model_config = ConfigDict(extra="forbid")

    record_id: str
    tenant_id: str
    workload_id: str
    abi_version: str
    canonical_abi_version: str = Field(default=CANONICAL_ABI_VERSION)
    status: PipelineStatus
    degraded_mode: bool = Field(default=False)
    metrics: UsageMetrics
    quota_evaluation: QuotaEvaluation
    billing: BillingBreakdown
    isolate_cold_start_ms: float = Field(ge=0.0)
    hook_traces: list[IsolateHookTrace] = Field(default_factory=list)
    audit_head_hash: str
    cloudevent: CloudEventEnvelope
    created_at: str
    idempotency_key: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class HealthSnapshot(BaseModel):
    """Service health and OTel-compatible telemetry snapshot."""

    model_config = ConfigDict(extra="forbid")

    status: str = Field(default="ok")
    feature_id: str = Field(default=FEATURE_ID)
    canonical_owner: str = Field(default=CANONICAL_OWNER)
    degraded_mode: bool = Field(default=False)
    sqlite_table: str = Field(default=SQLITE_TABLE_NAME)
    record_count: int = Field(ge=0)
    otel_metrics: dict[str, Any] = Field(default_factory=dict)
