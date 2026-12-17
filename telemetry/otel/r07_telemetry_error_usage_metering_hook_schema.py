"""Pydantic v2 schemas, canonical hashing helpers, and domain exceptions for R07-F11."""

from __future__ import annotations

import json
import hashlib
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from .contracts import CLOUDEVENT_SOURCE, CLOUDEVENT_TYPE, CONTRACT_ID, CONTRACT_VERSION, FEATURE_ID

GENESIS_AUDIT_HASH: str = "0" * 64


def canonical_json(data: Any) -> str:
    """Serialize data deterministically for hashing and idempotency comparison."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str)


def sha256_hex(payload: str | bytes) -> str:
    """Return the lowercase hexadecimal SHA-256 digest of payload."""
    raw = payload.encode("utf-8") if isinstance(payload, str) else payload
    return hashlib.sha256(raw).hexdigest()


def hash_payload(data: Any) -> str:
    """Compute SHA-256 hex digest of canonical JSON representation of data."""
    return sha256_hex(canonical_json(data))


def compute_audit_hash(prev_hash: str, entry_body: dict[str, Any]) -> str:
    """Compute a tamper-evident SHA-256 chain hash linking prev_hash and entry_body."""
    material = f"{prev_hash}:{canonical_json(entry_body)}"
    return sha256_hex(material)


class SpanStatus(str, Enum):
    """OpenTelemetry-aligned span status codes."""

    OK = "ok"
    ERROR = "error"
    UNSET = "unset"


class SamplingDecision(str, Enum):
    """Decision assigned by the head + tail adaptive telemetry sampler."""

    HEAD_SAMPLED = "head_sampled"
    TAIL_ERROR = "tail_error"
    TAIL_HIGH_LATENCY = "tail_high_latency"
    TAIL_COST_ANOMALY = "tail_cost_anomaly"
    DROPPED = "dropped"


class BurnRateSeverity(str, Enum):
    """SLO error-budget burn-rate severity tiers."""

    HEALTHY = "healthy"
    WARNING = "warning"
    CRITICAL = "critical"
    EXHAUSTED = "exhausted"


class ExporterMode(str, Enum):
    """Active telemetry export operating mode."""

    OTLP_PRIMARY = "otlp_primary"
    SQLITE_DEGRADED = "sqlite_degraded"


class TelemetryHookError(Exception):
    """Base domain exception carrying structured HTTP error metadata."""

    def __init__(
        self,
        message: str,
        status_code: int,
        code: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code
        self.details = details or {}


class ValidationDomainError(TelemetryHookError):
    """Raised when domain-level input validation fails."""

    def __init__(self, message: str, details: dict[str, Any] | None = None) -> None:
        super().__init__(message=message, status_code=400, code="VALIDATION_ERROR", details=details)


class RecordNotFoundError(TelemetryHookError):
    """Raised when a requested SLO window record does not exist."""

    def __init__(self, record_id: str) -> None:
        super().__init__(
            message=f"Telemetry SLO window record {record_id!r} not found",
            status_code=404,
            code="NOT_FOUND",
            details={"record_id": record_id},
        )


class IdempotencyConflictError(TelemetryHookError):
    """Raised when an Idempotency-Key is reused with a different request payload."""

    def __init__(self, idempotency_key: str) -> None:
        super().__init__(
            message=f"Idempotency-Key {idempotency_key!r} already used with a conflicting payload",
            status_code=409,
            code="IDEMPOTENCY_CONFLICT",
            details={"idempotency_key": idempotency_key},
        )


class AuditIntegrityError(TelemetryHookError):
    """Raised when tamper detection fails on an audit hash chain."""

    def __init__(self, record_id: str, detail: str) -> None:
        super().__init__(
            message=f"Audit integrity violation for {record_id!r}: {detail}",
            status_code=422,
            code="AUDIT_INTEGRITY_ERROR",
            details={"record_id": record_id, "detail": detail},
        )


class ExporterUnavailableError(TelemetryHookError):
    """Raised when strict OTLP export is required and the collector is unreachable."""

    def __init__(self, message: str = "OTLP exporter unavailable") -> None:
        super().__init__(message=message, status_code=503, code="EXPORTER_UNAVAILABLE")


class TelemetrySpanInput(BaseModel):
    """Inbound telemetry span payload submitted to the R07-F11 metering hook."""

    model_config = ConfigDict(extra="forbid")

    span_id: str = Field(min_length=1, max_length=128)
    trace_id: str = Field(min_length=1, max_length=128)
    operation: str = Field(min_length=1, max_length=256)
    status: SpanStatus = Field(default=SpanStatus.OK)
    latency_ms: float = Field(ge=0.0)
    tokens_used: int = Field(default=0, ge=0)
    compute_cost_usd: float = Field(default=0.0, ge=0.0)
    error_type: str | None = Field(default=None, max_length=128)
    attributes: dict[str, Any] = Field(default_factory=dict)


class SamplingPolicyConfig(BaseModel):
    """Head + tail adaptive sampling and SLO threshold configuration."""

    model_config = ConfigDict(extra="forbid")

    head_sample_rate: float = Field(default=0.1, ge=0.0, le=1.0)
    latency_slo_ms: float = Field(default=500.0, gt=0.0)
    cost_anomaly_usd: float = Field(default=0.05, gt=0.0)
    cost_anomaly_tokens: int = Field(default=4000, gt=0)
    error_budget_rate: float = Field(default=0.01, gt=0.0, le=1.0)


class TelemetryIngestRequest(BaseModel):
    """Batch telemetry ingestion and usage metering request."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(min_length=1, max_length=128)
    window_id: str | None = Field(default=None, min_length=1, max_length=128)
    window_start: str | None = Field(default=None, max_length=64)
    window_end: str | None = Field(default=None, max_length=64)
    service_name: str = Field(default="open-notion", min_length=1, max_length=128)
    policy: SamplingPolicyConfig = Field(default_factory=SamplingPolicyConfig)
    spans: list[TelemetrySpanInput] = Field(min_length=1)


class SampledSpanRecord(BaseModel):
    """Evaluated span with its adaptive sampling decision."""

    model_config = ConfigDict(extra="forbid")

    span_id: str
    trace_id: str
    operation: str
    status: SpanStatus
    latency_ms: float
    tokens_used: int
    compute_cost_usd: float
    decision: SamplingDecision
    retained: bool
    error_type: str | None = None


class UsageMeteringSummary(BaseModel):
    """Per-window span counts, retention breakdown, and token/compute cost attribution."""

    model_config = ConfigDict(extra="forbid")

    total_spans: int
    retained_spans: int
    dropped_spans: int
    head_sampled_spans: int
    tail_error_spans: int
    tail_high_latency_spans: int
    tail_cost_anomaly_spans: int
    error_spans: int
    total_tokens: int
    total_compute_cost_usd: float
    p95_latency_ms: float
    avg_latency_ms: float


class SloBurnRateSummary(BaseModel):
    """Per-tenant SLO window error-budget burn-rate assessment."""

    model_config = ConfigDict(extra="forbid")

    error_rate: float
    error_budget_rate: float
    burn_rate: float
    remaining_budget_pct: float
    severity: BurnRateSeverity
    slo_latency_breaches: int
    cost_anomalies: int


class SloWindowRecord(BaseModel):
    """Persisted primary entity stored in open_notion_telemetry_slo_windows_f11."""

    model_config = ConfigDict(extra="forbid")

    record_id: str
    tenant_id: str
    service_name: str
    window_start: str
    window_end: str
    created_at: str
    policy: SamplingPolicyConfig
    usage: UsageMeteringSummary
    slo: SloBurnRateSummary
    sampled_spans: list[SampledSpanRecord]
    exporter_mode: ExporterMode
    degraded_reason: str | None = None
    audit_head_hash: str
    contract_id: str = Field(default=CONTRACT_ID)
    contract_version: str = Field(default=CONTRACT_VERSION)
    feature_id: str = Field(default=FEATURE_ID)


class AuditEventRecord(BaseModel):
    """Single entry in the tamper-evident SHA-256 hash-chained audit trail."""

    model_config = ConfigDict(extra="forbid")

    seq: int
    record_id: str
    tenant_id: str
    action: str
    actor: str
    timestamp: str
    payload_hash: str
    prev_hash: str
    entry_hash: str


class AuditVerificationResult(BaseModel):
    """Outcome of verifying a record's SHA-256 hash-chained audit trail."""

    model_config = ConfigDict(extra="forbid")

    record_id: str
    tenant_id: str
    valid: bool
    checked_events: int
    head_hash: str
    expected_head_hash: str
    broken_at_seq: int | None = None
    detail: str


class CloudEventEnvelope(BaseModel):
    """CloudEvents 1.0 envelope emitted on telemetry window ingestion."""

    model_config = ConfigDict(extra="forbid")

    specversion: str = Field(default="1.0")
    id: str
    source: str = Field(default=CLOUDEVENT_SOURCE)
    type: str = Field(default=CLOUDEVENT_TYPE)
    subject: str
    time: str
    datacontenttype: str = Field(default="application/json")
    data: dict[str, Any]


class TelemetryIngestResponse(BaseModel):
    """Response returned from POST /api/v2/open_notion/r07-telemetry-error-usage-metering-hook."""

    model_config = ConfigDict(extra="forbid")

    record: SloWindowRecord
    cloudevent: CloudEventEnvelope
    idempotent_replay: bool = False
    processing_overhead_ms: float = 0.0


class HealthStatusResponse(BaseModel):
    """Health and CPU overhead budget status for R07-F11."""

    model_config = ConfigDict(extra="forbid")

    status: str
    feature_id: str = Field(default=FEATURE_ID)
    contract_id: str = Field(default=CONTRACT_ID)
    contract_version: str = Field(default=CONTRACT_VERSION)
    exporter_mode: ExporterMode
    storage_ok: bool
    cpu_overhead_budget_pct: float
    observed_overhead_pct: float
