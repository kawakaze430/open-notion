from __future__ import annotations

import json
import hashlib
from datetime import date, datetime
from decimal import Decimal
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

CONTRACT_VERSION = "1.0.0"
SCHEMA_VERSION = "2026-Q1-v1"
DOMAIN_EVENT_TYPE = "com.strataiq.r07.clickhouse_s3_cold_storage_tiering.v1"
OTEL_CONTRACT_ID = "contracts.telemetry.otel.v1"
FLAGS_CONTRACT_ID = "contracts.flags.eval.v1"
ENTITY_TABLE_NAME = "open_notion_core_f04_state_f04"
BASE_ROUTE_PATH = "/api/v2/open_notion/clickhouse-s3-cold-storage-tiering"


class StorageTier(str, Enum):
    HOT = "hot"
    WARM = "warm"
    COLD_S3 = "cold_s3"
    ARCHIVE_GLACIER = "archive_glacier"


class StateStatus(str, Enum):
    PENDING = "pending"
    EVALUATING = "evaluating"
    COMPLETED = "completed"
    DEGRADED_COMPLETED = "degraded_completed"
    FAILED = "failed"


class InferenceMode(str, Enum):
    HYBRID_R38 = "hybrid_r38"
    DETERMINISTIC_HEURISTIC = "deterministic_heuristic"


class ConfidenceBand(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class PartitionTelemetryInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    partition_id: str = Field(..., min_length=1, max_length=128)
    database: str = Field(..., min_length=1, max_length=128)
    table: str = Field(..., min_length=1, max_length=128)
    size_bytes: int = Field(..., ge=0)
    row_count: int = Field(..., ge=0)
    age_days: float = Field(..., ge=0.0)
    queries_last_30d: int = Field(..., ge=0)
    compression_ratio: float = Field(default=4.0, gt=0.0)
    current_tier: StorageTier = StorageTier.HOT
    s3_bucket: str = Field(
        default="s3://open-notion-cold-tier",
        min_length=1,
        max_length=256,
    )
    source_log_excerpt: str = ""


class TieringPolicyConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    hot_max_age_days: int = Field(default=30, ge=0)
    warm_max_age_days: int = Field(default=90, ge=0)
    cold_s3_min_age_days: int = Field(default=90, ge=0)
    archive_min_age_days: int = Field(default=365, ge=0)
    min_size_bytes_for_s3: int = Field(default=10485760, ge=0)
    hot_cost_per_gb_month_usd: Decimal = Field(
        default=Decimal("0.1200"),
        ge=Decimal("0"),
    )
    s3_cold_cost_per_gb_month_usd: Decimal = Field(
        default=Decimal("0.0230"),
        ge=Decimal("0"),
    )
    archive_cost_per_gb_month_usd: Decimal = Field(
        default=Decimal("0.0040"),
        ge=Decimal("0"),
    )

    @model_validator(mode="after")
    def _validate_thresholds(self) -> TieringPolicyConfig:
        if self.warm_max_age_days < self.hot_max_age_days:
            raise ValueError("warm_max_age_days must be >= hot_max_age_days")
        if self.archive_min_age_days < self.cold_s3_min_age_days:
            raise ValueError("archive_min_age_days must be >= cold_s3_min_age_days")
        return self


class SourceSpanGrounding(BaseModel):
    span_id: str = Field(..., min_length=1)
    partition_id: str = Field(..., min_length=1)
    field_path: str = Field(..., min_length=1)
    excerpt: str
    start_offset: int = Field(..., ge=0)
    end_offset: int = Field(..., ge=0)
    content_sha256: str = Field(
        ...,
        min_length=64,
        max_length=64,
        pattern=r"^[0-9a-f]{64}$",
    )

    @model_validator(mode="after")
    def _validate_offsets(self) -> SourceSpanGrounding:
        if self.end_offset < self.start_offset:
            raise ValueError("end_offset must be >= start_offset")
        return self


class PartitionTieringDecision(BaseModel):
    partition_id: str
    database: str
    table: str
    current_tier: StorageTier
    recommended_tier: StorageTier
    raw_score: float = Field(..., ge=0.0, le=1.0)
    calibrated_confidence: float = Field(..., ge=0.0, le=1.0)
    confidence_band: ConfidenceBand
    estimated_monthly_savings_usd: Decimal
    clickhouse_ttl_sql: str
    rationale: str
    source_spans: list[SourceSpanGrounding]


class TieringAnalysisRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    request_batch_id: str = Field(..., min_length=1, max_length=128)
    partitions: list[PartitionTelemetryInput] = Field(
        ...,
        min_length=1,
        max_length=500,
    )
    policy: TieringPolicyConfig = Field(default_factory=TieringPolicyConfig)
    webhook_url: str | None = None
    webhook_secret: str | None = None
    prefer_r38_router: bool = True
    stream: bool = False


class TieringAnalysisResult(BaseModel):
    tenant_id: str
    request_batch_id: str
    inference_mode: InferenceMode
    decisions: list[PartitionTieringDecision]
    total_partitions_evaluated: int = Field(..., ge=0)
    cold_s3_candidates: int = Field(..., ge=0)
    total_estimated_monthly_savings_usd: Decimal
    mean_calibrated_confidence: float = Field(..., ge=0.0, le=1.0)
    schema_compliance_pct: float = Field(..., ge=0.0, le=100.0)
    result_checksum: str = Field(
        ...,
        min_length=64,
        max_length=64,
        pattern=r"^[0-9a-f]{64}$",
    )


class StateTransitionRecord(BaseModel):
    from_status: StateStatus | None
    to_status: StateStatus
    timestamp: str
    previous_audit_checksum: str
    audit_checksum: str
    reason: str


class OpenNotionCoreF04StateRecord(BaseModel):
    id: str
    tenant_id: str
    idempotency_key: str
    status: StateStatus
    payload_json: dict[str, Any]
    payload_sha256: str
    audit_checksum: str
    previous_audit_checksum: str
    version: int = Field(default=1, ge=1)
    degraded_fallback_used: bool = False
    correlation_id: str
    transitions: list[StateTransitionRecord]
    created_at: str
    updated_at: str


class DomainEventEnvelope(BaseModel):
    specversion: str = "1.0"
    id: str
    source: str = "open-notion/core/clickhouse"
    type: str = DOMAIN_EVENT_TYPE
    subject: str
    time: str
    tenant_id: str
    correlation_id: str
    audit_checksum: str
    data: dict[str, Any]


class StructuredErrorEnvelope(BaseModel):
    code: str
    message: str
    retryable: bool
    degraded_fallback_used: bool
    correlation_id: str
    details: dict[str, Any] = Field(default_factory=dict)


class OTelSpanRecord(BaseModel):
    contract_id: str = OTEL_CONTRACT_ID
    trace_id: str
    span_id: str
    name: str
    tenant_id: str
    correlation_id: str
    status: str
    duration_ms: float
    attributes: dict[str, Any]
    timestamp: str


class FlagEvalResult(BaseModel):
    contract_id: str = FLAGS_CONTRACT_ID
    flag_key: str
    tenant_id: str
    enabled: bool
    variant: str
    reason: str
    evaluated_at: str


class WebhookDeliveryReceipt(BaseModel):
    webhook_url: str
    delivered: bool
    status_code: int | None
    signature_sha256: str
    attempts: int
    error: str | None = None


class TieringExecutionResponse(BaseModel):
    record_id: str
    tenant_id: str
    idempotency_key: str
    status: StateStatus
    replayed: bool
    degraded_fallback_used: bool
    correlation_id: str
    audit_checksum: str
    result: TieringAnalysisResult
    domain_event: DomainEventEnvelope
    webhook_receipt: WebhookDeliveryReceipt | None = None
    latency_ms: float


def _normalize_for_json(obj: Any) -> Any:
    if isinstance(obj, BaseModel):
        return _normalize_for_json(obj.model_dump(mode="json"))
    if isinstance(obj, Enum):
        return obj.value
    if isinstance(obj, Decimal):
        return format(obj, "f")
    if isinstance(obj, (datetime, date)):
        return obj.isoformat()
    if isinstance(obj, dict):
        return {str(k): _normalize_for_json(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_normalize_for_json(item) for item in obj]
    if isinstance(obj, set):
        return sorted(_normalize_for_json(item) for item in obj)
    return obj


def canonical_json_bytes(obj: Any) -> bytes:
    normalized = _normalize_for_json(obj)
    serialized = json.dumps(
        normalized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return serialized.encode("utf-8")


def compute_sha256_hex(data: bytes | str) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def compute_audit_checksum(
    tenant_id: str,
    idempotency_key: str,
    status: StateStatus,
    payload_sha256: str,
    previous_audit_checksum: str,
    version: int,
) -> str:
    envelope = {
        "tenant_id": tenant_id,
        "idempotency_key": idempotency_key,
        "status": status.value,
        "payload_sha256": payload_sha256,
        "previous_audit_checksum": previous_audit_checksum,
        "version": version,
    }
    return compute_sha256_hex(canonical_json_bytes(envelope))


class TieringError(Exception):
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
        self.message = message
        self.code = code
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


class IdempotencyConflictError(TieringError):
    def __init__(
        self,
        message: str = "Idempotency key reused with a different request payload.",
        *,
        correlation_id: str = "",
        degraded_fallback_used: bool = False,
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


class ProviderUnavailableError(TieringError):
    def __init__(
        self,
        message: str = "Downstream scoring or persistence provider unavailable.",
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


class IntegrityVerificationError(TieringError):
    def __init__(
        self,
        message: str = "Record audit checksum or payload integrity verification failed.",
        *,
        correlation_id: str = "",
        degraded_fallback_used: bool = False,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            message,
            code="OWN14_INTEGRITY_ERROR",
            http_status=422,
            retryable=False,
            degraded_fallback_used=degraded_fallback_used,
            correlation_id=correlation_id,
            details=details,
        )


class RecordNotFoundError(TieringError):
    def __init__(
        self,
        message: str = "Requested ClickHouse tiering state record was not found.",
        *,
        correlation_id: str = "",
        degraded_fallback_used: bool = False,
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


class InvalidStateTransitionError(TieringError):
    def __init__(
        self,
        message: str = "Invalid state transition requested for tiering record.",
        *,
        correlation_id: str = "",
        degraded_fallback_used: bool = False,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            message,
            code="OWN14_INVALID_TRANSITION",
            http_status=409,
            retryable=False,
            degraded_fallback_used=degraded_fallback_used,
            correlation_id=correlation_id,
            details=details,
        )
