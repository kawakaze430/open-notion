from __future__ import annotations

import json
import hashlib
from collections.abc import Mapping
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .contracts import CONTRACT_ID, CONTRACT_VERSION, FEATURE_ID

GENESIS_HASH: str = "0" * 64


class DLPAction(str, Enum):
    """DLP enforcement action for ingress and egress scanning."""

    ALLOW = "ALLOW"
    AUDIT = "AUDIT"
    REDACT = "REDACT"
    BLOCK = "BLOCK"


class DLPStage(str, Enum):
    """Pipeline stage where DLP scanning occurred."""

    INGRESS = "INGRESS"
    EGRESS = "EGRESS"


class DLPCategory(str, Enum):
    """Supported deterministic DLP detection categories."""

    API_KEY = "API_KEY"
    EMAIL = "EMAIL"
    SSN = "SSN"
    CREDIT_CARD = "CREDIT_CARD"
    PROMPT_INJECTION = "PROMPT_INJECTION"


class RoutingStatus(str, Enum):
    """Final execution state of a routed AI completion trace."""

    COMPLETED = "COMPLETED"
    BLOCKED_DLP = "BLOCKED_DLP"
    DEGRADED_FALLBACK = "DEGRADED_FALLBACK"
    FAILED = "FAILED"


class CircuitState(str, Enum):
    """Per-provider circuit breaker state."""

    CLOSED = "CLOSED"
    OPEN = "OPEN"
    HALF_OPEN = "HALF_OPEN"


def canonical_json(payload: Any) -> str:
    """Serialize payload deterministically for hashing and idempotency fingerprinting."""
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        default=str,
    )


def sha256_hex(data: str | bytes) -> str:
    """Return lowercase hex SHA-256 digest."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def compute_payload_fingerprint(payload: Mapping[str, Any]) -> str:
    """Compute a deterministic SHA-256 fingerprint for a request payload."""
    return sha256_hex(canonical_json(payload))


def compute_chain_hash(previous_hash: str, record_payload: Mapping[str, Any]) -> str:
    """Compute SHA-256 hash-chain link over previous_hash and canonical record payload."""
    material = f"{previous_hash}:{canonical_json(record_payload)}"
    return sha256_hex(material)


class RouterDomainError(Exception):
    """Base domain exception mapped to structured HTTP error responses."""

    status_code: int = 500
    error_code: str = "ROUTER_INTERNAL_ERROR"

    def __init__(
        self,
        message: str,
        *,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.details: dict[str, Any] = details or {}


class RouterValidationError(RouterDomainError):
    status_code: int = 400
    error_code: str = "ROUTER_VALIDATION_ERROR"


class RouterTenantIsolationError(RouterDomainError):
    status_code: int = 403
    error_code: str = "TENANT_ISOLATION_VIOLATION"


class RouterNotFoundError(RouterDomainError):
    status_code: int = 404
    error_code: str = "ROUTING_TRACE_NOT_FOUND"


class IdempotencyConflictError(RouterDomainError):
    status_code: int = 409
    error_code: str = "IDEMPOTENCY_KEY_CONFLICT"


class DLPBlockedError(RouterDomainError):
    status_code: int = 422
    error_code: str = "DLP_GUARDRAIL_BLOCKED"

    def __init__(
        self,
        message: str,
        *,
        trace: RoutingTraceRecord | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message, details=details)
        self.trace = trace


class ProviderUnavailableError(RouterDomainError):
    status_code: int = 503
    error_code: str = "NO_HEALTHY_PROVIDER_AVAILABLE"


class ModelCandidate(BaseModel):
    """Describes an AI model endpoint participating in Pareto frontier selection."""

    model_config = ConfigDict(extra="forbid")

    provider_id: str = Field(min_length=1)
    model_id: str = Field(min_length=1)
    cost_per_1k_tokens: float = Field(ge=0.0)
    latency_ms: float = Field(gt=0.0)
    quality_score: float = Field(ge=0.0, le=1.0)
    max_context_tokens: int = Field(default=128000, ge=256)
    supports_streaming: bool = True
    local_fallback: bool = False

    @property
    def qualified_name(self) -> str:
        return f"{self.provider_id}/{self.model_id}"


class PolicyWeights(BaseModel):
    """Tenant scoring weights for cost, latency, and quality along the Pareto frontier."""

    model_config = ConfigDict(extra="forbid")

    cost_weight: float = Field(default=0.35, ge=0.0)
    latency_weight: float = Field(default=0.30, ge=0.0)
    quality_weight: float = Field(default=0.35, ge=0.0)

    @model_validator(mode="after")
    def _validate_positive_sum(self) -> PolicyWeights:
        if (self.cost_weight + self.latency_weight + self.quality_weight) <= 0.0:
            msg = "At least one policy weight must be greater than zero"
            raise ValueError(msg)
        return self


class RoutingPolicy(BaseModel):
    """Per-request routing constraints and DLP enforcement policy."""

    model_config = ConfigDict(extra="forbid")

    weights: PolicyWeights = Field(default_factory=PolicyWeights)
    max_cost_per_1k_tokens: float | None = Field(default=None, ge=0.0)
    max_latency_ms: float | None = Field(default=None, gt=0.0)
    min_quality_score: float = Field(default=0.0, ge=0.0, le=1.0)
    dlp_mode: DLPAction = DLPAction.REDACT
    block_prompt_injection: bool = True
    allow_local_fallback: bool = True
    preferred_providers: list[str] = Field(default_factory=list)


class ChatMessage(BaseModel):
    """OpenAI-compatible chat message."""

    model_config = ConfigDict(extra="forbid")

    role: str = Field(min_length=1, max_length=32)
    content: str = Field(min_length=1)


class RouterRequest(BaseModel):
    """Inbound routing request conforming to contracts.ai.router.openai.v1."""

    model_config = ConfigDict(extra="forbid")

    messages: list[ChatMessage] = Field(min_length=1)
    max_tokens: int = Field(default=512, ge=1, le=32768)
    temperature: float = Field(default=0.2, ge=0.0, le=2.0)
    stream: bool = False
    policy: RoutingPolicy = Field(default_factory=RoutingPolicy)
    contract_version: str = Field(default=CONTRACT_VERSION)
    metadata: dict[str, Any] = Field(default_factory=dict)


class DLPFinding(BaseModel):
    """Single deterministic DLP match detected on ingress or egress."""

    model_config = ConfigDict(extra="forbid")

    category: DLPCategory
    stage: DLPStage
    action_taken: DLPAction
    rule_id: str
    redacted_preview: str
    span_start: int = Field(ge=0)
    span_end: int = Field(ge=0)
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)


class DLPScanResult(BaseModel):
    """Outcome of a single DLP scan pass."""

    model_config = ConfigDict(extra="forbid")

    stage: DLPStage
    action: DLPAction
    sanitized_text: str
    findings: list[DLPFinding] = Field(default_factory=list)
    scan_duration_ms: float = Field(ge=0.0)


class ParetoEvaluation(BaseModel):
    """Summary of Pareto frontier filtering and candidate scoring."""

    model_config = ConfigDict(extra="forbid")

    total_candidates: int = Field(ge=0)
    eligible_candidates: int = Field(ge=0)
    frontier_models: list[str] = Field(default_factory=list)
    dominated_models: list[str] = Field(default_factory=list)
    selected_provider: str
    selected_model: str
    composite_score: float = Field(ge=0.0)


class FailoverAttempt(BaseModel):
    """Audit record of an individual provider invocation attempt."""

    model_config = ConfigDict(extra="forbid")

    provider_id: str
    model_id: str
    success: bool
    error: str | None = None
    latency_ms: float = Field(default=0.0, ge=0.0)


class RoutingTraceRecord(BaseModel):
    """Persisted tamper-evident routing trace stored in open_notion_ai_routing_traces_f10."""

    model_config = ConfigDict(extra="forbid")

    record_id: str
    tenant_id: str
    subject: str
    feature_id: str = FEATURE_ID
    contract_id: str = CONTRACT_ID
    contract_version: str = CONTRACT_VERSION
    status: RoutingStatus
    idempotency_key: str | None = None
    request_fingerprint: str
    selected_provider: str
    selected_model: str
    pareto_evaluation: ParetoEvaluation
    ingress_dlp: DLPScanResult
    egress_dlp: DLPScanResult | None = None
    response_content: str
    failover_attempts: list[FailoverAttempt] = Field(default_factory=list)
    router_overhead_ms: float = Field(ge=0.0)
    total_latency_ms: float = Field(ge=0.0)
    estimated_cost_usd: float = Field(ge=0.0)
    degraded_mode: bool = False
    created_at: str
    previous_hash: str
    chain_hash: str
    cloudevent: dict[str, Any]

    def audit_payload(self) -> dict[str, Any]:
        """Return the canonical subset hashed into the tamper-evident audit chain."""
        return {
            "record_id": self.record_id,
            "tenant_id": self.tenant_id,
            "subject": self.subject,
            "feature_id": self.feature_id,
            "contract_id": self.contract_id,
            "contract_version": self.contract_version,
            "status": self.status.value,
            "idempotency_key": self.idempotency_key,
            "request_fingerprint": self.request_fingerprint,
            "selected_provider": self.selected_provider,
            "selected_model": self.selected_model,
            "pareto_evaluation": self.pareto_evaluation.model_dump(mode="json"),
            "ingress_dlp": self.ingress_dlp.model_dump(mode="json"),
            "egress_dlp": self.egress_dlp.model_dump(mode="json") if self.egress_dlp else None,
            "response_content": self.response_content,
            "failover_attempts": [a.model_dump(mode="json") for a in self.failover_attempts],
            "degraded_mode": self.degraded_mode,
            "created_at": self.created_at,
        }


class AuditVerificationResult(BaseModel):
    """Result of verifying a tenant's SHA-256 hash-chained audit trail."""

    model_config = ConfigDict(extra="forbid")

    record_id: str
    tenant_id: str
    valid: bool
    checked_records: int = Field(ge=0)
    expected_hash: str
    actual_hash: str
    tampered_record_ids: list[str] = Field(default_factory=list)
    verified_at: str


class HealthStatusResponse(BaseModel):
    """Health and telemetry snapshot returned by /healthz/."""

    model_config = ConfigDict(extra="forbid")

    status: str
    feature_id: str = FEATURE_ID
    contract_id: str = CONTRACT_ID
    contract_version: str = CONTRACT_VERSION
    degraded_mode: bool
    sqlite_ok: bool
    providers: dict[str, Any]
    metrics: dict[str, Any]
