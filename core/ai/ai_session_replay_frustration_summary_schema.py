from __future__ import annotations

import json
import hashlib
from datetime import UTC, datetime
from enum import Enum
from typing import Any, Final

from pydantic import BaseModel, ConfigDict, Field

FEATURE_ID: Final[str] = "R07-F05"
OWNER_ID: Final[str] = "OWN-14"
FROZEN_QUARTER: Final[str] = "Q1-27"
OWNERSHIP_MODE: Final[str] = "CANONICAL-OWNER"
SCHEMA_VERSION: Final[str] = "1.0.0"

BASE_ROUTE_PATH: Final[str] = "/api/v2/open_notion/ai-session-replay-frustration-summary"
DOMAIN_EVENT_TYPE: Final[str] = "com.strataiq.r07.ai_session_replay_frustration_summary.v1"
ENTITY_TABLE_NAME: Final[str] = "open_notion_core_f05_state_f05"

OTEL_CONTRACT_ID: Final[str] = "contracts.telemetry.otel.v1"
FLAGS_CONTRACT_ID: Final[str] = "contracts.flags.eval.v1"
OTEL_BUFFER_MAXLEN: Final[int] = 1000

CONNECT_TIMEOUT_MS: Final[int] = 1500
READ_TIMEOUT_MS: Final[int] = 5000
TOTAL_TIMEOUT_MS: Final[int] = 30000
MAX_RETRIES: Final[int] = 3
CIRCUIT_FAILURE_THRESHOLD: Final[int] = 5
CIRCUIT_RECOVERY_SECONDS: Final[float] = 30.0
HEALTHZ_PROBE_INTERVAL_SECONDS: Final[float] = 15.0


class SummaryStatus(str, Enum):
    PENDING = "PENDING"
    VERIFYING = "VERIFYING"
    COMPLETED = "COMPLETED"
    DEGRADED_COMPLETED = "DEGRADED_COMPLETED"
    FAILED = "FAILED"


class FrustrationSeverity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class SignalType(str, Enum):
    RAGE_CLICKS = "rage_clicks"
    DEAD_CLICKS = "dead_clicks"
    ERROR_SPIKES = "error_spikes"
    THRASHING_NAVIGATION = "thrashing_navigation"
    FORM_ABANDONMENT = "form_abandonment"
    LATENCY_STALLS = "latency_stalls"


class RuleOperator(str, Enum):
    GT = "gt"
    GTE = "gte"
    LT = "lt"
    LTE = "lte"
    EQ = "eq"


class SignatureAlgorithm(str, Enum):
    ED25519 = "ed25519"
    HMAC_SHA256 = "hmac-sha256"


def utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def canonical_json_bytes(payload: Any) -> bytes:
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    ).encode("utf-8")


def compute_sha256_hex(data: bytes | str) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def compute_audit_checksum(
    *,
    tenant_id: str,
    record_id: str,
    status: str,
    payload_hash: str,
    previous_checksum: str = "",
) -> str:
    material = {
        "payload_hash": payload_hash,
        "previous_checksum": previous_checksum,
        "record_id": record_id,
        "status": status,
        "tenant_id": tenant_id,
    }
    return compute_sha256_hex(canonical_json_bytes(material))


class FrustrationError(Exception):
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
        self.details: dict[str, Any] = details if details is not None else {}

    def to_dict(self) -> dict[str, Any]:
        return {
            "error": {
                "code": self.code,
                "message": self.message,
                "status_code": self.status_code,
                "details": self.details,
            }
        }


class FrustrationValidationError(FrustrationError):
    def __init__(
        self,
        message: str,
        *,
        code: str = "OWN14_VALIDATION_ERROR",
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message, code=code, status_code=422, details=details)


class CyclicDAGError(FrustrationValidationError):
    def __init__(self, message: str, *, cycle_nodes: list[str] | None = None) -> None:
        super().__init__(
            message,
            code="OWN14_CYCLIC_DAG",
            details={"cycle_nodes": cycle_nodes if cycle_nodes is not None else []},
        )


class IdempotencyConflictError(FrustrationError):
    def __init__(self, message: str, *, idempotency_key: str) -> None:
        super().__init__(
            message,
            code="OWN14_IDEMPOTENCY_CONFLICT",
            status_code=409,
            details={"idempotency_key": idempotency_key},
        )


class RecordNotFoundError(FrustrationError):
    def __init__(self, record_id: str) -> None:
        super().__init__(
            f"Record '{record_id}' was not found for tenant.",
            code="OWN14_NOT_FOUND",
            status_code=404,
            details={"record_id": record_id},
        )


class ProviderUnavailableError(FrustrationError):
    def __init__(self, message: str, *, reason: str = "provider_unavailable") -> None:
        super().__init__(
            message,
            code="OWN14_PROVIDER_UNAVAILABLE",
            status_code=503,
            details={"reason": reason},
        )


class IntegrityVerificationError(FrustrationError):
    def __init__(self, message: str, *, record_id: str) -> None:
        super().__init__(
            message,
            code="OWN14_INTEGRITY_VIOLATION",
            status_code=422,
            details={"record_id": record_id},
        )


class FrustrationSignals(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rage_clicks: int = Field(default=0, ge=0, le=10000)
    dead_clicks: int = Field(default=0, ge=0, le=10000)
    error_spikes: int = Field(default=0, ge=0, le=10000)
    thrashing_navigation: int = Field(default=0, ge=0, le=10000)
    form_abandonment: int = Field(default=0, ge=0, le=1000)
    latency_stalls: int = Field(default=0, ge=0, le=10000)
    session_duration_ms: int = Field(default=60000, ge=0, le=86400000)
    page_url: str = Field(default="/", min_length=1, max_length=2048)

    def get_signal_value(self, signal: SignalType) -> float:
        mapping: dict[SignalType, float] = {
            SignalType.RAGE_CLICKS: float(self.rage_clicks),
            SignalType.DEAD_CLICKS: float(self.dead_clicks),
            SignalType.ERROR_SPIKES: float(self.error_spikes),
            SignalType.THRASHING_NAVIGATION: float(self.thrashing_navigation),
            SignalType.FORM_ABANDONMENT: float(self.form_abandonment),
            SignalType.LATENCY_STALLS: float(self.latency_stalls),
        }
        return mapping[signal]


class DAGRuleNode(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rule_id: str = Field(min_length=1, max_length=64, pattern=r"^[a-zA-Z0-9_.-]+$")
    signal: SignalType
    operator: RuleOperator = RuleOperator.GTE
    threshold: float = Field(ge=0.0)
    weight: float = Field(ge=0.0, le=1.0)
    depends_on: list[str] = Field(default_factory=list)
    description: str = Field(default="", max_length=256)


class FrustrationSummaryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = Field(default=SCHEMA_VERSION, pattern=r"^\d+\.\d+\.\d+$")
    session_id: str = Field(min_length=1, max_length=128)
    signals: FrustrationSignals
    rules: list[DAGRuleNode] = Field(default_factory=list, max_length=64)
    strict_provider: bool = False
    stream: bool = False
    metadata: dict[str, str] = Field(default_factory=dict)


class RuleEvaluationTrace(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rule_id: str
    signal: SignalType
    observed_value: float
    threshold: float
    operator: RuleOperator
    matched: bool
    contribution: float = Field(ge=0.0, le=1.0)
    depends_on: list[str]


class CryptoVerificationProof(BaseModel):
    model_config = ConfigDict(extra="forbid")

    algorithm: SignatureAlgorithm
    payload_sha256: str = Field(min_length=64, max_length=64)
    signature_hex: str = Field(min_length=64, max_length=256)
    key_id: str = Field(min_length=1, max_length=64)
    verified: bool


class StateTransitionEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    from_status: SummaryStatus | None
    to_status: SummaryStatus
    timestamp: str
    audit_checksum: str = Field(min_length=64, max_length=64)


class FrustrationSummaryPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_id: str
    request_fingerprint: str = Field(min_length=64, max_length=64)
    frustration_score: float = Field(ge=0.0, le=1.0)
    severity: FrustrationSeverity
    matched_rules: list[str]
    topological_order: list[str]
    rule_traces: list[RuleEvaluationTrace]
    summary_text: str
    crypto_proof: CryptoVerificationProof
    transitions: list[StateTransitionEntry]
    degraded: bool = False
    fallback_reason: str | None = None


class FrustrationSummaryRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    tenant_id: str
    idempotency_key: str
    schema_version: str = SCHEMA_VERSION
    domain_event_type: str = DOMAIN_EVENT_TYPE
    status: SummaryStatus
    payload: FrustrationSummaryPayload
    audit_checksum: str = Field(min_length=64, max_length=64)
    created_at: str
    updated_at: str
    cache_hit: bool = False


class CheckVerificationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    record_id: str = Field(min_length=1, max_length=128)


class CheckVerificationResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    record_id: str
    tenant_id: str
    valid: bool
    cache_hit: bool
    algorithm: SignatureAlgorithm
    audit_checksum: str
    latency_ms: float = Field(ge=0.0)


class DomainEventEnvelope(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: str
    event_type: str = DOMAIN_EVENT_TYPE
    schema_version: str = SCHEMA_VERSION
    tenant_id: str
    record_id: str
    status: SummaryStatus
    timestamp: str
    data: dict[str, Any]


class HealthzResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: str
    feature_id: str = FEATURE_ID
    owner_id: str = OWNER_ID
    circuit_state: str
    fallback_store_ok: bool
    last_probe_at: str
    cache_entries: int = Field(ge=0)
    otel_spans_buffered: int = Field(ge=0)
