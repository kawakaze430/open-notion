from __future__ import annotations

import json
import hashlib
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

FEATURE_ID = "R07-F07"
FEATURE_NAME = "Zero-PII Edge Ingress Scrubbing"
OWNERSHIP_DOMAIN = "OWN-14"
OWNERSHIP_ROLE = "CANONICAL-OWNER"
CONTRACT_FREEZE_WINDOW = "Q1-27"
CONTRACT_TELEMETRY = "contracts.telemetry.otel.v1"
CONTRACT_FLAGS = "contracts.flags.eval.v1"

BASE_ROUTE_PATH = "/api/v2/open_notion/zero-pii-edge-ingress-scrubbing"
DOMAIN_EVENT_TYPE = "com.strataiq.r07.zero_pii_edge_ingress_scrubbing.v1"
CLOUDEVENTS_SPEC_VERSION = "1.0"

ENTITY_TABLE_NAME = "open_notion_core_f07_state_f07"
QUEUE_TABLE_NAME = "open_notion_core_f07_delivery_queue"

DEFAULT_CONNECT_TIMEOUT_MS = 1500
DEFAULT_READ_TIMEOUT_MS = 5000
DEFAULT_OVERALL_TIMEOUT_MS = 30000
DEFAULT_MAX_RETRIES = 3

CIRCUIT_FAILURE_THRESHOLD = 5
CIRCUIT_WINDOW_SECONDS = 30.0
CIRCUIT_PROBE_SECONDS = 15.0
OTEL_BUFFER_MAXLEN = 1000
GENESIS_CHECKSUM = "GENESIS"


class ScrubbingStatus(StrEnum):
    PENDING = "PENDING"
    SCRUBBING = "SCRUBBING"
    ENQUEUED = "ENQUEUED"
    COMPLETED = "COMPLETED"
    DEGRADED_COMPLETED = "DEGRADED_COMPLETED"
    FAILED = "FAILED"


class PiiCategory(StrEnum):
    EMAIL = "EMAIL"
    PHONE = "PHONE"
    SSN = "SSN"
    CREDIT_CARD = "CREDIT_CARD"
    IPV4 = "IPV4"
    IPV6 = "IPV6"
    BEARER_TOKEN = "BEARER_TOKEN"
    API_KEY = "API_KEY"


class RedactionMode(StrEnum):
    REDACT = "REDACT"
    PSEUDONYMIZE = "PSEUDONYMIZE"


class DeliveryStatus(StrEnum):
    PENDING = "PENDING"
    DELIVERED = "DELIVERED"
    DEGRADED_QUEUED = "DEGRADED_QUEUED"
    FAILED = "FAILED"


class CircuitState(StrEnum):
    CLOSED = "CLOSED"
    OPEN = "OPEN"
    HALF_OPEN = "HALF_OPEN"


def canonical_json_bytes(value: Any) -> bytes:
    """Serialize any JSON-compatible object deterministically to UTF-8 bytes."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    ).encode("utf-8")


def compute_sha256_hex(data: bytes | str) -> str:
    """Return lowercase hexadecimal SHA-256 digest for bytes or UTF-8 string."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def compute_audit_checksum(
    previous_checksum: str,
    record_id: str,
    tenant_id: str,
    status: str,
    payload_digest: str,
) -> str:
    """Compute a chained SHA-256 checksum for an auditable state transition."""
    material = {
        "previous_checksum": previous_checksum,
        "record_id": record_id,
        "tenant_id": tenant_id,
        "status": status,
        "payload_digest": payload_digest,
    }
    return compute_sha256_hex(canonical_json_bytes(material))


class ZeroPiiError(Exception):
    """Base typed exception for Zero-PII Edge Ingress Scrubbing."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str = "OWN14_INTERNAL_ERROR",
        status_code: int = 500,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.error_code = error_code
        self.status_code = status_code
        self.details: dict[str, Any] = dict(details) if details else {}

    def to_dict(self) -> dict[str, Any]:
        return {
            "error_code": self.error_code,
            "message": self.message,
            "status_code": self.status_code,
            "details": self.details,
        }


class IdempotencyConflictError(ZeroPiiError):
    """Raised when an Idempotency-Key is reused with a different request payload."""

    def __init__(
        self,
        message: str = "Idempotency-Key already used with a different request payload.",
        *,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            message,
            error_code="OWN14_IDEMPOTENCY_CONFLICT",
            status_code=409,
            details=details,
        )


class ValidationFailedError(ZeroPiiError):
    """Raised on strict schema or header validation failures."""

    def __init__(
        self,
        message: str = "Request validation failed.",
        *,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            message,
            error_code="OWN14_VALIDATION_ERROR",
            status_code=422,
            details=details,
        )


class ProviderUnavailableError(ZeroPiiError):
    """Raised when a downstream target or primary store is unavailable in strict mode."""

    def __init__(
        self,
        message: str = "Downstream provider or primary store is unavailable.",
        *,
        error_code: str = "OWN14_PROVIDER_UNAVAILABLE",
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            message,
            error_code=error_code,
            status_code=503,
            details=details,
        )


class CircuitOpenError(ProviderUnavailableError):
    """Raised when a downstream target's circuit breaker is open."""

    def __init__(
        self,
        target_id: str,
        *,
        details: dict[str, Any] | None = None,
    ) -> None:
        merged = {"target_id": target_id}
        if details:
            merged.update(details)
        super().__init__(
            f"Circuit breaker is open for target '{target_id}'.",
            error_code="OWN14_PROVIDER_UNAVAILABLE",
            details=merged,
        )


class RecordNotFoundError(ZeroPiiError):
    """Raised when a requested scrubbing record does not exist in the tenant scope."""

    def __init__(
        self,
        record_id: str,
        *,
        details: dict[str, Any] | None = None,
    ) -> None:
        merged = {"record_id": record_id}
        if details:
            merged.update(details)
        super().__init__(
            f"Record '{record_id}' was not found.",
            error_code="OWN14_RECORD_NOT_FOUND",
            status_code=404,
            details=merged,
        )


class IntegrityVerificationError(ZeroPiiError):
    """Raised when a stored record fails chained SHA-256 integrity verification."""

    def __init__(
        self,
        message: str = "Audit checksum integrity verification failed.",
        *,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            message,
            error_code="OWN14_INTEGRITY_MISMATCH",
            status_code=409,
            details=details,
        )


class DownstreamTarget(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_id: str = Field(..., min_length=1, max_length=128, pattern=r"^[a-zA-Z0-9._:-]+$")
    endpoint_url: str = Field(..., min_length=8, max_length=2048)
    timeout_ms: int = Field(
        default=DEFAULT_READ_TIMEOUT_MS,
        ge=100,
        le=DEFAULT_OVERALL_TIMEOUT_MS,
    )

    @field_validator("endpoint_url")
    @classmethod
    def _validate_endpoint_url(cls, value: str) -> str:
        if not (value.startswith("https://") or value.startswith("http://")):
            raise ValueError("endpoint_url must start with http:// or https://")
        return value


class ScrubIngressRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source: str = Field(default="/edge/ingress", min_length=1, max_length=256)
    subject: str = Field(default="ingress.event", min_length=1, max_length=256)
    payload: dict[str, Any] = Field(...)
    redaction_mode: RedactionMode = Field(default=RedactionMode.REDACT)
    targets: list[DownstreamTarget] = Field(default_factory=list, max_length=32)
    allow_degraded_fallback: bool = Field(default=True)
    stream: bool = Field(default=False)
    metadata: dict[str, str] = Field(default_factory=dict)

    @field_validator("targets")
    @classmethod
    def _validate_unique_targets(
        cls,
        value: list[DownstreamTarget],
    ) -> list[DownstreamTarget]:
        seen: set[str] = set()
        for target in value:
            if target.target_id in seen:
                raise ValueError(f"Duplicate target_id '{target.target_id}' in targets")
            seen.add(target.target_id)
        return value


class RedactionEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    field_path: str = Field(..., min_length=1)
    category: PiiCategory
    count: int = Field(..., ge=1)
    mode: RedactionMode


class ScrubbingReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    total_redactions: int = Field(..., ge=0)
    counts_by_category: dict[str, int] = Field(default_factory=dict)
    redacted_paths: list[str] = Field(default_factory=list)
    entries: list[RedactionEntry] = Field(default_factory=list)
    scrub_duration_ms: float = Field(..., ge=0.0)


class TargetDeliveryResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_id: str
    delivery_key: str
    status: DeliveryStatus
    attempts: int = Field(..., ge=0)
    circuit_state: CircuitState
    latency_ms: float = Field(..., ge=0.0)
    error_code: str | None = None


class AuditTransition(BaseModel):
    model_config = ConfigDict(extra="forbid")

    from_status: str
    to_status: str
    timestamp: str
    payload_digest: str
    previous_checksum: str
    audit_checksum: str


class CloudEventEnvelope(BaseModel):
    model_config = ConfigDict(extra="forbid")

    specversion: str = Field(default=CLOUDEVENTS_SPEC_VERSION)
    id: str
    source: str
    type: str = Field(default=DOMAIN_EVENT_TYPE)
    subject: str
    time: str
    datacontenttype: str = Field(default="application/json")
    tenantid: str
    idempotencykey: str
    data: dict[str, Any]


class ScrubRecordResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    tenant_id: str
    idempotency_key: str
    status: ScrubbingStatus
    audit_checksum: str
    request_fingerprint: str
    scrubbed_payload: dict[str, Any]
    scrubbing_report: ScrubbingReport
    deliveries: list[TargetDeliveryResult] = Field(default_factory=list)
    cloud_event: CloudEventEnvelope
    audit_trail: list[AuditTransition] = Field(default_factory=list)
    replayed: bool = False
    degraded: bool = False
    dispatch_lag_ms: float = Field(default=0.0, ge=0.0)
    created_at: str
    updated_at: str


class IntegrityVerificationResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    record_id: str
    tenant_id: str
    valid: bool
    expected_checksum: str
    stored_checksum: str
    transitions_verified: int = Field(..., ge=0)
    reason: str | None = None


class HealthStatusResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: str
    feature_id: str = Field(default=FEATURE_ID)
    ownership_domain: str = Field(default=OWNERSHIP_DOMAIN)
    storage_backend: str
    otel_buffered_spans: int = Field(..., ge=0)
    feature_flags: dict[str, bool] = Field(default_factory=dict)
    target_circuits: dict[str, dict[str, Any]] = Field(default_factory=dict)
