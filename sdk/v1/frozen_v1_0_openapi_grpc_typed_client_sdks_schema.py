"""Pydantic v2 schemas, StrEnum types, canonical JSON/SHA-256 helpers, and domain exceptions."""

from __future__ import annotations

import json
import hashlib
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .contracts import CLOUDEVENT_SOURCE, CLOUDEVENT_TYPE, FROZEN_API_VERSION, GATEWAY_AUTH_SLA_MS


class GrantStatus(StrEnum):
    """Lifecycle states of a scoped API key grant."""

    ACTIVE = "active"
    ROTATED = "rotated"
    REVOKED = "revoked"
    EXPIRED = "expired"


class SDKLanguage(StrEnum):
    """Supported schema-first typed client SDK target languages."""

    PYTHON = "python"
    TYPESCRIPT = "typescript"
    GO = "go"


class ProtocolKind(StrEnum):
    """Frozen v1.0 wire protocol descriptor types."""

    OPENAPI_3_1 = "openapi_3_1"
    GRPC_PROTO3 = "grpc_proto3"


class OperationAction(StrEnum):
    """Audit trail action identifiers."""

    MINT = "grant.mint"
    ROTATE = "grant.rotate"
    REVOKE = "grant.revoke"
    SCOPE_CHECK = "gateway.scope_check"
    GENERATE_SDK = "sdk.generate"
    VERIFY_AUDIT = "audit.verify"


class StoreMode(StrEnum):
    """Active persistence backend mode."""

    PRIMARY = "primary"
    DEGRADED_SQLITE = "degraded_sqlite"


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format with Z suffix."""
    return datetime.now(tz=UTC).isoformat().replace("+00:00", "Z")


def canonical_json(payload: Any) -> str:
    """Serialize payload into deterministic canonical JSON."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def sha256_hex(data: str | bytes) -> str:
    """Compute lowercase hexadecimal SHA-256 digest."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def canonical_sha256(payload: Any) -> str:
    """Compute SHA-256 digest of the canonical JSON representation of payload."""
    return sha256_hex(canonical_json(payload))


class DomainError(Exception):
    """Base domain exception with structured HTTP mapping metadata."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "DOMAIN_ERROR",
        status_code: int = 400,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.status_code = status_code
        self.details = details or {}


class ValidationDomainError(DomainError):
    """Raised on invalid request payloads or business rule violations."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(message, code="VALIDATION_ERROR", status_code=400, details=details)


class NotFoundDomainError(DomainError):
    """Raised when a requested grant or resource cannot be found."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(message, code="NOT_FOUND", status_code=404, details=details)


class IdempotencyConflictError(DomainError):
    """Raised when an Idempotency-Key is reused with a different request payload."""

    def __init__(self, message: str = "Idempotency key conflict with differing payload") -> None:
        super().__init__(message, code="IDEMPOTENCY_CONFLICT", status_code=409)


class FrozenSchemaMutationError(DomainError):
    """Raised when a caller supplies a digest that violates frozen v1.0 schema immutability."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(message, code="FROZEN_SCHEMA_MISMATCH", status_code=409, details=details)


class GrantRevokedError(DomainError):
    """Raised when attempting to use or rotate a revoked grant."""

    def __init__(self, message: str = "API key grant has been revoked") -> None:
        super().__init__(message, code="GRANT_REVOKED", status_code=403)


class InsufficientScopeError(DomainError):
    """Raised when an API key grant lacks the required scope."""

    def __init__(self, message: str = "API key grant lacks required scope") -> None:
        super().__init__(message, code="INSUFFICIENT_SCOPE", status_code=403)


class FrozenSchemaDescriptor(BaseModel):
    """Immutable frozen v1.0 OpenAPI 3.1 or gRPC proto3 schema descriptor."""

    model_config = ConfigDict(frozen=True)

    schema_id: str
    protocol: ProtocolKind
    api_version: str = FROZEN_API_VERSION
    spec_version: str
    frozen: bool = True
    sha256_digest: str
    document: dict[str, Any]


class SDKArtifactFile(BaseModel):
    """Single generated typed client SDK descriptor artifact."""

    model_config = ConfigDict(frozen=True)

    path: str
    language: SDKLanguage
    sha256_digest: str
    size_bytes: int
    content: str


class SDKLockfileManifest(BaseModel):
    """Schema-first typed client SDK manifest with SHA-256 lockfile digest."""

    model_config = ConfigDict(frozen=True)

    manifest_id: str
    tenant_id: str
    api_version: str = FROZEN_API_VERSION
    openapi_digest: str
    grpc_digest: str
    languages: list[SDKLanguage]
    artifacts: list[SDKArtifactFile]
    lockfile_sha256: str
    generated_at: str
    degraded_mode: bool = False


class MintAPIKeyGrantRequest(BaseModel):
    """Request payload for minting a scoped API key grant and SDK manifest."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=128)
    scopes: list[str] = Field(min_length=1)
    sdk_languages: list[SDKLanguage] = Field(
        default_factory=lambda: [SDKLanguage.PYTHON, SDKLanguage.TYPESCRIPT, SDKLanguage.GO]
    )
    ttl_days: int = Field(default=90, ge=1, le=365)
    metadata: dict[str, str] = Field(default_factory=dict)

    @field_validator("scopes")
    @classmethod
    def _validate_scopes(cls, value: list[str]) -> list[str]:
        cleaned = [item.strip() for item in value if item.strip()]
        if not cleaned:
            raise ValueError("At least one non-empty scope is required")
        return list(dict.fromkeys(cleaned))

    @field_validator("sdk_languages")
    @classmethod
    def _validate_languages(cls, value: list[SDKLanguage]) -> list[SDKLanguage]:
        if not value:
            raise ValueError("At least one SDK language is required")
        return list(dict.fromkeys(value))


class RotateAPIKeyGrantRequest(BaseModel):
    """Request payload for rotating an active API key grant."""

    model_config = ConfigDict(extra="forbid")

    ttl_days: int = Field(default=90, ge=1, le=365)
    reason: str = Field(default="scheduled_rotation", min_length=1, max_length=256)


class RevokeAPIKeyGrantRequest(BaseModel):
    """Request payload for revoking an API key grant."""

    model_config = ConfigDict(extra="forbid")

    reason: str = Field(default="manual_revocation", min_length=1, max_length=256)


class GatewayValidationRequest(BaseModel):
    """Request payload for <15ms API gateway auth and frozen schema validation."""

    model_config = ConfigDict(extra="forbid")

    api_key: str = Field(min_length=8)
    required_scope: str = Field(min_length=1)
    method: str = Field(default="GET", min_length=3, max_length=10)
    path: str = Field(default="/v1/pages", min_length=1)
    schema_digest: str | None = None


class GatewayValidationResult(BaseModel):
    """Result of API gateway auth + schema validation with SLA timing."""

    allowed: bool
    grant_id: str | None = None
    tenant_id: str | None = None
    status: GrantStatus | None = None
    matched_scope: str | None = None
    schema_valid: bool
    schema_digest: str
    latency_ms: float
    within_sla: bool
    sla_budget_ms: float = GATEWAY_AUTH_SLA_MS
    reason: str
    degraded_mode: bool = False


class CloudEventEnvelope(BaseModel):
    """CloudEvents 1.0 compliant event envelope."""

    specversion: str = "1.0"
    id: str
    source: str = CLOUDEVENT_SOURCE
    type: str = CLOUDEVENT_TYPE
    subject: str
    time: str
    datacontenttype: str = "application/json"
    tenantid: str
    data: dict[str, Any]


class APIKeyGrantRecord(BaseModel):
    """Persisted record stored in open_notion_api_key_grants_f16."""

    model_config = ConfigDict(from_attributes=True)

    record_id: str
    tenant_id: str
    name: str
    key_prefix: str
    key_hash: str
    scopes: list[str]
    status: GrantStatus
    version: int = 1
    api_version: str = FROZEN_API_VERSION
    openapi_digest: str
    grpc_digest: str
    sdk_manifest: SDKLockfileManifest
    created_by: str
    created_at: str
    updated_at: str
    expires_at: str
    revoked_at: str | None = None
    revocation_reason: str | None = None
    metadata: dict[str, str] = Field(default_factory=dict)


class APIKeyGrantResponse(BaseModel):
    """Service response for grant mutations (mint, rotate, revoke)."""

    grant: APIKeyGrantRecord
    plaintext_api_key: str | None = None
    idempotent_replay: bool = False
    degraded_mode: bool = False
    cloudevent: CloudEventEnvelope


class AuditLogEntry(BaseModel):
    """Tamper-evident SHA-256 hash-chained audit record."""

    sequence_id: int
    event_id: str
    tenant_id: str
    record_id: str
    action: str
    actor: str
    timestamp: str
    payload_sha256: str
    prev_hash: str
    entry_hash: str


class AuditVerificationResult(BaseModel):
    """Result of verifying the SHA-256 audit hash chain for a grant."""

    record_id: str
    tenant_id: str
    valid: bool
    entries_checked: int
    head_hash: str | None = None
    broken_at_sequence: int | None = None
    reason: str
    verified_at: str


class HealthCheckResponse(BaseModel):
    """Service health check payload including degraded-mode and frozen digests."""

    status: str
    feature_id: str
    contract_version: str
    frozen_api_version: str
    store_mode: StoreMode
    degraded_mode: bool
    openapi_digest: str
    grpc_digest: str
    grants_count: int
    metrics: dict[str, Any]
