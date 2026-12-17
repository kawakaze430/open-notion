from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

FEATURE_ID = "R07-F18"
FEATURE_OWNER = "R08"
ADAPTER_PATTERN = "THIN-ADAPTER"
OWNERSHIP_KEY = "OWN-19"
CONTRACT_ID = "contracts.auth.rebac.grpc.v1"
API_ENDPOINT = "/api/v2/open_notion/r08-zero-knowledge-e2ee-sensitive-vault-mode"
CLOUDEVENT_TYPE = "com.strataiq.r07.r08_zero_knowledge_e2ee_sensitive_vault_mode.v1"
CLOUDEVENT_SOURCE = "/open_notion/security/e2ee/r07-f18"
AUDIT_LEDGER_TABLE = "open_notion_security_audit_ledger_f18"
REBAC_CACHED_P99_SLA_MS = 6.0


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp string."""
    return datetime.now(tz=UTC).isoformat()


class CipherAlgorithm(StrEnum):
    AES_256_GCM = "AES-256-GCM"
    XCHACHA20_POLY1305 = "XChaCha20-Poly1305"
    AES_256_GCM_SIV = "AES-256-GCM-SIV"


class KeyWrapAlgorithm(StrEnum):
    RSA_OAEP_256 = "RSA-OAEP-256"
    ECDH_ES_A256KW = "ECDH-ES+A256KW"
    X25519_HKDF_SHA256 = "X25519-HKDF-SHA256"
    ARGON2ID_A256KW = "Argon2id-A256KW"


class VaultEntryStatus(StrEnum):
    ACTIVE = "active"
    ROTATED = "rotated"
    REVOKED = "revoked"


class RebacPermission(StrEnum):
    VAULT_READ = "vault:read"
    VAULT_WRITE = "vault:write"
    VAULT_ROTATE = "vault:rotate"
    VAULT_AUDIT = "vault:audit"
    VAULT_ADMIN = "vault:admin"


class RebacDecision(StrEnum):
    ALLOW = "allow"
    DENY = "deny"


class BackendHealthState(StrEnum):
    HEALTHY = "healthy"
    DEGRADED_FAIL_CLOSED = "degraded_fail_closed"


class AuditAction(StrEnum):
    VAULT_SEALED = "vault.sealed"
    VAULT_ACCESSED = "vault.accessed"
    VAULT_KEY_ROTATED = "vault.key_rotated"
    VAULT_REVOKED = "vault.revoked"
    REBAC_DENIED = "rebac.denied"
    REBAC_FAIL_CLOSED = "rebac.fail_closed"
    TENANT_IDOR_BLOCKED = "tenant.idor_blocked"
    PLAINTEXT_REJECTED = "zero_knowledge.plaintext_rejected"


class VaultDomainError(Exception):
    """Base domain error mapped to HTTP status codes."""

    status_code: int = 500
    error_code: str = "vault_domain_error"

    def __init__(self, detail: str, *, status_code: int | None = None, error_code: str | None = None) -> None:
        super().__init__(detail)
        self.detail = detail
        if status_code is not None:
            self.status_code = status_code
        if error_code is not None:
            self.error_code = error_code

    def to_payload(self) -> dict[str, Any]:
        return {
            "error_code": self.error_code,
            "detail": self.detail,
            "feature_id": FEATURE_ID,
            "contract_id": CONTRACT_ID,
        }


class AuthenticationError(VaultDomainError):
    status_code = 401
    error_code = "authentication_failed"


class TenantIsolationError(VaultDomainError):
    status_code = 403
    error_code = "tenant_idor_forbidden"


class RebacPermissionDeniedError(VaultDomainError):
    status_code = 403
    error_code = "rebac_permission_denied"


class VaultNotFoundError(VaultDomainError):
    status_code = 404
    error_code = "vault_entry_not_found"


class IdempotencyConflictError(VaultDomainError):
    status_code = 409
    error_code = "idempotency_payload_conflict"


class ZeroKnowledgeViolationError(VaultDomainError):
    status_code = 422
    error_code = "zero_knowledge_plaintext_rejected"


class RebacUnavailableFailClosedError(VaultDomainError):
    status_code = 503
    error_code = "rebac_unavailable_fail_closed"


class AuditIntegrityError(VaultDomainError):
    status_code = 500
    error_code = "audit_ledger_integrity_error"


class CloudEventEnvelope(BaseModel):
    """CloudEvents 1.0 envelope for R07-F18 vault lifecycle emissions."""

    model_config = ConfigDict(extra="forbid")

    specversion: str = "1.0"
    id: str = Field(default_factory=lambda: str(uuid4()))
    source: str = CLOUDEVENT_SOURCE
    type: str = CLOUDEVENT_TYPE
    subject: str
    time: str = Field(default_factory=utc_now_iso)
    datacontenttype: str = "application/json"
    tenantid: str
    data: dict[str, Any]


class RebacCheckRequest(BaseModel):
    """Thin-adapter request matching contracts.auth.rebac.grpc.v1."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(min_length=1, max_length=128)
    subject_id: str = Field(min_length=1, max_length=128)
    object_type: str = Field(default="e2ee_vault", min_length=1, max_length=64)
    object_id: str = Field(min_length=1, max_length=128)
    permission: RebacPermission
    consistency_token: str | None = Field(default=None, max_length=128)


class RebacCheckResponse(BaseModel):
    """Thin-adapter response for Zanzibar relationship graph evaluation."""

    model_config = ConfigDict(extra="forbid")

    decision: RebacDecision
    allowed: bool
    cached: bool
    latency_ms: float = Field(ge=0.0)
    consistency_token: str
    reason: str
    contract_id: str = CONTRACT_ID


class OtelMetricsSnapshot(BaseModel):
    """OpenTelemetry-compatible metrics snapshot for R07-F18."""

    model_config = ConfigDict(extra="forbid")

    feature_id: str = FEATURE_ID
    contract_id: str = CONTRACT_ID
    service_name: str = "open_notion.security.e2ee"
    vault_entries_sealed: int = Field(ge=0)
    vault_entries_accessed: int = Field(ge=0)
    plaintext_rejections: int = Field(ge=0)
    idempotency_replays: int = Field(ge=0)
    idempotency_conflicts: int = Field(ge=0)
    tenant_idor_blocks: int = Field(ge=0)
    rebac_checks_total: int = Field(ge=0)
    rebac_cache_hits: int = Field(ge=0)
    rebac_cache_misses: int = Field(ge=0)
    rebac_fail_closed_denials: int = Field(ge=0)
    rebac_cached_p50_ms: float = Field(ge=0.0)
    rebac_cached_p99_ms: float = Field(ge=0.0)
    rebac_sla_target_ms: float = REBAC_CACHED_P99_SLA_MS
    rebac_sla_compliant: bool
    audit_entries_total: int = Field(ge=0)
    backend_state: BackendHealthState
