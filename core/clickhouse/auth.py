from __future__ import annotations

import hashlib
import threading
from dataclasses import dataclass
from enum import Enum
from typing import Any

from core.clickhouse.clickhouse_s3_cold_storage_tiering_schema import TieringError


class Permission(str, Enum):
    """Fine-grained RBAC permissions for ClickHouse S3 cold-storage tiering."""

    TIERING_READ = "clickhouse:tiering:read"
    TIERING_WRITE = "clickhouse:tiering:write"
    TIERING_ADMIN = "clickhouse:tiering:admin"


@dataclass(frozen=True)
class Principal:
    """Authenticated tenant-scoped principal."""

    subject_id: str
    tenant_id: str
    roles: frozenset[str]
    permissions: frozenset[Permission]

    def has_permission(self, required_permission: Permission) -> bool:
        """Return True if principal holds the required permission or admin."""
        return required_permission in self.permissions or Permission.TIERING_ADMIN in self.permissions


class TenantAuthorizationError(TieringError):
    """Fail-closed authentication (401) or tenant/permission authorization (403) error."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int = 403,
        code: str | None = None,
        correlation_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        if status_code not in (401, 403):
            raise ValueError(f"Unsupported authorization status_code: {status_code}")
        resolved_code = code or ("OWN14_UNAUTHORIZED" if status_code == 401 else "OWN14_FORBIDDEN")
        super().__init__(
            message,
            code=resolved_code,
            http_status=status_code,
            retryable=False,
            degraded_fallback_used=False,
            correlation_id=correlation_id or "",
            details=details,
        )
        self.status_code: int = status_code
        self.error_code: str = resolved_code

    def to_error_dict(self) -> dict[str, Any]:
        """Serialize error fields into a structured dictionary."""
        return {
            "code": self.code,
            "message": self.message,
            "status_code": self.http_status,
            "correlation_id": self.correlation_id,
            "details": dict(self.details),
        }


def _hash_token(token: str) -> str:
    """Return the SHA-256 hex digest for a raw bearer token."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def extract_bearer_token(authorization_header: str | None) -> str | None:
    """Extract the bearer token from an HTTP Authorization header, or None if invalid."""
    if not authorization_header:
        return None
    parts = authorization_header.strip().split()
    if len(parts) != 2:
        return None
    scheme, token = parts
    if scheme.lower() != "bearer":
        return None
    cleaned = token.strip()
    return cleaned if cleaned else None


class LocalRBACPolicy:
    """Thread-safe local RBAC policy storing only SHA-256 token digests (OWN-19)."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._principals_by_digest: dict[str, Principal] = {}

    def register_token(self, token: str, principal: Principal) -> str:
        """Register a bearer token by its SHA-256 digest; plaintext is never retained."""
        if not token or not token.strip():
            raise ValueError("Token must be a non-empty string.")
        if not principal.subject_id or not principal.tenant_id:
            raise ValueError("Principal must specify non-empty subject_id and tenant_id.")
        digest = _hash_token(token)
        with self._lock:
            self._principals_by_digest[digest] = principal
        return digest

    def revoke_token(self, token: str) -> bool:
        """Revoke a previously registered token by digest. Returns True if removed."""
        if not token:
            return False
        digest = _hash_token(token)
        with self._lock:
            return self._principals_by_digest.pop(digest, None) is not None

    def authenticate(
        self,
        token: str | None,
        correlation_id: str | None = None,
    ) -> Principal:
        """Authenticate a bearer token; fails closed with 401 OWN14_UNAUTHORIZED."""
        if not token or not token.strip():
            raise TenantAuthorizationError(
                "Missing or empty bearer token.",
                status_code=401,
                code="OWN14_UNAUTHORIZED",
                correlation_id=correlation_id,
            )
        digest = _hash_token(token)
        with self._lock:
            principal = self._principals_by_digest.get(digest)
        if principal is None:
            raise TenantAuthorizationError(
                "Invalid or revoked bearer token.",
                status_code=401,
                code="OWN14_UNAUTHORIZED",
                correlation_id=correlation_id,
            )
        return principal

    def authorize(
        self,
        principal: Principal,
        target_tenant_id: str,
        required_permission: Permission,
        correlation_id: str | None = None,
    ) -> None:
        """Authorize tenant scope and permission; fails closed with 403 OWN14_FORBIDDEN."""
        if not target_tenant_id or not target_tenant_id.strip():
            raise TenantAuthorizationError(
                "Target tenant identifier is required.",
                status_code=403,
                code="OWN14_FORBIDDEN",
                correlation_id=correlation_id,
                details={"reason": "missing_target_tenant"},
            )
        if principal.tenant_id != target_tenant_id:
            raise TenantAuthorizationError(
                "Cross-tenant access denied.",
                status_code=403,
                code="OWN14_FORBIDDEN",
                correlation_id=correlation_id,
                details={"reason": "cross_tenant_idor"},
            )
        if not principal.has_permission(required_permission):
            raise TenantAuthorizationError(
                f"Missing required permission: {required_permission.value}",
                status_code=403,
                code="OWN14_FORBIDDEN",
                correlation_id=correlation_id,
                details={
                    "reason": "missing_permission",
                    "required_permission": required_permission.value,
                },
            )
