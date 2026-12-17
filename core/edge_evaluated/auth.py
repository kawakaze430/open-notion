from __future__ import annotations

import hmac
import hashlib
import threading
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from .edge_evaluated_feature_flags_schema import EdgeFlagError


class Permission(str, Enum):
    FLAGS_QUERY = "edge_flags:query"
    FLAGS_READ = "edge_flags:read"
    FLAGS_ADMIN = "edge_flags:admin"


class Principal(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    principal_id: str = Field(min_length=1, max_length=128)
    tenant_id: str = Field(min_length=1, max_length=128)
    roles: tuple[str, ...] = Field(default_factory=tuple)
    permissions: frozenset[Permission] = Field(default_factory=frozenset)
    allowed_flag_ids: frozenset[str] | None = None


class TenantAuthorizationError(EdgeFlagError):
    """Raised on authentication failure, missing permissions, or tenant mismatch."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int = 403,
        code: str = "OWN14_FORBIDDEN",
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            message,
            code=code,
            status_code=status_code,
            details=details,
        )


def _hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def extract_bearer_token(authorization_header: str | None) -> str:
    """Extract Bearer token from an Authorization header or raise 401."""
    if not authorization_header:
        raise TenantAuthorizationError(
            "Missing Authorization header",
            status_code=401,
            code="OWN14_UNAUTHORIZED",
        )
    parts = authorization_header.strip().split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise TenantAuthorizationError(
            "Invalid Authorization header format; expected Bearer token",
            status_code=401,
            code="OWN14_UNAUTHORIZED",
        )
    return parts[1].strip()


class LocalRBACPolicy:
    """Thread-safe local RBAC policy storing only SHA-256 token digests."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._token_hashes: dict[str, Principal] = {}

    def register_token(self, raw_token: str, principal: Principal) -> str:
        """Register a principal under the SHA-256 digest of raw_token."""
        if not raw_token or not raw_token.strip():
            raise TenantAuthorizationError(
                "Token must not be empty",
                status_code=400,
                code="OWN14_INVALID_TOKEN",
            )
        digest = _hash_token(raw_token.strip())
        with self._lock:
            self._token_hashes[digest] = principal
        return digest

    def revoke_token_hash(self, token_hash: str) -> bool:
        with self._lock:
            return self._token_hashes.pop(token_hash, None) is not None

    def authenticate(self, authorization_header: str | None) -> Principal:
        """Authenticate a Bearer header via constant-time digest comparison."""
        raw_token = extract_bearer_token(authorization_header)
        candidate_digest = _hash_token(raw_token)
        with self._lock:
            for stored_digest, principal in self._token_hashes.items():
                if hmac.compare_digest(stored_digest, candidate_digest):
                    return principal
        raise TenantAuthorizationError(
            "Invalid or unrecognized Bearer token",
            status_code=401,
            code="OWN14_UNAUTHORIZED",
        )

    def authorize(
        self,
        principal: Principal,
        permission: Permission,
        *,
        tenant_id: str | None = None,
    ) -> None:
        """Enforce RBAC permission and optional tenant boundary check."""
        if Permission.FLAGS_ADMIN not in principal.permissions and (permission not in principal.permissions):
            raise TenantAuthorizationError(
                f"Principal '{principal.principal_id}' lacks permission '{permission.value}'",
                status_code=403,
                code="OWN14_FORBIDDEN",
                details={"required_permission": permission.value},
            )
        if tenant_id is not None and principal.tenant_id != tenant_id:
            raise TenantAuthorizationError(
                "Cross-tenant access denied",
                status_code=403,
                code="OWN14_TENANT_ISOLATION_VIOLATION",
                details={
                    "principal_tenant_id": principal.tenant_id,
                    "requested_tenant_id": tenant_id,
                },
            )
