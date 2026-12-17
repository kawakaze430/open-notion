from __future__ import annotations

import hmac
import threading
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from core.zero_pii.zero_pii_edge_ingress_scrubbing_schema import ZeroPiiError, compute_sha256_hex


class Permission(StrEnum):
    INGRESS_WRITE = "zero_pii:ingress:write"
    INGRESS_READ = "zero_pii:ingress:read"
    HEALTH_READ = "zero_pii:health:read"
    ADMIN = "zero_pii:admin"


@dataclass(frozen=True, slots=True)
class Principal:
    subject: str
    tenant_id: str
    roles: tuple[str, ...]
    permissions: frozenset[Permission]

    def has_permission(self, permission: Permission) -> bool:
        return Permission.ADMIN in self.permissions or permission in self.permissions


class TenantAuthorizationError(ZeroPiiError):
    """Raised on authentication (401) or tenant/RBAC authorization (403) failures."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int = 403,
        error_code: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        resolved_code = error_code or ("OWN14_UNAUTHORIZED" if status_code == 401 else "OWN14_FORBIDDEN")
        super().__init__(
            message,
            error_code=resolved_code,
            status_code=status_code,
            details=details,
        )


def extract_bearer_token(authorization_header: str | None) -> str | None:
    """Extract a Bearer token from an HTTP Authorization header value."""
    if not authorization_header:
        return None
    parts = authorization_header.strip().split(None, 1)
    if len(parts) != 2:
        return None
    scheme, token = parts[0], parts[1].strip()
    if scheme.lower() != "bearer" or not token:
        return None
    return token


class LocalRBACPolicy:
    """Thread-safe local RBAC policy storing only SHA-256 hashed bearer tokens."""

    def __init__(self, initial_tokens: dict[str, Principal] | None = None) -> None:
        self._lock = threading.RLock()
        self._principals_by_hash: dict[str, Principal] = {}
        if initial_tokens:
            for raw_token, principal in initial_tokens.items():
                self.register_token(raw_token, principal)

    def register_token(self, raw_token: str, principal: Principal) -> str:
        """Register a bearer token by its SHA-256 digest and return the digest."""
        if not raw_token or not raw_token.strip():
            raise ValueError("Token must be a non-empty string")
        token_hash = compute_sha256_hex(raw_token)
        with self._lock:
            self._principals_by_hash[token_hash] = principal
        return token_hash

    def revoke_token(self, raw_token: str) -> bool:
        """Revoke a previously registered bearer token."""
        token_hash = compute_sha256_hex(raw_token)
        with self._lock:
            return self._principals_by_hash.pop(token_hash, None) is not None

    def authenticate(self, raw_token: str | None) -> Principal:
        """Authenticate a bearer token using constant-time SHA-256 digest matching."""
        if not raw_token:
            raise TenantAuthorizationError(
                "Missing or malformed Bearer authorization token.",
                status_code=401,
            )
        candidate_hash = compute_sha256_hex(raw_token)
        with self._lock:
            matched: Principal | None = None
            for stored_hash, principal in self._principals_by_hash.items():
                if hmac.compare_digest(stored_hash, candidate_hash):
                    matched = principal
            if matched is None:
                raise TenantAuthorizationError(
                    "Invalid bearer authorization token.",
                    status_code=401,
                )
            return matched

    def authorize(
        self,
        principal: Principal,
        permission: Permission,
        tenant_id: str | None = None,
    ) -> None:
        """Verify permission and optional tenant isolation for an authenticated principal."""
        if not principal.has_permission(permission):
            raise TenantAuthorizationError(
                f"Principal '{principal.subject}' lacks permission '{permission.value}'.",
                status_code=403,
                details={"required_permission": permission.value},
            )
        if tenant_id is not None and tenant_id != principal.tenant_id:
            raise TenantAuthorizationError(
                "Cross-tenant access is forbidden.",
                status_code=403,
                details={
                    "principal_tenant_id": principal.tenant_id,
                    "requested_tenant_id": tenant_id,
                },
            )
