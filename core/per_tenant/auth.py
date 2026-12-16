from __future__ import annotations

import hashlib
import threading
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum

from core.per_tenant.per_tenant_ai_cost_margin_finops_schema import (
    AuthenticationRequiredError,
    TenantAuthorizationError,
)


class Permission(StrEnum):
    """Fine-grained RBAC permissions for R07-F03 Per-Tenant AI Cost & Margin FinOps."""

    FINOPS_READ = "r07_f03:finops:read"
    FINOPS_WRITE = "r07_f03:finops:write"
    FINOPS_ADMIN = "r07_f03:finops:admin"


@dataclass(frozen=True)
class Principal:
    """Authenticated caller identity scoped to a single tenant."""

    subject_id: str
    tenant_id: str
    roles: tuple[str, ...] = ()
    permissions: tuple[Permission, ...] = ()

    def has_permission(self, required: Permission) -> bool:
        return Permission.FINOPS_ADMIN in self.permissions or required in self.permissions


def extract_bearer_token(headers: Mapping[str, str]) -> str | None:
    """Extract a Bearer token from HTTP or WebSocket headers (case-insensitive)."""
    auth_header: str | None = None
    for key, value in headers.items():
        if key.lower() == "authorization":
            auth_header = value
            break
    if not auth_header:
        return None
    parts = auth_header.strip().split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    token = parts[1].strip()
    return token or None


class LocalRBACPolicy:
    """Local RBAC fallback policy storing only SHA-256 token digests in memory."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._token_principals: dict[str, Principal] = {}

    @staticmethod
    def _hash_token(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def register_token(self, token: str, principal: Principal) -> None:
        """Register a bearer token by its SHA-256 digest (plaintext is never stored)."""
        normalized = token.strip()
        if not normalized:
            raise ValueError("Bearer token must be non-empty.")
        digest = self._hash_token(normalized)
        with self._lock:
            self._token_principals[digest] = principal

    def revoke_token(self, token: str) -> bool:
        """Revoke a previously registered bearer token."""
        normalized = token.strip()
        if not normalized:
            return False
        digest = self._hash_token(normalized)
        with self._lock:
            return self._token_principals.pop(digest, None) is not None

    def authenticate(self, raw_token: str | None, correlation_id: str = "") -> Principal:
        """Validate a bearer token and return the bound Principal."""
        if raw_token is None or not raw_token.strip():
            raise AuthenticationRequiredError(
                "Missing or empty bearer token.",
                correlation_id=correlation_id,
            )
        digest = self._hash_token(raw_token.strip())
        with self._lock:
            principal = self._token_principals.get(digest)
        if principal is None:
            raise AuthenticationRequiredError(
                "Invalid or revoked bearer token.",
                correlation_id=correlation_id,
            )
        return principal

    def authorize(
        self,
        principal: Principal,
        required_permission: Permission,
        target_tenant_id: str,
        correlation_id: str = "",
    ) -> None:
        """Enforce strict tenant isolation and RBAC permission checks."""
        if not target_tenant_id or principal.tenant_id != target_tenant_id:
            raise TenantAuthorizationError(
                f"Principal '{principal.subject_id}' is not authorized for tenant '{target_tenant_id}'.",
                correlation_id=correlation_id,
            )
        if not principal.has_permission(required_permission):
            raise TenantAuthorizationError(
                f"Principal '{principal.subject_id}' lacks required permission '{required_permission.value}'.",
                correlation_id=correlation_id,
            )


__all__ = [
    "LocalRBACPolicy",
    "Permission",
    "Principal",
    "extract_bearer_token",
]
