"""Authentication and local RBAC authorization policy for R07-F02 Streaming LLM Quality Evaluators."""

from __future__ import annotations

import hashlib
import threading
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum

from core.streaming.streaming_llm_quality_evaluators_schema import AuthenticationRequiredError, TenantAuthorizationError


class Permission(StrEnum):
    """Fine-grained RBAC permissions for R07-F02 streaming evaluation endpoints."""

    EVAL_READ = "r07_f02:eval:read"
    EVAL_WRITE = "r07_f02:eval:write"
    EVAL_ADMIN = "r07_f02:eval:admin"


@dataclass(frozen=True)
class Principal:
    """Authenticated caller identity scoped to a single tenant."""

    subject_id: str
    tenant_id: str
    roles: tuple[str, ...] = ()
    permissions: tuple[Permission, ...] = ()


def extract_bearer_token(headers: Mapping[str, str]) -> str | None:
    """Extract a Bearer token from HTTP or gRPC headers case-insensitively."""
    auth_value: str | None = None
    for key, value in headers.items():
        if key.lower() == "authorization":
            auth_value = value
            break
    if not auth_value:
        return None
    parts = auth_value.strip().split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    token = parts[1].strip()
    return token or None


class LocalRBACPolicy:
    """Thread-safe local bearer-token RBAC policy with strict tenant isolation (OWN-19)."""

    def __init__(self, initial_tokens: Mapping[str, Principal] | None = None) -> None:
        self._lock = threading.RLock()
        self._tokens: dict[str, Principal] = {}
        if initial_tokens:
            for token, principal in initial_tokens.items():
                self.register_token(token, principal)

    @staticmethod
    def _hash_token(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def register_token(self, token: str, principal: Principal) -> None:
        """Register or replace a SHA-256 hashed bearer token mapping for a tenant-scoped principal."""
        normalized = token.strip()
        if not normalized:
            raise ValueError("Bearer token must be a non-empty string.")
        if not principal.tenant_id.strip():
            raise ValueError("Principal tenant_id must be a non-empty string.")
        token_digest = self._hash_token(normalized)
        with self._lock:
            self._tokens[token_digest] = principal

    def revoke_token(self, token: str) -> None:
        """Revoke an existing bearer token if registered."""
        normalized = token.strip()
        if not normalized:
            return
        token_digest = self._hash_token(normalized)
        with self._lock:
            self._tokens.pop(token_digest, None)

    def authenticate(self, raw_token: str | None, correlation_id: str = "") -> Principal:
        """Validate a bearer token and return its bound Principal or raise 401."""
        if not raw_token or not raw_token.strip():
            raise AuthenticationRequiredError(
                "Missing or empty bearer token.",
                correlation_id=correlation_id,
            )
        token_digest = self._hash_token(raw_token.strip())
        with self._lock:
            principal = self._tokens.get(token_digest)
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
        """Enforce strict same-tenant isolation and permission grants or raise 403."""
        if not target_tenant_id or principal.tenant_id != target_tenant_id:
            raise TenantAuthorizationError(
                f"Tenant isolation violation: principal tenant '{principal.tenant_id}' "
                f"cannot access tenant '{target_tenant_id}'.",
                correlation_id=correlation_id,
                details={
                    "principal_tenant_id": principal.tenant_id,
                    "target_tenant_id": target_tenant_id,
                },
            )
        if Permission.EVAL_ADMIN in principal.permissions:
            return
        if required_permission in principal.permissions:
            return
        raise TenantAuthorizationError(
            f"Principal '{principal.subject_id}' lacks required permission '{required_permission.value}'.",
            correlation_id=correlation_id,
            details={
                "subject_id": principal.subject_id,
                "required_permission": required_permission.value,
            },
        )
