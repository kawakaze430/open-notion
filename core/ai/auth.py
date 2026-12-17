from __future__ import annotations

import hmac
import hashlib
import threading
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Permission(str, Enum):
    READ = "ai_frustration:read"
    WRITE = "ai_frustration:write"
    ADMIN = "ai_frustration:admin"


@dataclass(frozen=True)
class Principal:
    subject: str
    tenant_id: str
    permissions: frozenset[Permission]
    roles: frozenset[str] = field(default_factory=frozenset)

    def has_permission(self, permission: Permission) -> bool:
        return permission in self.permissions or Permission.ADMIN in self.permissions


class TenantAuthorizationError(Exception):
    def __init__(
        self,
        message: str,
        *,
        status_code: int = 403,
        code: str = "OWN14_FORBIDDEN",
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code

    def to_dict(self) -> dict[str, Any]:
        return {
            "error": {
                "code": self.code,
                "message": self.message,
                "status_code": self.status_code,
            }
        }


def _hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def extract_bearer_token(authorization_header: str | None) -> str | None:
    if authorization_header is None:
        return None
    stripped = authorization_header.strip()
    if len(stripped) < 8:
        return None
    prefix = stripped[:7].lower()
    if prefix != "bearer ":
        return None
    token = stripped[7:].strip()
    return token if token else None


class LocalRBACPolicy:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._token_index: dict[str, Principal] = {}

    def register_token(self, raw_token: str, principal: Principal) -> str:
        if not raw_token or not raw_token.strip():
            raise ValueError("raw_token must be non-empty.")
        digest = _hash_token(raw_token)
        with self._lock:
            self._token_index[digest] = principal
        return digest

    def revoke_token(self, raw_token: str) -> bool:
        digest = _hash_token(raw_token)
        with self._lock:
            return self._token_index.pop(digest, None) is not None

    def authenticate(self, raw_token: str | None) -> Principal:
        if raw_token is None or not raw_token.strip():
            raise TenantAuthorizationError(
                "Missing or empty authentication bearer token.",
                status_code=401,
                code="OWN14_UNAUTHENTICATED",
            )
        candidate_digest = _hash_token(raw_token.strip())
        with self._lock:
            matched: Principal | None = None
            for stored_digest, principal in self._token_index.items():
                if hmac.compare_digest(stored_digest, candidate_digest):
                    matched = principal
                    break
        if matched is None:
            raise TenantAuthorizationError(
                "Invalid authentication bearer token.",
                status_code=401,
                code="OWN14_UNAUTHENTICATED",
            )
        return matched

    def authorize(
        self,
        principal: Principal,
        *,
        tenant_id: str,
        required_permission: Permission,
    ) -> None:
        if not tenant_id or not hmac.compare_digest(principal.tenant_id, tenant_id):
            raise TenantAuthorizationError(
                "Cross-tenant access denied.",
                status_code=403,
                code="OWN14_CROSS_TENANT_DENIED",
            )
        if not principal.has_permission(required_permission):
            raise TenantAuthorizationError(
                f"Missing required permission '{required_permission.value}'.",
                status_code=403,
                code="OWN14_PERMISSION_DENIED",
            )
