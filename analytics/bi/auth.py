from __future__ import annotations

import hmac
import json
import time
import base64
import hashlib
from collections.abc import Sequence
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from .contracts import AuthenticationError, AuthorizationError, TenantIsolationError


class Role(StrEnum):
    VIEWER = "viewer"
    ANALYST = "analyst"
    EXECUTIVE = "executive"
    ADMIN = "admin"


class Permission(StrEnum):
    READ_DASHBOARD = "bi:dashboard:read"
    MINT_EMBED_JWT = "bi:embed_jwt:mint"
    RENDER_WIDGET = "bi:widget:render"
    MANAGE_SCHEDULES = "bi:schedule:manage"
    VERIFY_AUDIT = "bi:audit:verify"
    READ_METRICS = "bi:metrics:read"


ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.VIEWER: frozenset({Permission.READ_DASHBOARD, Permission.RENDER_WIDGET}),
    Role.ANALYST: frozenset(
        {
            Permission.READ_DASHBOARD,
            Permission.MINT_EMBED_JWT,
            Permission.RENDER_WIDGET,
            Permission.MANAGE_SCHEDULES,
            Permission.READ_METRICS,
        }
    ),
    Role.EXECUTIVE: frozenset(
        {
            Permission.READ_DASHBOARD,
            Permission.MINT_EMBED_JWT,
            Permission.RENDER_WIDGET,
            Permission.MANAGE_SCHEDULES,
            Permission.VERIFY_AUDIT,
            Permission.READ_METRICS,
        }
    ),
    Role.ADMIN: frozenset(Permission),
}


class Principal(BaseModel):
    model_config = ConfigDict(extra="forbid")

    subject: str = Field(min_length=1)
    tenant_id: str = Field(min_length=1)
    roles: list[Role] = Field(min_length=1)
    scopes: list[str] = Field(default_factory=list)
    issued_at: int
    expires_at: int

    def has_permission(self, permission: Permission) -> bool:
        if permission.value in self.scopes:
            return True
        return any(permission in ROLE_PERMISSIONS.get(role, frozenset()) for role in self.roles)


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * ((4 - len(encoded) % 4) % 4)
    return base64.urlsafe_b64decode(f"{encoded}{padding}".encode("ascii"))


class AuthTokenManager:
    """Issues and verifies HMAC-SHA256 bearer tokens for multi-tenant RBAC."""

    def __init__(self, secret_key: str, *, issuer: str = "strataiq.r07.bi.auth") -> None:
        if len(secret_key) < 16:
            raise ValueError("secret_key must be at least 16 characters")
        self._secret = secret_key.encode("utf-8")
        self._issuer = issuer

    def issue_token(
        self,
        *,
        subject: str,
        tenant_id: str,
        roles: Sequence[Role],
        ttl_seconds: int = 3600,
        scopes: Sequence[str] | None = None,
        now: int | None = None,
    ) -> str:
        if not roles:
            raise ValueError("At least one role is required")
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        issued = int(time.time()) if now is None else now
        header = {"alg": "HS256", "typ": "JWT"}
        payload: dict[str, Any] = {
            "iss": self._issuer,
            "sub": subject,
            "tenant_id": tenant_id,
            "roles": [role.value for role in roles],
            "scopes": list(scopes or []),
            "iat": issued,
            "exp": issued + ttl_seconds,
        }
        header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))
        payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        signature = hmac.new(self._secret, signing_input, hashlib.sha256).digest()
        return f"{header_b64}.{payload_b64}.{_b64url_encode(signature)}"

    def verify_token(self, token: str, *, now: int | None = None) -> Principal:
        parts = token.strip().split(".")
        if len(parts) != 3:
            raise AuthenticationError("Malformed bearer token")
        header_b64, payload_b64, sig_b64 = parts
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        expected_sig = hmac.new(self._secret, signing_input, hashlib.sha256).digest()
        try:
            provided_sig = _b64url_decode(sig_b64)
        except Exception as exc:
            raise AuthenticationError("Invalid bearer token signature encoding") from exc
        if not hmac.compare_digest(expected_sig, provided_sig):
            raise AuthenticationError("Invalid bearer token signature")

        try:
            header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
            payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        except Exception as exc:
            raise AuthenticationError("Invalid bearer token payload") from exc

        if not isinstance(header, dict) or header.get("alg") != "HS256":
            raise AuthenticationError("Unsupported bearer token algorithm")
        if not isinstance(payload, dict) or payload.get("iss") != self._issuer:
            raise AuthenticationError("Invalid bearer token issuer")

        current_ts = int(time.time()) if now is None else now
        exp = payload.get("exp")
        iat = payload.get("iat")
        if not isinstance(exp, int) or not isinstance(iat, int):
            raise AuthenticationError("Bearer token missing timestamp claims")
        if current_ts >= exp:
            raise AuthenticationError("Bearer token has expired")

        try:
            principal_data: dict[str, Any] = {
                "subject": payload.get("sub"),
                "tenant_id": payload.get("tenant_id"),
                "roles": payload.get("roles"),
                "scopes": payload.get("scopes", []),
                "issued_at": iat,
                "expires_at": exp,
            }
            return Principal.model_validate(principal_data)
        except Exception as exc:
            raise AuthenticationError("Invalid bearer token claims") from exc

    def authenticate_header(self, authorization: str | None, *, now: int | None = None) -> Principal:
        if not authorization:
            raise AuthenticationError("Missing Authorization header")
        prefix = "Bearer "
        if not authorization.startswith(prefix):
            raise AuthenticationError("Authorization header must use Bearer scheme")
        raw_token = authorization[len(prefix) :].strip()
        if not raw_token:
            raise AuthenticationError("Empty bearer token")
        return self.verify_token(raw_token, now=now)


def enforce_permission(principal: Principal, permission: Permission) -> None:
    if not principal.has_permission(permission):
        raise AuthorizationError(f"Principal '{principal.subject}' lacks required permission '{permission.value}'")


def enforce_tenant_access(
    principal: Principal,
    resource_tenant_id: str,
    *,
    resource_label: str = "resource",
) -> None:
    if principal.tenant_id != resource_tenant_id:
        raise TenantIsolationError(
            f"Cross-tenant access denied for {resource_label}: principal tenant '{principal.tenant_id}' "
            f"cannot access tenant '{resource_tenant_id}'"
        )
