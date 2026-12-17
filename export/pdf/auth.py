"""HMAC-SHA256 bearer authentication, RBAC, and multi-tenant isolation for R07-F24."""

from __future__ import annotations

import os
import hmac
import json
import time
import base64
import hashlib
from collections.abc import Sequence
from enum import StrEnum

from pydantic import BaseModel, ConfigDict

from .contracts import AuthenticationError, AuthorizationError, TenantIsolationError

DEFAULT_HMAC_SECRET_ENV = "STRATAIQ_R07_F24_HMAC_SECRET"
_FALLBACK_DEV_SECRET = "strataiq-r07-f24-deterministic-pdf-dev-secret-change-me"


class Role(StrEnum):
    """RBAC roles recognized by the R07-F24 PDF export service."""

    VIEWER = "viewer"
    EXPORTER = "exporter"
    AUDITOR = "auditor"
    ADMIN = "admin"


class Permission(StrEnum):
    """Fine-grained RBAC permissions for R07-F24 endpoints."""

    EXPORT_CREATE = "pdf_export:create"
    EXPORT_READ = "pdf_export:read"
    AUDIT_VERIFY = "pdf_export:audit_verify"
    METRICS_READ = "pdf_export:metrics_read"


ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.VIEWER: frozenset({Permission.EXPORT_READ}),
    Role.EXPORTER: frozenset({Permission.EXPORT_CREATE, Permission.EXPORT_READ}),
    Role.AUDITOR: frozenset({Permission.EXPORT_READ, Permission.AUDIT_VERIFY, Permission.METRICS_READ}),
    Role.ADMIN: frozenset(
        {
            Permission.EXPORT_CREATE,
            Permission.EXPORT_READ,
            Permission.AUDIT_VERIFY,
            Permission.METRICS_READ,
        }
    ),
}


class AuthPrincipal(BaseModel):
    """Authenticated tenant-scoped actor extracted from a verified HMAC token."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    actor_id: str
    tenant_id: str
    roles: tuple[Role, ...]
    issued_at: int
    expires_at: int

    def has_permission(self, permission: Permission) -> bool:
        """Return True if any assigned role grants the requested permission."""
        return any(permission in ROLE_PERMISSIONS.get(role, frozenset()) for role in self.roles)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    try:
        return base64.urlsafe_b64decode((encoded + padding).encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise AuthenticationError("Malformed base64url token segment") from exc


class HmacTokenAuthenticator:
    """Stateless HMAC-SHA256 bearer token issuer and verifier."""

    def __init__(self, secret: str | None = None, *, clock_skew_seconds: int = 30) -> None:
        resolved = secret if secret is not None else os.environ.get(DEFAULT_HMAC_SECRET_ENV, _FALLBACK_DEV_SECRET)
        if not resolved:
            raise ValueError("HMAC secret must be non-empty")
        self._secret_bytes = resolved.encode("utf-8")
        self._clock_skew_seconds = max(0, clock_skew_seconds)

    def _sign(self, payload_segment: str) -> str:
        digest = hmac.new(self._secret_bytes, payload_segment.encode("ascii"), hashlib.sha256).digest()
        return _b64url_encode(digest)

    def issue_token(
        self,
        *,
        actor_id: str,
        tenant_id: str,
        roles: Sequence[Role | str] = (Role.EXPORTER,),
        ttl_seconds: int = 3600,
        now: int | None = None,
    ) -> str:
        """Issue a signed HMAC-SHA256 bearer token."""
        issued_at = int(time.time()) if now is None else int(now)
        normalized_roles = [Role(r).value for r in roles]
        if not normalized_roles:
            raise ValueError("At least one role is required")
        payload = {
            "sub": actor_id,
            "tid": tenant_id,
            "roles": normalized_roles,
            "iat": issued_at,
            "exp": issued_at + ttl_seconds,
        }
        payload_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        payload_segment = _b64url_encode(payload_bytes)
        sig_segment = self._sign(payload_segment)
        return f"{payload_segment}.{sig_segment}"

    def verify_token(self, token: str, *, now: int | None = None) -> AuthPrincipal:
        """Verify token signature and expiration, returning an AuthPrincipal."""
        if not token or "." not in token:
            raise AuthenticationError("Malformed bearer token")
        parts = token.split(".")
        if len(parts) != 2:
            raise AuthenticationError("Malformed bearer token structure")
        payload_segment, provided_sig = parts
        expected_sig = self._sign(payload_segment)
        if not hmac.compare_digest(provided_sig, expected_sig):
            raise AuthenticationError("Invalid bearer token signature")

        raw_payload = _b64url_decode(payload_segment)
        try:
            data = json.loads(raw_payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AuthenticationError("Invalid bearer token payload") from exc

        if not isinstance(data, dict):
            raise AuthenticationError("Bearer token payload must be a JSON object")

        actor_id = data.get("sub")
        tenant_id = data.get("tid")
        raw_roles = data.get("roles")
        issued_at = data.get("iat")
        expires_at = data.get("exp")

        if not isinstance(actor_id, str) or not actor_id:
            raise AuthenticationError("Token missing valid subject")
        if not isinstance(tenant_id, str) or not tenant_id:
            raise AuthenticationError("Token missing valid tenant_id")
        if not isinstance(raw_roles, list) or not raw_roles:
            raise AuthenticationError("Token missing valid roles")
        if not isinstance(issued_at, int) or not isinstance(expires_at, int):
            raise AuthenticationError("Token missing valid timestamps")

        current_ts = int(time.time()) if now is None else int(now)
        if current_ts > expires_at + self._clock_skew_seconds:
            raise AuthenticationError("Bearer token has expired")
        if issued_at > current_ts + self._clock_skew_seconds:
            raise AuthenticationError("Bearer token issued in the future")

        try:
            parsed_roles = tuple(Role(str(role)) for role in raw_roles)
        except ValueError as exc:
            raise AuthenticationError("Token contains unknown role") from exc

        return AuthPrincipal(
            actor_id=actor_id,
            tenant_id=tenant_id,
            roles=parsed_roles,
            issued_at=issued_at,
            expires_at=expires_at,
        )

    def authenticate_authorization_header(
        self,
        header_value: str | None,
        *,
        now: int | None = None,
    ) -> AuthPrincipal:
        """Extract and verify a Bearer token from an Authorization header."""
        if not header_value:
            raise AuthenticationError("Missing Authorization header")
        scheme, _, token = header_value.strip().partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            raise AuthenticationError("Authorization header must use Bearer scheme")
        return self.verify_token(token.strip(), now=now)


def enforce_permission(principal: AuthPrincipal, permission: Permission) -> None:
    """Ensure the authenticated principal has the required RBAC permission."""
    if not principal.has_permission(permission):
        raise AuthorizationError(f"Actor '{principal.actor_id}' lacks permission '{permission.value}'")


def enforce_tenant_access(principal: AuthPrincipal, resource_tenant_id: str) -> None:
    """Strictly enforce tenant isolation; cross-tenant access always raises HTTP 403."""
    if principal.tenant_id != resource_tenant_id:
        raise TenantIsolationError(
            f"Tenant '{principal.tenant_id}' is not authorized to access resources belonging to another tenant"
        )
