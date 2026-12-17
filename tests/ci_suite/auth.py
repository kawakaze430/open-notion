"""Authentication, HMAC-SHA256 bearer tokens, and multi-tenant RBAC policy for R07-F15."""

from __future__ import annotations

import hmac
import json
import time
import base64
import hashlib
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Any


class Permission(StrEnum):
    """Fine-grained permissions for the R07-F15 CI suite API."""

    CI_SUITE_READ = "ci_suite:read"
    CI_SUITE_EXECUTE = "ci_suite:execute"
    CI_SUITE_VERIFY = "ci_suite:verify"
    CI_SUITE_ADMIN = "ci_suite:admin"


class Role(StrEnum):
    """RBAC roles assigned to authenticated principals."""

    VIEWER = "viewer"
    OPERATOR = "operator"
    ADMIN = "admin"


ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.VIEWER: frozenset({Permission.CI_SUITE_READ, Permission.CI_SUITE_VERIFY}),
    Role.OPERATOR: frozenset({Permission.CI_SUITE_READ, Permission.CI_SUITE_EXECUTE, Permission.CI_SUITE_VERIFY}),
    Role.ADMIN: frozenset(
        {
            Permission.CI_SUITE_READ,
            Permission.CI_SUITE_EXECUTE,
            Permission.CI_SUITE_VERIFY,
            Permission.CI_SUITE_ADMIN,
        }
    ),
}


class AuthError(Exception):
    """Base authentication/authorization error."""

    status_code: int = 401
    code: str = "auth_error"

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.details: dict[str, Any] = details or {}


class UnauthenticatedError(AuthError):
    """Raised when credentials are missing, malformed, tampered, or expired."""

    status_code: int = 401
    code: str = "unauthenticated"


class ForbiddenError(AuthError):
    """Raised when an authenticated principal lacks required permissions."""

    status_code: int = 403
    code: str = "forbidden"


class TenantIsolationError(ForbiddenError):
    """Raised on cross-tenant access attempts (IDOR protection -> HTTP 403)."""

    status_code: int = 403
    code: str = "tenant_isolation_violation"


@dataclass(frozen=True)
class Principal:
    """Verified identity extracted from an HMAC-SHA256 bearer token."""

    subject: str
    tenant_id: str
    roles: tuple[Role, ...]
    scopes: tuple[str, ...] = ()
    issued_at: int = 0
    expires_at: int = 0

    def has_permission(self, permission: Permission) -> bool:
        """Return True if any assigned role grants the requested permission."""
        for role in self.roles:
            if permission in ROLE_PERMISSIONS.get(role, frozenset()):
                return True
        return False


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode(f"{encoded}{padding}".encode("ascii"))


def sign_bearer_token(
    principal: Principal,
    secret: str,
    *,
    ttl_seconds: int = 3600,
    now: int | None = None,
) -> str:
    """Create an HMAC-SHA256 signed bearer token for a principal."""
    if not secret:
        raise ValueError("Signing secret must not be empty")
    issued_at = int(time.time()) if now is None else now
    expires_at = issued_at + ttl_seconds
    payload = {
        "sub": principal.subject,
        "tenant_id": principal.tenant_id,
        "roles": [role.value for role in principal.roles],
        "scopes": list(principal.scopes),
        "iat": issued_at,
        "exp": expires_at,
    }
    raw_payload = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    encoded_payload = _b64url_encode(raw_payload)
    signature = hmac.new(
        secret.encode("utf-8"),
        encoded_payload.encode("ascii"),
        hashlib.sha256,
    ).digest()
    encoded_sig = _b64url_encode(signature)
    return f"{encoded_payload}.{encoded_sig}"


def verify_bearer_token(
    token: str,
    secret: str,
    *,
    now: int | None = None,
) -> Principal:
    """Verify an HMAC-SHA256 signed bearer token and return the Principal."""
    if not token or "." not in token:
        raise UnauthenticatedError("Malformed bearer token")
    parts = token.split(".")
    if len(parts) != 2:
        raise UnauthenticatedError("Malformed bearer token")
    encoded_payload, encoded_sig = parts
    expected_sig = hmac.new(
        secret.encode("utf-8"),
        encoded_payload.encode("ascii"),
        hashlib.sha256,
    ).digest()
    try:
        provided_sig = _b64url_decode(encoded_sig)
    except Exception as exc:
        raise UnauthenticatedError("Invalid token signature encoding") from exc
    if not hmac.compare_digest(expected_sig, provided_sig):
        raise UnauthenticatedError("Invalid bearer token signature")

    try:
        payload_bytes = _b64url_decode(encoded_payload)
        payload = json.loads(payload_bytes.decode("utf-8"))
    except Exception as exc:
        raise UnauthenticatedError("Invalid token payload encoding") from exc

    if not isinstance(payload, dict):
        raise UnauthenticatedError("Token payload must be an object")

    subject = payload.get("sub")
    tenant_id = payload.get("tenant_id")
    raw_roles = payload.get("roles")
    exp = payload.get("exp")
    iat = payload.get("iat", 0)
    raw_scopes = payload.get("scopes", [])

    if not isinstance(subject, str) or not subject.strip():
        raise UnauthenticatedError("Token missing valid subject")
    if not isinstance(tenant_id, str) or not tenant_id.strip():
        raise UnauthenticatedError("Token missing valid tenant_id")
    if not isinstance(raw_roles, list) or not raw_roles:
        raise UnauthenticatedError("Token missing valid roles")
    if not isinstance(exp, int):
        raise UnauthenticatedError("Token missing valid expiration")

    current_ts = int(time.time()) if now is None else now
    if current_ts >= exp:
        raise UnauthenticatedError("Bearer token has expired")

    parsed_roles: list[Role] = []
    for item in raw_roles:
        try:
            parsed_roles.append(Role(str(item)))
        except ValueError as exc:
            raise UnauthenticatedError(f"Unknown role in token: {item!r}") from exc

    scopes = tuple(str(s) for s in raw_scopes) if isinstance(raw_scopes, list) else ()
    return Principal(
        subject=subject,
        tenant_id=tenant_id,
        roles=tuple(parsed_roles),
        scopes=scopes,
        issued_at=int(iat) if isinstance(iat, int) else 0,
        expires_at=exp,
    )


class LocalRBACPolicy:
    """Multi-tenant RBAC and HMAC-SHA256 bearer token policy."""

    def __init__(self, secret: str, *, allow_cross_tenant_admin: bool = False) -> None:
        if not secret:
            raise ValueError("RBAC secret must not be empty")
        self._secret = secret
        self._allow_cross_tenant_admin = allow_cross_tenant_admin

    def issue_token(
        self,
        *,
        subject: str,
        tenant_id: str,
        roles: Sequence[Role | str],
        scopes: Sequence[str] = (),
        ttl_seconds: int = 3600,
        now: int | None = None,
    ) -> str:
        """Issue a signed bearer token for the given identity and tenant."""
        normalized_roles = tuple(role if isinstance(role, Role) else Role(role) for role in roles)
        principal = Principal(
            subject=subject,
            tenant_id=tenant_id,
            roles=normalized_roles,
            scopes=tuple(scopes),
        )
        return sign_bearer_token(principal, self._secret, ttl_seconds=ttl_seconds, now=now)

    def authenticate(self, authorization_header: str | None, *, now: int | None = None) -> Principal:
        """Authenticate an HTTP Authorization header (Bearer <token>)."""
        if not authorization_header:
            raise UnauthenticatedError("Missing Authorization header")
        header = authorization_header.strip()
        if not header.lower().startswith("bearer "):
            raise UnauthenticatedError("Authorization header must use Bearer scheme")
        token = header[7:].strip()
        return verify_bearer_token(token, self._secret, now=now)

    def authorize(
        self,
        principal: Principal,
        permission: Permission,
        target_tenant_id: str,
    ) -> None:
        """Enforce strict multi-tenant isolation and RBAC permission checks."""
        if principal.tenant_id != target_tenant_id:
            if not (self._allow_cross_tenant_admin and Role.ADMIN in principal.roles):
                raise TenantIsolationError(
                    f"Cross-tenant access denied for tenant {principal.tenant_id!r} -> {target_tenant_id!r}",
                    details={
                        "principal_tenant_id": principal.tenant_id,
                        "target_tenant_id": target_tenant_id,
                    },
                )
        if not principal.has_permission(permission):
            raise ForbiddenError(
                f"Principal {principal.subject!r} lacks permission {permission.value!r}",
                details={"required_permission": permission.value},
            )
