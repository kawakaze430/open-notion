"""Authentication, HMAC-SHA256 bearer tokens, and local RBAC policy for R07-F09."""

from __future__ import annotations

import os
import hmac
import json
import time
import base64
import hashlib
from dataclasses import dataclass
from enum import StrEnum
from typing import Any


class Permission(StrEnum):
    """Fine-grained RBAC permissions for R22 Authzed ReBAC operations."""

    INCIDENT_READ = "rebac:incident:read"
    INCIDENT_WRITE = "rebac:incident:write"
    INCIDENT_DELETE = "rebac:incident:delete"
    AUDIT_VERIFY = "rebac:audit:verify"
    REBAC_CHECK = "rebac:tuple:check"
    REBAC_WRITE = "rebac:tuple:write"
    REBAC_DELETE = "rebac:tuple:delete"
    REBAC_LOOKUP = "rebac:tuple:lookup"
    OUTBOX_REPLAY = "rebac:outbox:replay"
    METRICS_READ = "rebac:metrics:read"


ROLE_PERMISSIONS: dict[str, frozenset[Permission]] = {
    "viewer": frozenset(
        {
            Permission.INCIDENT_READ,
            Permission.AUDIT_VERIFY,
            Permission.REBAC_CHECK,
            Permission.REBAC_LOOKUP,
            Permission.METRICS_READ,
        }
    ),
    "operator": frozenset(
        {
            Permission.INCIDENT_READ,
            Permission.INCIDENT_WRITE,
            Permission.AUDIT_VERIFY,
            Permission.REBAC_CHECK,
            Permission.REBAC_WRITE,
            Permission.REBAC_DELETE,
            Permission.REBAC_LOOKUP,
            Permission.OUTBOX_REPLAY,
            Permission.METRICS_READ,
        }
    ),
    "admin": frozenset(Permission),
}


class AuthError(Exception):
    """Base authentication/authorization exception."""

    status_code: int = 401
    error_code: str = "AUTH_ERROR"

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


class AuthenticationError(AuthError):
    """Raised when a bearer token is missing, malformed, tampered, or expired."""

    status_code: int = 401
    error_code: str = "UNAUTHENTICATED"


class ForbiddenError(AuthError):
    """Raised when an authenticated principal lacks required permission."""

    status_code: int = 403
    error_code: str = "FORBIDDEN"


class TenantIsolationError(ForbiddenError):
    """Raised when a principal attempts cross-tenant IDOR or boundary violation."""

    status_code: int = 403
    error_code: str = "TENANT_ISOLATION_VIOLATION"


@dataclass(frozen=True, slots=True)
class Principal:
    """Authenticated caller identity bound strictly to a single tenant."""

    subject_id: str
    tenant_id: str
    roles: tuple[str, ...] = ("operator",)
    permissions: frozenset[Permission] = frozenset()
    token_id: str = ""

    def effective_permissions(self) -> frozenset[Permission]:
        """Compute the union of explicit permissions and role-granted permissions."""
        perms: set[Permission] = set(self.permissions)
        for role in self.roles:
            perms.update(ROLE_PERMISSIONS.get(role, frozenset()))
        return frozenset(perms)


class LocalRBACPolicy:
    """Enforces local RBAC permissions and strict tenant boundary checks."""

    def authorize(self, principal: Principal, permission: Permission) -> None:
        """Raise ForbiddenError if principal does not hold permission."""
        if permission not in principal.effective_permissions():
            msg = (
                f"Principal '{principal.subject_id}' in tenant '{principal.tenant_id}' "
                f"lacks permission '{permission.value}'"
            )
            raise ForbiddenError(msg)

    def assert_tenant_access(self, principal: Principal, resource_tenant_id: str) -> None:
        """Raise TenantIsolationError if resource_tenant_id differs from principal.tenant_id."""
        if not resource_tenant_id or principal.tenant_id != resource_tenant_id:
            msg = (
                f"Cross-tenant access denied for principal '{principal.subject_id}' "
                f"(principal tenant '{principal.tenant_id}' != resource tenant '{resource_tenant_id}')"
            )
            raise TenantIsolationError(msg)


DEFAULT_SIGNING_SECRET: str = os.environ.get(
    "R07_F09_HMAC_SECRET",
    "strataiq-r07-f09-local-dev-hmac-secret-v1",
)


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode(encoded + padding)


def sign_bearer_token(
    subject_id: str,
    tenant_id: str,
    roles: tuple[str, ...] | list[str] = ("operator",),
    permissions: list[str] | tuple[str, ...] | None = None,
    secret: str = DEFAULT_SIGNING_SECRET,
    ttl_seconds: int = 3600,
    issued_at: int | None = None,
    token_id: str = "",
) -> str:
    """Mint a compact HMAC-SHA256 signed bearer token."""
    now = int(time.time()) if issued_at is None else int(issued_at)
    header = {"alg": "HS256", "typ": "R07-F09-BEARER"}
    payload: dict[str, Any] = {
        "sub": subject_id,
        "tid": tenant_id,
        "roles": list(roles),
        "perms": list(permissions) if permissions else [],
        "iat": now,
        "exp": now + int(ttl_seconds),
        "jti": token_id or f"tok-{now}-{subject_id}",
    }
    header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{header_b64}.{payload_b64}.{_b64url_encode(sig)}"


def verify_bearer_token(
    token: str,
    secret: str = DEFAULT_SIGNING_SECRET,
    now: int | None = None,
) -> Principal:
    """Verify HMAC-SHA256 signature and expiration, returning a Principal."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise AuthenticationError("Malformed bearer token")
    header_b64, payload_b64, sig_b64 = parts
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected_sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    try:
        actual_sig = _b64url_decode(sig_b64)
    except Exception as exc:
        raise AuthenticationError("Invalid bearer token signature encoding") from exc
    if not hmac.compare_digest(expected_sig, actual_sig):
        raise AuthenticationError("Invalid bearer token signature")
    try:
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except Exception as exc:
        raise AuthenticationError("Invalid bearer token payload") from exc

    if not isinstance(payload, dict):
        raise AuthenticationError("Bearer token payload must be a JSON object")

    current_ts = int(time.time()) if now is None else int(now)
    exp = payload.get("exp")
    if not isinstance(exp, int) or exp <= current_ts:
        raise AuthenticationError("Bearer token has expired")

    subject_id = payload.get("sub")
    tenant_id = payload.get("tid")
    if not isinstance(subject_id, str) or not subject_id.strip():
        raise AuthenticationError("Bearer token missing subject")
    if not isinstance(tenant_id, str) or not tenant_id.strip():
        raise AuthenticationError("Bearer token missing tenant_id")

    raw_roles = payload.get("roles", ["viewer"])
    roles = tuple(str(r) for r in raw_roles) if isinstance(raw_roles, list) else ("viewer",)

    raw_perms = payload.get("perms", [])
    parsed_perms: set[Permission] = set()
    if isinstance(raw_perms, list):
        for item in raw_perms:
            try:
                parsed_perms.add(Permission(str(item)))
            except ValueError:
                continue

    return Principal(
        subject_id=subject_id.strip(),
        tenant_id=tenant_id.strip(),
        roles=roles,
        permissions=frozenset(parsed_perms),
        token_id=str(payload.get("jti", "")),
    )


def authenticate_bearer_header(
    authorization_header: str | None,
    secret: str = DEFAULT_SIGNING_SECRET,
    now: int | None = None,
) -> Principal:
    """Parse an HTTP Authorization header ('Bearer <token>') and verify it."""
    if not authorization_header or not authorization_header.strip():
        raise AuthenticationError("Missing Authorization header")
    scheme, _, token = authorization_header.strip().partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        raise AuthenticationError("Authorization header must use Bearer scheme")
    return verify_bearer_token(token.strip(), secret=secret, now=now)
