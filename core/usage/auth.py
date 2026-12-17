from __future__ import annotations

import os
import hmac
import json
import time
import base64
import hashlib
from dataclasses import dataclass
from enum import Enum
from typing import Any

DEFAULT_SIGNING_SECRET: str = os.environ.get(
    "R07_F08_HMAC_SECRET",
    "r07-f08-local-dev-hmac-secret-do-not-use-in-prod",
)


class Permission(str, Enum):
    """Fine-grained RBAC permissions for the usage metering and billing pipeline."""

    USAGE_READ = "usage:read"
    USAGE_WRITE = "usage:write"
    USAGE_VERIFY = "usage:verify"
    USAGE_STREAM = "usage:stream"
    USAGE_ADMIN = "usage:admin"


ROLE_PERMISSIONS: dict[str, frozenset[Permission]] = {
    "viewer": frozenset({Permission.USAGE_READ, Permission.USAGE_VERIFY, Permission.USAGE_STREAM}),
    "operator": frozenset(
        {
            Permission.USAGE_READ,
            Permission.USAGE_WRITE,
            Permission.USAGE_VERIFY,
            Permission.USAGE_STREAM,
        }
    ),
    "billing_admin": frozenset(
        {
            Permission.USAGE_READ,
            Permission.USAGE_WRITE,
            Permission.USAGE_VERIFY,
            Permission.USAGE_STREAM,
            Permission.USAGE_ADMIN,
        }
    ),
    "admin": frozenset(Permission),
}


class AuthError(Exception):
    """Base authentication error mapped to HTTP 401."""

    status_code: int = 401
    code: str = "UNAUTHORIZED"

    def __init__(self, message: str, *, status_code: int | None = None, code: str | None = None) -> None:
        super().__init__(message)
        if status_code is not None:
            self.status_code = status_code
        if code is not None:
            self.code = code


class ForbiddenError(AuthError):
    """Authorization or cross-tenant isolation error mapped to HTTP 403."""

    status_code: int = 403
    code: str = "FORBIDDEN"


@dataclass(frozen=True)
class Principal:
    """Authenticated tenant-scoped caller identity."""

    subject: str
    tenant_id: str
    roles: tuple[str, ...] = ("operator",)
    scopes: tuple[str, ...] = ()
    issued_at: int = 0
    expires_at: int = 0

    def effective_permissions(self) -> frozenset[Permission]:
        perms: set[Permission] = set()
        for role in self.roles:
            perms.update(ROLE_PERMISSIONS.get(role, frozenset()))
        for scope in self.scopes:
            try:
                perms.add(Permission(scope))
            except ValueError:
                continue
        return frozenset(perms)


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    try:
        return base64.urlsafe_b64decode((encoded + padding).encode("ascii"))
    except Exception as exc:
        raise AuthError("Malformed bearer token encoding") from exc


def sign_bearer_token(
    subject: str,
    tenant_id: str,
    roles: tuple[str, ...] | list[str] = ("operator",),
    secret: str = DEFAULT_SIGNING_SECRET,
    ttl_seconds: int = 3600,
    scopes: tuple[str, ...] | list[str] = (),
    now: int | None = None,
) -> str:
    """Create a compact HMAC-SHA256 signed bearer token."""
    issued = int(time.time()) if now is None else int(now)
    header = {"alg": "HS256", "typ": "JWT"}
    payload: dict[str, Any] = {
        "sub": subject,
        "tenant_id": tenant_id,
        "roles": list(roles),
        "scopes": list(scopes),
        "iat": issued,
        "exp": issued + int(ttl_seconds),
    }
    header_b64 = _b64url_encode(json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    payload_b64 = _b64url_encode(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    signature = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{header_b64}.{payload_b64}.{_b64url_encode(signature)}"


def verify_bearer_token(
    token: str,
    secret: str = DEFAULT_SIGNING_SECRET,
    now: int | None = None,
) -> Principal:
    """Verify an HMAC-SHA256 bearer token and return a Principal."""
    raw = token.strip()
    if raw.lower().startswith("bearer "):
        raw = raw[7:].strip()
    if not raw:
        raise AuthError("Missing bearer token")

    parts = raw.split(".")
    if len(parts) != 3:
        raise AuthError("Malformed bearer token structure")

    header_b64, payload_b64, sig_b64 = parts
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected_sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    provided_sig = _b64url_decode(sig_b64)

    if not hmac.compare_digest(expected_sig, provided_sig):
        raise AuthError("Invalid bearer token signature")

    try:
        header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AuthError("Corrupted bearer token payload") from exc

    if header.get("alg") != "HS256":
        raise AuthError("Unsupported token algorithm")

    current_ts = int(time.time()) if now is None else int(now)
    exp = payload.get("exp")
    if not isinstance(exp, int) or current_ts >= exp:
        raise AuthError("Bearer token has expired")

    subject = payload.get("sub")
    tenant_id = payload.get("tenant_id")
    if not isinstance(subject, str) or not subject.strip():
        raise AuthError("Missing subject claim")
    if not isinstance(tenant_id, str) or not tenant_id.strip():
        raise AuthError("Missing tenant_id claim")

    roles_raw = payload.get("roles", [])
    scopes_raw = payload.get("scopes", [])
    roles = tuple(str(r) for r in roles_raw) if isinstance(roles_raw, list) else ()
    scopes = tuple(str(s) for s in scopes_raw) if isinstance(scopes_raw, list) else ()
    iat = int(payload.get("iat", 0)) if isinstance(payload.get("iat"), int) else 0

    return Principal(
        subject=subject,
        tenant_id=tenant_id,
        roles=roles,
        scopes=scopes,
        issued_at=iat,
        expires_at=exp,
    )


class LocalRBACPolicy:
    """Strict multi-tenant RBAC policy preventing privilege escalation and IDOR."""

    def authorize(
        self,
        principal: Principal,
        permission: Permission,
        target_tenant_id: str | None = None,
    ) -> None:
        if target_tenant_id is not None:
            self.assert_tenant_access(principal, target_tenant_id)
        if permission not in principal.effective_permissions():
            raise ForbiddenError(f"Principal {principal.subject!r} lacks required permission {permission.value!r}")

    def assert_tenant_access(self, principal: Principal, resource_tenant_id: str) -> None:
        """Enforce strict tenant isolation; cross-tenant access always raises HTTP 403."""
        if principal.tenant_id != resource_tenant_id:
            raise ForbiddenError(
                f"Cross-tenant access denied for tenant {principal.tenant_id!r} on resource "
                f"owned by {resource_tenant_id!r}"
            )
