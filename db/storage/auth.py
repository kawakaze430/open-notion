from __future__ import annotations

import os
import hmac
import json
import time
import base64
import hashlib
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class Permission(StrEnum):
    """Fine-grained RBAC permissions for R07-F17 storage partitioning & backup."""

    PARTITION_READ = "storage.partition:read"
    PARTITION_WRITE = "storage.partition:write"
    BACKUP_EXECUTE = "storage.backup:execute"
    BACKUP_VERIFY = "storage.backup:verify"
    AUDIT_READ = "storage.audit:read"
    ADMIN = "storage.admin"


class Role(StrEnum):
    """Standard RBAC roles mapped to R07-F17 permissions."""

    VIEWER = "viewer"
    OPERATOR = "operator"
    STORAGE_ADMIN = "storage_admin"
    PLATFORM_ADMIN = "platform_admin"


ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.VIEWER: frozenset({Permission.PARTITION_READ, Permission.AUDIT_READ}),
    Role.OPERATOR: frozenset(
        {
            Permission.PARTITION_READ,
            Permission.PARTITION_WRITE,
            Permission.BACKUP_EXECUTE,
            Permission.BACKUP_VERIFY,
            Permission.AUDIT_READ,
        }
    ),
    Role.STORAGE_ADMIN: frozenset(
        {
            Permission.PARTITION_READ,
            Permission.PARTITION_WRITE,
            Permission.BACKUP_EXECUTE,
            Permission.BACKUP_VERIFY,
            Permission.AUDIT_READ,
            Permission.ADMIN,
        }
    ),
    Role.PLATFORM_ADMIN: frozenset(Permission),
}


class AuthenticationError(Exception):
    """Raised when bearer authentication fails (HTTP 401)."""


class AuthorizationError(Exception):
    """Raised when an authenticated principal lacks required permissions (HTTP 403)."""


class TenantIsolationError(AuthorizationError):
    """Raised when a principal attempts cross-tenant access / IDOR (HTTP 403)."""


@dataclass(frozen=True, slots=True)
class Principal:
    """Authenticated caller identity bound to a tenant and RBAC roles/permissions."""

    subject: str
    tenant_id: str
    roles: frozenset[Role] = field(default_factory=frozenset)
    permissions: frozenset[Permission] = field(default_factory=frozenset)
    token_id: str = ""

    def effective_permissions(self) -> frozenset[Permission]:
        resolved: set[Permission] = set(self.permissions)
        for role in self.roles:
            resolved.update(ROLE_PERMISSIONS.get(role, frozenset()))
        return frozenset(resolved)

    def has_permission(self, permission: Permission) -> bool:
        effective = self.effective_permissions()
        return Permission.ADMIN in effective or permission in effective


class LocalRBACPolicy:
    """Enforces permission checks and strict multi-tenant isolation."""

    def authorize(
        self,
        principal: Principal,
        permission: Permission,
        resource_tenant_id: str | None = None,
    ) -> None:
        if resource_tenant_id is not None and resource_tenant_id != principal.tenant_id:
            msg = (
                f"Cross-tenant access denied: principal tenant '{principal.tenant_id}' "
                f"cannot access resource owned by tenant '{resource_tenant_id}'."
            )
            raise TenantIsolationError(msg)
        if not principal.has_permission(permission):
            msg = f"Principal '{principal.subject}' lacks required permission '{permission.value}'."
            raise AuthorizationError(msg)

    def enforce_tenant_match(self, principal: Principal, resource_tenant_id: str) -> None:
        if resource_tenant_id != principal.tenant_id:
            msg = (
                f"Tenant isolation violation: principal tenant '{principal.tenant_id}' "
                f"does not match '{resource_tenant_id}'."
            )
            raise TenantIsolationError(msg)


DEFAULT_TOKEN_SECRET: str = os.environ.get(
    "R07_F17_HMAC_SECRET",
    "r07-f17-dev-hmac-secret-do-not-use-in-prod",
)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode((encoded + padding).encode("ascii"))


def sign_bearer_token(
    subject: str,
    tenant_id: str,
    roles: list[str] | tuple[str, ...] | None = None,
    permissions: list[str] | tuple[str, ...] | None = None,
    *,
    secret: str = DEFAULT_TOKEN_SECRET,
    ttl_seconds: int = 3600,
    now_epoch: int | None = None,
    token_id: str = "tok-r07-f17",
) -> str:
    """Mint a compact HMAC-SHA256 signed bearer token."""
    issued_at = int(time.time()) if now_epoch is None else int(now_epoch)
    header = {"alg": "HS256", "typ": "R07-F17"}
    payload: dict[str, Any] = {
        "sub": subject,
        "tid": tenant_id,
        "roles": list(roles or [Role.OPERATOR.value]),
        "perms": list(permissions or []),
        "iat": issued_at,
        "exp": issued_at + ttl_seconds,
        "jti": token_id,
    }
    header_b64 = _b64url_encode(json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    payload_b64 = _b64url_encode(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{header_b64}.{payload_b64}.{_b64url_encode(sig)}"


def verify_bearer_token(
    token: str,
    *,
    secret: str = DEFAULT_TOKEN_SECRET,
    now_epoch: int | None = None,
) -> Principal:
    """Verify an HMAC-SHA256 bearer token and return a Principal."""
    raw = token.strip()
    if raw.lower().startswith("bearer "):
        raw = raw[7:].strip()
    if not raw:
        raise AuthenticationError("Missing bearer token.")
    parts = raw.split(".")
    if len(parts) != 3:
        raise AuthenticationError("Malformed bearer token format.")
    header_b64, payload_b64, sig_b64 = parts
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected_sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    try:
        actual_sig = _b64url_decode(sig_b64)
    except Exception as exc:
        raise AuthenticationError("Invalid bearer token signature encoding.") from exc
    if not hmac.compare_digest(expected_sig, actual_sig):
        raise AuthenticationError("Invalid bearer token signature.")
    try:
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except Exception as exc:
        raise AuthenticationError("Invalid bearer token payload.") from exc
    if not isinstance(payload, dict):
        raise AuthenticationError("Bearer token payload must be a JSON object.")
    now = int(time.time()) if now_epoch is None else int(now_epoch)
    exp = payload.get("exp")
    if not isinstance(exp, int) or exp < now:
        raise AuthenticationError("Bearer token has expired.")
    subject = payload.get("sub")
    tenant_id = payload.get("tid")
    if not isinstance(subject, str) or not subject or not isinstance(tenant_id, str) or not tenant_id:
        raise AuthenticationError("Bearer token missing required subject or tenant claims.")
    parsed_roles: set[Role] = set()
    for role_val in payload.get("roles", []):
        try:
            parsed_roles.add(Role(str(role_val)))
        except ValueError as exc:
            raise AuthenticationError(f"Unknown role in token: {role_val!r}") from exc
    parsed_perms: set[Permission] = set()
    for perm_val in payload.get("perms", []):
        try:
            parsed_perms.add(Permission(str(perm_val)))
        except ValueError as exc:
            raise AuthenticationError(f"Unknown permission in token: {perm_val!r}") from exc
    return Principal(
        subject=subject,
        tenant_id=tenant_id,
        roles=frozenset(parsed_roles),
        permissions=frozenset(parsed_perms),
        token_id=str(payload.get("jti", "")),
    )
