from __future__ import annotations

import hmac
import json
import time
import uuid
import base64
import hashlib
from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum


class Permission(str, Enum):
    """RBAC permissions for the R24 hybrid lexical-vector search adapter."""

    SEARCH_READ = "search:read"
    SEARCH_WRITE = "search:write"
    CHECKPOINT_READ = "checkpoint:read"
    CHECKPOINT_WRITE = "checkpoint:write"
    AUDIT_VERIFY = "audit:verify"
    METRICS_READ = "metrics:read"
    ADMIN = "search:admin"


ROLE_PERMISSIONS: dict[str, frozenset[Permission]] = {
    "viewer": frozenset(
        {
            Permission.SEARCH_READ,
            Permission.CHECKPOINT_READ,
            Permission.METRICS_READ,
        }
    ),
    "sync_worker": frozenset(
        {
            Permission.SEARCH_READ,
            Permission.SEARCH_WRITE,
            Permission.CHECKPOINT_READ,
            Permission.CHECKPOINT_WRITE,
        }
    ),
    "editor": frozenset(
        {
            Permission.SEARCH_READ,
            Permission.SEARCH_WRITE,
            Permission.CHECKPOINT_READ,
            Permission.CHECKPOINT_WRITE,
            Permission.AUDIT_VERIFY,
            Permission.METRICS_READ,
        }
    ),
    "admin": frozenset(Permission),
}


class AuthenticationError(Exception):
    """Raised when bearer token authentication fails (maps to HTTP 401)."""


class AuthorizationError(Exception):
    """Raised when RBAC permission or tenant isolation check fails (maps to HTTP 403)."""


@dataclass(frozen=True)
class Principal:
    """Authenticated caller identity bound to a single tenant."""

    subject: str
    tenant_id: str
    roles: tuple[str, ...]
    permissions: frozenset[Permission]
    token_id: str | None = None
    issued_at: int | None = None
    expires_at: int | None = None

    def has_permission(self, permission: Permission) -> bool:
        return Permission.ADMIN in self.permissions or permission in self.permissions

    def can_access_tenant(self, tenant_id: str) -> bool:
        return bool(self.tenant_id) and self.tenant_id == tenant_id


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * ((4 - len(encoded) % 4) % 4)
    return base64.urlsafe_b64decode((encoded + padding).encode("ascii"))


def _resolve_permissions(roles: Sequence[str], extra_permissions: Sequence[str] | None = None) -> frozenset[Permission]:
    resolved: set[Permission] = set()
    for role in roles:
        resolved.update(ROLE_PERMISSIONS.get(role, frozenset()))
    if extra_permissions:
        for perm_name in extra_permissions:
            try:
                resolved.add(Permission(perm_name))
            except ValueError:
                continue
    return frozenset(resolved)


def sign_bearer_token(
    subject: str,
    tenant_id: str,
    roles: Sequence[str],
    secret: str,
    *,
    ttl_seconds: int = 3600,
    extra_permissions: Sequence[str] | None = None,
    now: int | None = None,
    token_id: str | None = None,
) -> str:
    """Create an HMAC-SHA256 signed bearer token bound to subject and tenant_id."""
    if not subject.strip():
        raise ValueError("subject must be non-empty")
    if not tenant_id.strip():
        raise ValueError("tenant_id must be non-empty")
    if not secret:
        raise ValueError("secret must be non-empty")

    issued_at = int(time.time()) if now is None else int(now)
    payload: dict[str, object] = {
        "sub": subject,
        "tenant_id": tenant_id,
        "roles": list(roles),
        "perms": list(extra_permissions) if extra_permissions else [],
        "jti": token_id or str(uuid.uuid4()),
        "iat": issued_at,
        "exp": issued_at + ttl_seconds,
    }
    payload_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    payload_b64 = _b64url_encode(payload_bytes)
    sig = hmac.new(secret.encode("utf-8"), payload_b64.encode("ascii"), hashlib.sha256).digest()
    return f"{payload_b64}.{_b64url_encode(sig)}"


def verify_bearer_token(token: str, secret: str, *, now: int | None = None) -> Principal:
    """Verify an HMAC-SHA256 bearer token and return its Principal."""
    raw = token.strip()
    if raw.lower().startswith("bearer "):
        raw = raw[7:].strip()
    if not raw or "." not in raw:
        raise AuthenticationError("Malformed bearer token")

    parts = raw.split(".")
    if len(parts) != 2:
        raise AuthenticationError("Invalid bearer token structure")

    payload_b64, sig_b64 = parts
    expected_sig = hmac.new(secret.encode("utf-8"), payload_b64.encode("ascii"), hashlib.sha256).digest()
    try:
        provided_sig = _b64url_decode(sig_b64)
    except Exception as exc:
        raise AuthenticationError("Invalid bearer token signature encoding") from exc

    if not hmac.compare_digest(provided_sig, expected_sig):
        raise AuthenticationError("Invalid bearer token signature")

    try:
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except Exception as exc:
        raise AuthenticationError("Invalid bearer token payload") from exc

    if not isinstance(payload, dict):
        raise AuthenticationError("Bearer token payload must be a JSON object")

    subject = payload.get("sub")
    tenant_id = payload.get("tenant_id")
    exp = payload.get("exp")
    iat = payload.get("iat")
    roles_raw = payload.get("roles", [])
    perms_raw = payload.get("perms", [])
    jti = payload.get("jti")

    if not isinstance(subject, str) or not subject.strip():
        raise AuthenticationError("Bearer token missing subject")
    if not isinstance(tenant_id, str) or not tenant_id.strip():
        raise AuthenticationError("Bearer token missing tenant_id")
    if not isinstance(exp, int):
        raise AuthenticationError("Bearer token missing valid exp claim")

    current_ts = int(time.time()) if now is None else int(now)
    if current_ts >= exp:
        raise AuthenticationError("Bearer token has expired")

    roles = tuple(str(r) for r in roles_raw) if isinstance(roles_raw, list) else ()
    extra_perms = [str(p) for p in perms_raw] if isinstance(perms_raw, list) else []
    permissions = _resolve_permissions(roles, extra_perms)

    return Principal(
        subject=subject,
        tenant_id=tenant_id,
        roles=roles,
        permissions=permissions,
        token_id=str(jti) if jti is not None else None,
        issued_at=int(iat) if isinstance(iat, int) else None,
        expires_at=exp,
    )


class LocalRBACPolicy:
    """Tenant-isolated local RBAC evaluator using HMAC-SHA256 bearer tokens."""

    def __init__(self, secret: str) -> None:
        if not secret:
            raise ValueError("RBAC secret must be non-empty")
        self._secret = secret

    @property
    def secret(self) -> str:
        return self._secret

    def authenticate_header(self, authorization_header: str | None, *, now: int | None = None) -> Principal:
        if not authorization_header or not authorization_header.strip():
            raise AuthenticationError("Missing Authorization header")
        if not authorization_header.strip().lower().startswith("bearer "):
            raise AuthenticationError("Authorization header must use Bearer scheme")
        return verify_bearer_token(authorization_header, self._secret, now=now)

    def authorize(
        self,
        principal: Principal,
        permission: Permission,
        target_tenant_id: str | None = None,
    ) -> None:
        if not principal.has_permission(permission):
            raise AuthorizationError(f"Principal {principal.subject!r} lacks permission {permission.value!r}")
        if target_tenant_id is not None and not principal.can_access_tenant(target_tenant_id):
            raise AuthorizationError("Cross-tenant access denied")
