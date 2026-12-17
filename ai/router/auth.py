from __future__ import annotations

import os
import hmac
import json
import time
import base64
import hashlib
from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any

DEFAULT_SIGNING_SECRET: str = "r07-f10-local-dev-hmac-secret-v1"


class AuthenticationError(Exception):
    """Raised when a bearer token is missing, malformed, invalid, or expired."""

    status_code: int = 401
    error_code: str = "AUTHENTICATION_FAILED"


class AuthorizationError(Exception):
    """Raised when a principal lacks required permission or violates tenant isolation."""

    status_code: int = 403
    error_code: str = "AUTHORIZATION_DENIED"


class Permission(str, Enum):
    """RBAC permissions for the R38 Unified AI Router & DLP Guardrails API."""

    ROUTE_EXECUTE = "ai.router:execute"
    TRACE_READ = "ai.router:read"
    TRACE_VERIFY = "ai.router:verify"
    ROUTER_ADMIN = "ai.router:admin"


ROLE_PERMISSIONS: dict[str, frozenset[Permission]] = {
    "viewer": frozenset({Permission.TRACE_READ, Permission.TRACE_VERIFY}),
    "operator": frozenset(
        {
            Permission.ROUTE_EXECUTE,
            Permission.TRACE_READ,
            Permission.TRACE_VERIFY,
        }
    ),
    "admin": frozenset(
        {
            Permission.ROUTE_EXECUTE,
            Permission.TRACE_READ,
            Permission.TRACE_VERIFY,
            Permission.ROUTER_ADMIN,
        }
    ),
}


@dataclass(frozen=True, slots=True)
class Principal:
    """Authenticated tenant-scoped caller identity."""

    subject: str
    tenant_id: str
    roles: tuple[str, ...]
    scopes: frozenset[Permission]
    issued_at: int
    expires_at: int

    def has_permission(self, permission: Permission) -> bool:
        return permission in self.scopes


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * ((4 - len(encoded) % 4) % 4)
    try:
        return base64.urlsafe_b64decode((encoded + padding).encode("ascii"))
    except Exception as exc:
        msg = "Malformed base64url token segment"
        raise AuthenticationError(msg) from exc


class TokenManager:
    """HMAC-SHA256 bearer token issuer and verifier."""

    def __init__(self, secret: str | None = None) -> None:
        resolved = secret or os.environ.get("R07_F10_HMAC_SECRET") or DEFAULT_SIGNING_SECRET
        self._secret_bytes = resolved.encode("utf-8")

    def issue_token(
        self,
        *,
        subject: str,
        tenant_id: str,
        roles: Sequence[str] = ("operator",),
        ttl_seconds: int = 3600,
        extra_scopes: Sequence[Permission] = (),
        now: int | None = None,
    ) -> str:
        if not subject.strip() or not tenant_id.strip():
            msg = "Both subject and tenant_id must be non-empty"
            raise ValueError(msg)
        issued_at = int(time.time()) if now is None else int(now)
        expires_at = issued_at + max(1, int(ttl_seconds))
        role_list = sorted(set(roles))
        scope_set: set[str] = {p.value for p in extra_scopes}
        for role in role_list:
            for perm in ROLE_PERMISSIONS.get(role, frozenset()):
                scope_set.add(perm.value)

        payload: dict[str, Any] = {
            "sub": subject,
            "tid": tenant_id,
            "roles": role_list,
            "scopes": sorted(scope_set),
            "iat": issued_at,
            "exp": expires_at,
        }
        payload_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        payload_b64 = _b64url_encode(payload_bytes)
        sig_bytes = hmac.new(self._secret_bytes, payload_b64.encode("ascii"), hashlib.sha256).digest()
        sig_b64 = _b64url_encode(sig_bytes)
        return f"{payload_b64}.{sig_b64}"

    def verify_token(self, token: str, *, now: int | None = None) -> Principal:
        if not token or "." not in token:
            msg = "Malformed bearer token"
            raise AuthenticationError(msg)
        parts = token.split(".")
        if len(parts) != 2:
            msg = "Bearer token must have exactly two segments"
            raise AuthenticationError(msg)
        payload_b64, sig_b64 = parts
        expected_sig = hmac.new(
            self._secret_bytes,
            payload_b64.encode("ascii"),
            hashlib.sha256,
        ).digest()
        provided_sig = _b64url_decode(sig_b64)
        if not hmac.compare_digest(expected_sig, provided_sig):
            msg = "Invalid bearer token signature"
            raise AuthenticationError(msg)

        try:
            payload_obj = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        except Exception as exc:
            msg = "Invalid bearer token payload JSON"
            raise AuthenticationError(msg) from exc

        if not isinstance(payload_obj, dict):
            msg = "Bearer token payload must be a JSON object"
            raise AuthenticationError(msg)

        subject = payload_obj.get("sub")
        tenant_id = payload_obj.get("tid")
        roles_raw = payload_obj.get("roles", [])
        scopes_raw = payload_obj.get("scopes", [])
        issued_at = payload_obj.get("iat")
        expires_at = payload_obj.get("exp")

        if (
            not isinstance(subject, str)
            or not subject.strip()
            or not isinstance(tenant_id, str)
            or not tenant_id.strip()
            or not isinstance(issued_at, int)
            or not isinstance(expires_at, int)
        ):
            msg = "Bearer token missing required claims"
            raise AuthenticationError(msg)

        current_ts = int(time.time()) if now is None else int(now)
        if current_ts >= expires_at:
            msg = "Bearer token has expired"
            raise AuthenticationError(msg)

        roles = tuple(str(r) for r in roles_raw) if isinstance(roles_raw, list) else ()
        parsed_scopes: set[Permission] = set()
        if isinstance(scopes_raw, list):
            valid_values = {p.value: p for p in Permission}
            for item in scopes_raw:
                if isinstance(item, str) and item in valid_values:
                    parsed_scopes.add(valid_values[item])
        for role in roles:
            parsed_scopes.update(ROLE_PERMISSIONS.get(role, frozenset()))

        return Principal(
            subject=subject,
            tenant_id=tenant_id,
            roles=roles,
            scopes=frozenset(parsed_scopes),
            issued_at=issued_at,
            expires_at=expires_at,
        )

    @staticmethod
    def extract_bearer_token(authorization_header: str | None) -> str:
        if not authorization_header:
            msg = "Missing Authorization header"
            raise AuthenticationError(msg)
        parts = authorization_header.strip().split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
            msg = "Authorization header must use Bearer scheme"
            raise AuthenticationError(msg)
        return parts[1].strip()


class LocalRBACPolicy:
    """Strict tenant-isolated RBAC policy enforcer."""

    def authorize(
        self,
        principal: Principal,
        permission: Permission,
        *,
        target_tenant_id: str | None = None,
    ) -> None:
        if not principal.has_permission(permission):
            msg = f"Principal {principal.subject!r} lacks required permission {permission.value!r}"
            raise AuthorizationError(msg)
        if target_tenant_id is not None and principal.tenant_id != target_tenant_id:
            msg = (
                f"Cross-tenant access denied for tenant {principal.tenant_id!r} "
                f"targeting resource owned by {target_tenant_id!r}"
            )
            raise AuthorizationError(msg)
