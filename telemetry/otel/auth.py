"""Authentication, HMAC-SHA256 bearer tokens, and multi-tenant RBAC for R07-F11."""

from __future__ import annotations

import hmac
import json
import time
import base64
import hashlib
from dataclasses import dataclass
from enum import Enum
from typing import Any


class Permission(str, Enum):
    """Fine-grained permissions enforced by the R07-F11 RBAC policy."""

    TELEMETRY_INGEST = "telemetry:ingest"
    TELEMETRY_READ = "telemetry:read"
    TELEMETRY_VERIFY = "telemetry:verify"
    TELEMETRY_ADMIN = "telemetry:admin"


class Role(str, Enum):
    """Built-in roles mapped to R07-F11 permissions."""

    VIEWER = "viewer"
    INGESTOR = "ingestor"
    AUDITOR = "auditor"
    ADMIN = "admin"


ROLE_PERMISSIONS: dict[str, frozenset[Permission]] = {
    Role.VIEWER.value: frozenset({Permission.TELEMETRY_READ}),
    Role.INGESTOR.value: frozenset({Permission.TELEMETRY_INGEST, Permission.TELEMETRY_READ}),
    Role.AUDITOR.value: frozenset({Permission.TELEMETRY_READ, Permission.TELEMETRY_VERIFY}),
    Role.ADMIN.value: frozenset(
        {
            Permission.TELEMETRY_INGEST,
            Permission.TELEMETRY_READ,
            Permission.TELEMETRY_VERIFY,
            Permission.TELEMETRY_ADMIN,
        }
    ),
}


class AuthError(Exception):
    """Base authentication/authorization error carrying an HTTP status code."""

    def __init__(self, message: str, status_code: int, code: str) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code


class AuthenticationError(AuthError):
    """Raised when bearer credentials are missing, malformed, expired, or invalid."""

    def __init__(self, message: str = "Authentication failed", code: str = "AUTHENTICATION_FAILED") -> None:
        super().__init__(message=message, status_code=401, code=code)


class AuthorizationError(AuthError):
    """Raised when a principal lacks required permissions."""

    def __init__(self, message: str = "Forbidden", code: str = "PERMISSION_DENIED") -> None:
        super().__init__(message=message, status_code=403, code=code)


class TenantIsolationError(AuthorizationError):
    """Raised on cross-tenant access attempts (IDOR protection)."""

    def __init__(self, principal_tenant: str, target_tenant: str) -> None:
        super().__init__(
            message=f"Cross-tenant access denied: principal tenant {principal_tenant!r} "
            f"cannot access tenant {target_tenant!r}",
            code="TENANT_ISOLATION_VIOLATION",
        )


@dataclass(frozen=True)
class Principal:
    """Authenticated caller identity bound to a single tenant."""

    subject: str
    tenant_id: str
    roles: tuple[str, ...] = (Role.VIEWER.value,)
    scopes: tuple[str, ...] = ()
    issued_at: int = 0
    expires_at: int = 0


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * ((4 - len(encoded) % 4) % 4)
    return base64.urlsafe_b64decode(encoded + padding)


class HMACTokenSigner:
    """Stateless HMAC-SHA256 bearer token signer and verifier."""

    def __init__(self, secret: str) -> None:
        if not secret:
            raise ValueError("HMAC signing secret must be non-empty")
        self._secret = secret.encode("utf-8")

    def sign(self, principal: Principal, ttl_seconds: int = 3600, now: int | None = None) -> str:
        """Issue a signed bearer token for the given principal."""
        issued_at = int(time.time()) if now is None else now
        expires_at = issued_at + max(1, ttl_seconds)
        payload: dict[str, Any] = {
            "sub": principal.subject,
            "tenant_id": principal.tenant_id,
            "roles": list(principal.roles),
            "scopes": list(principal.scopes),
            "iat": issued_at,
            "exp": expires_at,
        }
        body_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        body_b64 = _b64url_encode(body_bytes)
        sig = hmac.new(self._secret, body_b64.encode("ascii"), hashlib.sha256).digest()
        sig_b64 = _b64url_encode(sig)
        return f"{body_b64}.{sig_b64}"

    def verify(self, raw_token: str | None, now: int | None = None) -> Principal:
        """Verify an HMAC-SHA256 bearer token and return the authenticated Principal."""
        if not raw_token or not raw_token.strip():
            raise AuthenticationError("Missing bearer token", code="MISSING_TOKEN")

        token = raw_token.strip()
        if token.lower().startswith("bearer "):
            token = token[7:].strip()

        parts = token.split(".")
        if len(parts) != 2 or not parts[0] or not parts[1]:
            raise AuthenticationError("Malformed bearer token", code="MALFORMED_TOKEN")

        body_b64, sig_b64 = parts
        expected_sig = hmac.new(self._secret, body_b64.encode("ascii"), hashlib.sha256).digest()
        try:
            provided_sig = _b64url_decode(sig_b64)
        except Exception as exc:
            raise AuthenticationError("Invalid token signature encoding", code="INVALID_SIGNATURE") from exc

        if not hmac.compare_digest(expected_sig, provided_sig):
            raise AuthenticationError("Token signature verification failed", code="INVALID_SIGNATURE")

        try:
            payload = json.loads(_b64url_decode(body_b64).decode("utf-8"))
        except Exception as exc:
            raise AuthenticationError("Invalid token payload", code="INVALID_PAYLOAD") from exc

        if not isinstance(payload, dict):
            raise AuthenticationError("Token payload must be a JSON object", code="INVALID_PAYLOAD")

        subject = payload.get("sub")
        tenant_id = payload.get("tenant_id")
        exp = payload.get("exp")
        iat = payload.get("iat", 0)
        if not isinstance(subject, str) or not subject:
            raise AuthenticationError("Token missing subject", code="INVALID_CLAIMS")
        if not isinstance(tenant_id, str) or not tenant_id:
            raise AuthenticationError("Token missing tenant_id", code="INVALID_CLAIMS")
        if not isinstance(exp, int):
            raise AuthenticationError("Token missing numeric exp", code="INVALID_CLAIMS")

        current_ts = int(time.time()) if now is None else now
        if current_ts >= exp:
            raise AuthenticationError("Bearer token has expired", code="TOKEN_EXPIRED")

        raw_roles = payload.get("roles", [])
        raw_scopes = payload.get("scopes", [])
        roles = tuple(str(r) for r in raw_roles) if isinstance(raw_roles, list) else ()
        scopes = tuple(str(s) for s in raw_scopes) if isinstance(raw_scopes, list) else ()

        return Principal(
            subject=subject,
            tenant_id=tenant_id,
            roles=roles,
            scopes=scopes,
            issued_at=int(iat) if isinstance(iat, int) else 0,
            expires_at=exp,
        )


class LocalRBACPolicy:
    """Multi-tenant RBAC policy enforcing permission grants and strict tenant isolation."""

    def __init__(self, role_map: dict[str, frozenset[Permission]] | None = None) -> None:
        self._role_map = dict(ROLE_PERMISSIONS if role_map is None else role_map)

    def effective_permissions(self, principal: Principal) -> frozenset[Permission]:
        """Compute the union of permissions granted by the principal's roles and scopes."""
        granted: set[Permission] = set()
        for role in principal.roles:
            granted.update(self._role_map.get(role, frozenset()))
        for scope in principal.scopes:
            try:
                granted.add(Permission(scope))
            except ValueError:
                continue
        return frozenset(granted)

    def has_permission(self, principal: Principal, permission: Permission) -> bool:
        """Return True if principal holds the requested permission."""
        return permission in self.effective_permissions(principal)

    def authorize(
        self,
        principal: Principal,
        permission: Permission,
        target_tenant_id: str | None = None,
    ) -> None:
        """Enforce both RBAC permission and strict tenant isolation."""
        if target_tenant_id is not None and principal.tenant_id != target_tenant_id:
            raise TenantIsolationError(principal_tenant=principal.tenant_id, target_tenant=target_tenant_id)
        if not self.has_permission(principal, permission):
            raise AuthorizationError(
                message=f"Principal {principal.subject!r} lacks permission {permission.value!r}",
                code="PERMISSION_DENIED",
            )
