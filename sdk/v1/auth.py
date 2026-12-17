"""Multi-tenant RBAC policy and HMAC-SHA256 bearer token authentication for R07-F16."""

from __future__ import annotations

import hmac
import json
import time
import base64
import hashlib
import secrets
from dataclasses import dataclass
from enum import StrEnum
from typing import Any


class Permission(StrEnum):
    """Fine-grained RBAC permissions for R07-F16 operations."""

    GRANTS_READ = "sdk:grants:read"
    GRANTS_WRITE = "sdk:grants:write"
    GRANTS_REVOKE = "sdk:grants:revoke"
    SCHEMAS_READ = "sdk:schemas:read"
    SDK_GENERATE = "sdk:artifacts:generate"
    AUDIT_READ = "sdk:audit:read"
    AUDIT_VERIFY = "sdk:audit:verify"
    METRICS_READ = "sdk:metrics:read"
    GATEWAY_VALIDATE = "sdk:gateway:validate"


class Role(StrEnum):
    """Standard RBAC roles supported by LocalRBACPolicy."""

    ADMIN = "admin"
    DEVELOPER = "developer"
    GATEWAY = "gateway"
    AUDITOR = "auditor"
    VIEWER = "viewer"


ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.ADMIN: frozenset(Permission),
    Role.DEVELOPER: frozenset(
        {
            Permission.GRANTS_READ,
            Permission.GRANTS_WRITE,
            Permission.GRANTS_REVOKE,
            Permission.SCHEMAS_READ,
            Permission.SDK_GENERATE,
            Permission.AUDIT_READ,
            Permission.GATEWAY_VALIDATE,
        }
    ),
    Role.GATEWAY: frozenset(
        {
            Permission.SCHEMAS_READ,
            Permission.GATEWAY_VALIDATE,
            Permission.METRICS_READ,
        }
    ),
    Role.AUDITOR: frozenset(
        {
            Permission.GRANTS_READ,
            Permission.SCHEMAS_READ,
            Permission.AUDIT_READ,
            Permission.AUDIT_VERIFY,
            Permission.METRICS_READ,
        }
    ),
    Role.VIEWER: frozenset(
        {
            Permission.GRANTS_READ,
            Permission.SCHEMAS_READ,
        }
    ),
}


@dataclass(frozen=True, slots=True)
class Principal:
    """Authenticated caller identity bound to a single tenant."""

    subject: str
    tenant_id: str
    roles: tuple[Role, ...]
    scopes: tuple[str, ...] = ()
    issued_at: int = 0
    expires_at: int = 0
    token_id: str = ""


class AuthError(Exception):
    """Base authentication and authorization exception."""

    def __init__(self, message: str, *, code: str = "AUTH_ERROR", status_code: int = 401) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.status_code = status_code


class UnauthenticatedError(AuthError):
    """Raised when credentials are missing, malformed, expired, or invalid."""

    def __init__(self, message: str = "Authentication required", *, code: str = "UNAUTHENTICATED") -> None:
        super().__init__(message, code=code, status_code=401)


class ForbiddenError(AuthError):
    """Raised when an authenticated principal lacks required permissions."""

    def __init__(self, message: str = "Permission denied", *, code: str = "FORBIDDEN") -> None:
        super().__init__(message, code=code, status_code=403)


class TenantIsolationError(ForbiddenError):
    """Raised on cross-tenant access attempts (IDOR protection)."""

    def __init__(self, message: str = "Cross-tenant access denied") -> None:
        super().__init__(message, code="TENANT_ISOLATION_VIOLATION")


class LocalRBACPolicy:
    """Deterministic local RBAC and multi-tenant isolation evaluator."""

    def __init__(self, role_permissions: dict[Role, frozenset[Permission]] | None = None) -> None:
        self._role_permissions = role_permissions or ROLE_PERMISSIONS

    def effective_permissions(self, principal: Principal) -> frozenset[Permission]:
        """Compute union of all permissions granted to principal's roles."""
        perms: set[Permission] = set()
        for role in principal.roles:
            perms.update(self._role_permissions.get(role, frozenset()))
        return frozenset(perms)

    def has_permission(self, principal: Principal, permission: Permission) -> bool:
        """Return True if principal holds the specified permission."""
        return permission in self.effective_permissions(principal)

    def require_permission(self, principal: Principal, permission: Permission) -> None:
        """Assert that principal holds permission or raise ForbiddenError (HTTP 403)."""
        if not self.has_permission(principal, permission):
            msg = f"Principal {principal.subject!r} lacks permission {permission.value!r}"
            raise ForbiddenError(msg)

    def enforce_tenant_isolation(self, principal: Principal, resource_tenant_id: str) -> None:
        """Assert that resource_tenant_id matches principal.tenant_id or raise HTTP 403."""
        if not principal.tenant_id or principal.tenant_id != resource_tenant_id:
            msg = f"Principal tenant {principal.tenant_id!r} cannot access tenant {resource_tenant_id!r}"
            raise TenantIsolationError(msg)


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    try:
        return base64.urlsafe_b64decode(encoded + padding)
    except (ValueError, TypeError) as exc:
        raise UnauthenticatedError("Malformed bearer token encoding", code="INVALID_TOKEN") from exc


class HMACTokenSigner:
    """HMAC-SHA256 compact bearer token signer and verifier."""

    def __init__(
        self,
        secret: str,
        *,
        issuer: str = "strataiq.r07.f16",
        clock_skew_seconds: int = 5,
    ) -> None:
        if not secret or len(secret) < 16:
            raise ValueError("HMAC signing secret must be at least 16 characters")
        self._secret_bytes = secret.encode("utf-8")
        self._issuer = issuer
        self._clock_skew_seconds = clock_skew_seconds

    def _compute_signature(self, signing_input: bytes) -> bytes:
        return hmac.new(self._secret_bytes, signing_input, hashlib.sha256).digest()

    def sign(self, principal: Principal, *, ttl_seconds: int = 3600, now: int | None = None) -> str:
        """Sign a Principal into an HMAC-SHA256 bearer token."""
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        iat = int(time.time()) if now is None else now
        exp = iat + ttl_seconds
        jti = principal.token_id or secrets.token_hex(12)
        header = {"alg": "HS256", "typ": "JWT"}
        payload: dict[str, Any] = {
            "iss": self._issuer,
            "sub": principal.subject,
            "tenant_id": principal.tenant_id,
            "roles": [role.value for role in principal.roles],
            "scopes": list(principal.scopes),
            "iat": iat,
            "exp": exp,
            "jti": jti,
        }
        header_b64 = _b64url_encode(json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        payload_b64 = _b64url_encode(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        sig_b64 = _b64url_encode(self._compute_signature(signing_input))
        return f"{header_b64}.{payload_b64}.{sig_b64}"

    def verify(self, token: str, *, now: int | None = None) -> Principal:
        """Verify an HMAC-SHA256 bearer token and return its Principal."""
        parts = token.strip().split(".")
        if len(parts) != 3:
            raise UnauthenticatedError("Malformed bearer token structure", code="INVALID_TOKEN")
        header_b64, payload_b64, sig_b64 = parts
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        expected_sig = self._compute_signature(signing_input)
        provided_sig = _b64url_decode(sig_b64)
        if not hmac.compare_digest(expected_sig, provided_sig):
            raise UnauthenticatedError("Invalid bearer token signature", code="INVALID_SIGNATURE")

        try:
            header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
            payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise UnauthenticatedError("Corrupted bearer token JSON", code="INVALID_TOKEN") from exc

        if not isinstance(header, dict) or header.get("alg") != "HS256":
            raise UnauthenticatedError("Unsupported token algorithm", code="INVALID_TOKEN")
        if not isinstance(payload, dict):
            raise UnauthenticatedError("Invalid token payload", code="INVALID_TOKEN")
        if payload.get("iss") != self._issuer:
            raise UnauthenticatedError("Invalid token issuer", code="INVALID_ISSUER")

        current_ts = int(time.time()) if now is None else now
        exp = payload.get("exp")
        iat = payload.get("iat", 0)
        if not isinstance(exp, int) or current_ts > exp + self._clock_skew_seconds:
            raise UnauthenticatedError("Bearer token has expired", code="TOKEN_EXPIRED")

        subject = payload.get("sub")
        tenant_id = payload.get("tenant_id")
        raw_roles = payload.get("roles")
        raw_scopes = payload.get("scopes", [])
        if not isinstance(subject, str) or not subject:
            raise UnauthenticatedError("Token missing subject claim", code="INVALID_TOKEN")
        if not isinstance(tenant_id, str) or not tenant_id:
            raise UnauthenticatedError("Token missing tenant_id claim", code="INVALID_TOKEN")
        if not isinstance(raw_roles, list) or not raw_roles:
            raise UnauthenticatedError("Token missing roles claim", code="INVALID_TOKEN")

        try:
            roles = tuple(Role(str(item)) for item in raw_roles)
        except ValueError as exc:
            raise UnauthenticatedError("Token contains unknown role", code="INVALID_ROLE") from exc

        scopes = tuple(str(item) for item in raw_scopes) if isinstance(raw_scopes, list) else ()
        return Principal(
            subject=subject,
            tenant_id=tenant_id,
            roles=roles,
            scopes=scopes,
            issued_at=int(iat) if isinstance(iat, int) else 0,
            expires_at=exp,
            token_id=str(payload.get("jti", "")),
        )

    def authenticate_authorization_header(self, header_value: str | None, *, now: int | None = None) -> Principal:
        """Extract and verify a Bearer token from an Authorization HTTP header."""
        if not header_value:
            raise UnauthenticatedError("Missing Authorization header", code="MISSING_AUTH_HEADER")
        scheme, _, token = header_value.strip().partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            raise UnauthenticatedError("Authorization header must use Bearer scheme", code="INVALID_AUTH_SCHEME")
        return self.verify(token.strip(), now=now)
