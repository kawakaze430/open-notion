"""Multi-tenant RBAC and HMAC-SHA256 bearer token authentication for R07-F13."""

from __future__ import annotations

import hmac
import json
import time
import uuid
import base64
import hashlib
from dataclasses import dataclass
from enum import Enum
from typing import Any


class AuthError(Exception):
    """Base authentication and authorization exception."""

    status_code: int = 401
    error_code: str = "auth_error"

    def __init__(self, detail: str, *, error_code: str | None = None, status_code: int | None = None) -> None:
        super().__init__(detail)
        self.detail = detail
        if error_code is not None:
            self.error_code = error_code
        if status_code is not None:
            self.status_code = status_code


class AuthenticationError(AuthError):
    """Raised when bearer credentials are missing, malformed, expired, or invalid."""

    status_code: int = 401
    error_code: str = "authentication_failed"


class AuthorizationError(AuthError):
    """Raised when an authenticated principal lacks required permissions."""

    status_code: int = 403
    error_code: str = "authorization_denied"


class TenantIsolationError(AuthorizationError):
    """Raised on cross-tenant access attempts (IDOR protection)."""

    status_code: int = 403
    error_code: str = "cross_tenant_access_denied"


class Permission(str, Enum):
    """Granular permissions enforced by LocalRBACPolicy."""

    OUTBOX_ENQUEUE = "cloudevents.outbox:enqueue"
    OUTBOX_READ = "cloudevents.outbox:read"
    OUTBOX_DISPATCH = "cloudevents.outbox:dispatch"
    OUTBOX_REPLAY = "cloudevents.outbox:replay"
    OUTBOX_VERIFY = "cloudevents.outbox:verify"
    OUTBOX_STREAM = "cloudevents.outbox:stream"
    METRICS_READ = "cloudevents.metrics:read"


class Role(str, Enum):
    """Built-in RBAC roles for the workflow bridge."""

    ADMIN = "admin"
    OPERATOR = "operator"
    PRODUCER = "producer"
    AUDITOR = "auditor"
    VIEWER = "viewer"


ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.ADMIN: frozenset(Permission),
    Role.OPERATOR: frozenset(
        {
            Permission.OUTBOX_ENQUEUE,
            Permission.OUTBOX_READ,
            Permission.OUTBOX_DISPATCH,
            Permission.OUTBOX_REPLAY,
            Permission.OUTBOX_VERIFY,
            Permission.OUTBOX_STREAM,
            Permission.METRICS_READ,
        }
    ),
    Role.PRODUCER: frozenset(
        {
            Permission.OUTBOX_ENQUEUE,
            Permission.OUTBOX_READ,
            Permission.OUTBOX_STREAM,
        }
    ),
    Role.AUDITOR: frozenset(
        {
            Permission.OUTBOX_READ,
            Permission.OUTBOX_VERIFY,
            Permission.OUTBOX_STREAM,
            Permission.METRICS_READ,
        }
    ),
    Role.VIEWER: frozenset(
        {
            Permission.OUTBOX_READ,
            Permission.OUTBOX_STREAM,
        }
    ),
}


@dataclass(frozen=True)
class Principal:
    """Authenticated caller identity bound to a single tenant."""

    subject: str
    tenant_id: str
    roles: tuple[Role, ...]
    scopes: tuple[str, ...] = ()
    token_id: str = ""
    issued_at: int = 0
    expires_at: int = 0

    def has_role(self, role: Role) -> bool:
        """Return True if the principal holds the specified role."""
        return role in self.roles


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode((encoded + padding).encode("ascii"))


class HMACBearerTokenCodec:
    """Issues and verifies compact HMAC-SHA256 bearer tokens."""

    def __init__(self, secret: str, issuer: str = "open-notion-r07-f13") -> None:
        if not secret or len(secret) < 16:
            raise ValueError("HMAC token secret must be at least 16 characters long")
        self._secret_bytes = secret.encode("utf-8")
        self._issuer = issuer

    def issue_token(
        self,
        principal: Principal,
        *,
        ttl_seconds: int = 3600,
        now_ts: int | None = None,
    ) -> str:
        """Sign and return a compact HMAC-SHA256 bearer token for principal."""
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        issued_at = int(time.time()) if now_ts is None else int(now_ts)
        expires_at = issued_at + ttl_seconds
        token_id = principal.token_id or uuid.uuid4().hex

        header = {"alg": "HS256", "typ": "JWT"}
        payload = {
            "sub": principal.subject,
            "tenant_id": principal.tenant_id,
            "roles": [role.value for role in principal.roles],
            "scopes": list(principal.scopes),
            "jti": token_id,
            "iss": self._issuer,
            "iat": issued_at,
            "exp": expires_at,
        }
        header_b64 = _b64url_encode(json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        payload_b64 = _b64url_encode(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        signature = hmac.new(self._secret_bytes, signing_input, hashlib.sha256).digest()
        sig_b64 = _b64url_encode(signature)
        return f"{header_b64}.{payload_b64}.{sig_b64}"

    def verify_token(self, token: str, *, now_ts: int | None = None) -> Principal:
        """Verify signature, issuer, and expiry of a bearer token and return Principal."""
        raw_token = token.strip()
        if raw_token.lower().startswith("bearer "):
            raw_token = raw_token[7:].strip()
        if not raw_token:
            raise AuthenticationError("Missing bearer token")

        parts = raw_token.split(".")
        if len(parts) != 3:
            raise AuthenticationError("Malformed bearer token")
        header_b64, payload_b64, sig_b64 = parts

        try:
            header_obj: dict[str, Any] = json.loads(_b64url_decode(header_b64).decode("utf-8"))
            payload_obj: dict[str, Any] = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
            provided_sig = _b64url_decode(sig_b64)
        except Exception as exc:
            raise AuthenticationError("Failed to decode bearer token") from exc

        if header_obj.get("alg") != "HS256":
            raise AuthenticationError("Unsupported token signing algorithm")

        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        expected_sig = hmac.new(self._secret_bytes, signing_input, hashlib.sha256).digest()
        if not hmac.compare_digest(provided_sig, expected_sig):
            raise AuthenticationError("Invalid bearer token signature")

        if payload_obj.get("iss") != self._issuer:
            raise AuthenticationError("Invalid token issuer")

        current_ts = int(time.time()) if now_ts is None else int(now_ts)
        exp = payload_obj.get("exp")
        iat = payload_obj.get("iat", 0)
        if not isinstance(exp, int) or current_ts >= exp:
            raise AuthenticationError("Bearer token has expired")

        subject = payload_obj.get("sub")
        tenant_id = payload_obj.get("tenant_id")
        if not isinstance(subject, str) or not subject or not isinstance(tenant_id, str) or not tenant_id:
            raise AuthenticationError("Bearer token missing required subject or tenant_id claim")

        raw_roles = payload_obj.get("roles", [])
        if not isinstance(raw_roles, list):
            raise AuthenticationError("Invalid roles claim in bearer token")
        parsed_roles: list[Role] = []
        for raw_role in raw_roles:
            try:
                parsed_roles.append(Role(raw_role))
            except ValueError as exc:
                raise AuthenticationError(f"Unknown role in bearer token: {raw_role!r}") from exc

        raw_scopes = payload_obj.get("scopes", [])
        scopes = tuple(str(scope) for scope in raw_scopes) if isinstance(raw_scopes, list) else ()
        token_id = str(payload_obj.get("jti", ""))

        return Principal(
            subject=subject,
            tenant_id=tenant_id,
            roles=tuple(parsed_roles),
            scopes=scopes,
            token_id=token_id,
            issued_at=int(iat) if isinstance(iat, int) else 0,
            expires_at=exp,
        )


class LocalRBACPolicy:
    """Enforces role-based permissions and strict tenant isolation."""

    def permissions_for(self, principal: Principal) -> frozenset[Permission]:
        """Compute the effective permission set for principal."""
        effective: set[Permission] = set()
        for role in principal.roles:
            effective.update(ROLE_PERMISSIONS.get(role, frozenset()))
        for scope in principal.scopes:
            try:
                effective.add(Permission(scope))
            except ValueError:
                continue
        return frozenset(effective)

    def assert_tenant_access(self, principal: Principal, resource_tenant_id: str) -> None:
        """Raise TenantIsolationError if principal does not belong to resource_tenant_id."""
        if principal.tenant_id != resource_tenant_id:
            raise TenantIsolationError(
                f"Principal tenant {principal.tenant_id!r} cannot access resource in tenant {resource_tenant_id!r}"
            )

    def authorize(
        self,
        principal: Principal,
        permission: Permission,
        *,
        target_tenant_id: str | None = None,
    ) -> None:
        """Authorize principal for permission and optional target_tenant_id."""
        if target_tenant_id is not None:
            self.assert_tenant_access(principal, target_tenant_id)
        if permission not in self.permissions_for(principal):
            raise AuthorizationError(f"Principal {principal.subject!r} lacks required permission {permission.value!r}")
