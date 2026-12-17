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
from typing import Any


class AuthError(Exception):
    """Raised when authentication credentials are missing, malformed, or invalid."""

    status_code: int = 401
    error_code: str = "AUTHENTICATION_FAILED"


class ForbiddenError(Exception):
    """Raised when an authenticated principal lacks required permissions or tenant access."""

    status_code: int = 403
    error_code: str = "FORBIDDEN"


class Permission(str, Enum):
    """Fine-grained RBAC permissions for the R07-F12 MCP gateway."""

    MCP_TOOL_READ = "mcp:tool:read"
    MCP_TOOL_INVOKE = "mcp:tool:invoke"
    MCP_TOOL_APPROVE = "mcp:tool:approve"
    MCP_TOOL_ADMIN = "mcp:tool:admin"
    MCP_AUDIT_VERIFY = "mcp:audit:verify"


class Role(str, Enum):
    """Standard RBAC roles mapped to R07-F12 permissions."""

    VIEWER = "viewer"
    OPERATOR = "operator"
    APPROVER = "approver"
    ADMIN = "admin"


ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.VIEWER: frozenset({Permission.MCP_TOOL_READ}),
    Role.OPERATOR: frozenset(
        {
            Permission.MCP_TOOL_READ,
            Permission.MCP_TOOL_INVOKE,
            Permission.MCP_AUDIT_VERIFY,
        }
    ),
    Role.APPROVER: frozenset(
        {
            Permission.MCP_TOOL_READ,
            Permission.MCP_TOOL_INVOKE,
            Permission.MCP_TOOL_APPROVE,
            Permission.MCP_AUDIT_VERIFY,
        }
    ),
    Role.ADMIN: frozenset(
        {
            Permission.MCP_TOOL_READ,
            Permission.MCP_TOOL_INVOKE,
            Permission.MCP_TOOL_APPROVE,
            Permission.MCP_TOOL_ADMIN,
            Permission.MCP_AUDIT_VERIFY,
        }
    ),
}


@dataclass(frozen=True)
class Principal:
    """Authenticated caller identity scoped to a single tenant."""

    subject: str
    tenant_id: str
    roles: tuple[Role, ...]
    permissions: frozenset[Permission]
    capabilities: frozenset[str] = frozenset()
    token_id: str = ""

    def has_permission(self, permission: Permission) -> bool:
        """Return True if this principal holds the requested permission."""
        return permission in self.permissions


@dataclass(frozen=True)
class R22CapabilityClaims:
    """Verified claims extracted from an R22 scoped tool capability token."""

    subject: str
    tenant_id: str
    tool_name: str
    capability: str
    expires_at: int
    token_id: str


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode(encoded + padding)


def extract_bearer_token(authorization_header: str | None) -> str:
    """Extract the raw token from an HTTP Authorization Bearer header."""
    if not authorization_header:
        raise AuthError("Missing Authorization header")
    parts = authorization_header.strip().split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise AuthError("Invalid Authorization header; expected 'Bearer <token>'")
    return parts[1].strip()


class HMACBearerTokenCodec:
    """HMAC-SHA256 bearer token and R22 capability token signer/verifier."""

    def __init__(self, secret: str = "r07-f12-local-dev-secret-change-in-prod") -> None:
        if not secret:
            raise ValueError("HMAC secret must be non-empty")
        self._secret_bytes = secret.encode("utf-8")

    def _sign_payload(self, payload: dict[str, Any]) -> str:
        raw_payload = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        encoded_payload = _b64url_encode(raw_payload)
        sig = hmac.new(self._secret_bytes, encoded_payload.encode("ascii"), hashlib.sha256).digest()
        encoded_sig = _b64url_encode(sig)
        return f"{encoded_payload}.{encoded_sig}"

    def _verify_payload(self, token: str, *, error_cls: type[Exception]) -> dict[str, Any]:
        if not token or "." not in token:
            raise error_cls("Malformed token")
        parts = token.split(".")
        if len(parts) != 2:
            raise error_cls("Malformed token structure")
        encoded_payload, encoded_sig = parts
        expected_sig = hmac.new(
            self._secret_bytes,
            encoded_payload.encode("ascii"),
            hashlib.sha256,
        ).digest()
        try:
            provided_sig = _b64url_decode(encoded_sig)
        except Exception as exc:
            raise error_cls("Invalid token signature encoding") from exc
        if not hmac.compare_digest(expected_sig, provided_sig):
            raise error_cls("Invalid token signature")
        try:
            payload = json.loads(_b64url_decode(encoded_payload).decode("utf-8"))
        except Exception as exc:
            raise error_cls("Invalid token payload") from exc
        if not isinstance(payload, dict):
            raise error_cls("Token payload must be a JSON object")
        return payload

    def sign_token(
        self,
        *,
        subject: str,
        tenant_id: str,
        roles: Sequence[Role | str],
        capabilities: Sequence[str] = (),
        ttl_seconds: int = 3600,
        token_id: str | None = None,
        issued_at: int | None = None,
    ) -> str:
        """Create a signed HMAC-SHA256 bearer token for a Principal."""
        now = int(time.time()) if issued_at is None else issued_at
        normalized_roles = [r.value if isinstance(r, Role) else str(r) for r in roles]
        payload: dict[str, Any] = {
            "typ": "bearer",
            "jti": token_id or uuid.uuid4().hex,
            "sub": subject,
            "tenant_id": tenant_id,
            "roles": normalized_roles,
            "capabilities": list(capabilities),
            "iat": now,
            "exp": now + ttl_seconds,
        }
        return self._sign_payload(payload)

    def verify_token(self, token: str, *, now: int | None = None) -> Principal:
        """Verify an HMAC-SHA256 bearer token and return the authenticated Principal."""
        payload = self._verify_payload(token, error_cls=AuthError)
        if payload.get("typ") != "bearer":
            raise AuthError("Invalid token type")
        current_ts = int(time.time()) if now is None else now
        exp = payload.get("exp")
        if not isinstance(exp, int) or exp <= current_ts:
            raise AuthError("Token has expired")
        subject = payload.get("sub")
        tenant_id = payload.get("tenant_id")
        raw_roles = payload.get("roles")
        if not isinstance(subject, str) or not subject:
            raise AuthError("Token missing subject")
        if not isinstance(tenant_id, str) or not tenant_id:
            raise AuthError("Token missing tenant_id")
        if not isinstance(raw_roles, list):
            raise AuthError("Token missing roles")

        parsed_roles: list[Role] = []
        permissions: set[Permission] = set()
        for raw_role in raw_roles:
            try:
                role = Role(str(raw_role))
            except ValueError as exc:
                raise AuthError(f"Unknown role in token: {raw_role!r}") from exc
            parsed_roles.append(role)
            permissions.update(ROLE_PERMISSIONS[role])

        raw_caps = payload.get("capabilities", [])
        capabilities = frozenset(str(c) for c in raw_caps) if isinstance(raw_caps, list) else frozenset()
        token_id = str(payload.get("jti", ""))
        return Principal(
            subject=subject,
            tenant_id=tenant_id,
            roles=tuple(parsed_roles),
            permissions=frozenset(permissions),
            capabilities=capabilities,
            token_id=token_id,
        )

    def sign_r22_capability_token(
        self,
        *,
        subject: str,
        tenant_id: str,
        tool_name: str,
        capability: str,
        ttl_seconds: int = 300,
        token_id: str | None = None,
        issued_at: int | None = None,
    ) -> str:
        """Mint an R22 scoped capability token bound to tenant, tool, and capability."""
        now = int(time.time()) if issued_at is None else issued_at
        payload: dict[str, Any] = {
            "typ": "r22_capability",
            "jti": token_id or uuid.uuid4().hex,
            "sub": subject,
            "tenant_id": tenant_id,
            "tool": tool_name,
            "capability": capability,
            "iat": now,
            "exp": now + ttl_seconds,
        }
        return self._sign_payload(payload)

    def verify_r22_capability_token(
        self,
        token: str,
        *,
        expected_tenant_id: str,
        expected_tool: str,
        required_capability: str,
        now: int | None = None,
    ) -> R22CapabilityClaims:
        """Fail-closed verification of an R22 scoped capability token (raises ForbiddenError on failure)."""
        payload = self._verify_payload(token, error_cls=ForbiddenError)
        if payload.get("typ") != "r22_capability":
            raise ForbiddenError("Invalid R22 capability token type")
        current_ts = int(time.time()) if now is None else now
        exp = payload.get("exp")
        if not isinstance(exp, int) or exp <= current_ts:
            raise ForbiddenError("R22 capability token has expired")
        token_tenant = payload.get("tenant_id")
        token_tool = payload.get("tool")
        token_cap = payload.get("capability")
        subject = payload.get("sub")
        if not isinstance(subject, str) or not subject:
            raise ForbiddenError("R22 capability token missing subject")
        if token_tenant != expected_tenant_id:
            raise ForbiddenError("R22 capability token tenant mismatch")
        if token_tool not in (expected_tool, "*"):
            raise ForbiddenError(f"R22 capability token not scoped for tool {expected_tool!r}")
        if token_cap != required_capability:
            raise ForbiddenError(f"R22 capability token missing required capability {required_capability!r}")
        return R22CapabilityClaims(
            subject=subject,
            tenant_id=str(token_tenant),
            tool_name=str(token_tool),
            capability=str(token_cap),
            expires_at=exp,
            token_id=str(payload.get("jti", "")),
        )


class LocalRBACPolicy:
    """Strict tenant-isolated RBAC policy enforcer."""

    def authorize(
        self,
        principal: Principal,
        permission: Permission,
        *,
        target_tenant_id: str | None = None,
    ) -> None:
        """Verify tenant isolation and permission grant; raise ForbiddenError if denied."""
        if target_tenant_id is not None and principal.tenant_id != target_tenant_id:
            raise ForbiddenError("Cross-tenant access denied")
        if not principal.has_permission(permission):
            raise ForbiddenError(f"Principal lacks required permission: {permission.value}")
