from __future__ import annotations

import os
import hmac
import json
import time
import base64
import hashlib
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any, Final

from .contracts import AuthenticationError, AuthorizationError, Role, TenantIsolationError

DEFAULT_HMAC_SECRET: Final[str] = "strataiq-r07-f21-dev-hmac-secret-key"

ROLE_HIERARCHY: Final[dict[Role, int]] = {
    Role.VIEWER: 1,
    Role.OPERATOR: 2,
    Role.ADMIN: 3,
}


@dataclass(frozen=True, slots=True)
class Principal:
    """Authenticated caller identity with tenant and RBAC binding."""

    subject: str
    tenant_id: str
    role: Role
    scopes: tuple[str, ...]
    issued_at: int
    expires_at: int


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode(encoded + padding)


class HmacTokenAuthenticator:
    """Stateless HMAC-SHA256 bearer token issuer and verifier."""

    def __init__(
        self,
        *,
        secret: str | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        resolved_secret = secret if secret is not None else os.environ.get("R07_F21_HMAC_SECRET", DEFAULT_HMAC_SECRET)
        if not resolved_secret:
            raise ValueError("HMAC secret must be non-empty")
        self._secret_bytes = resolved_secret.encode("utf-8")
        self._clock: Callable[[], float] = clock if clock is not None else time.time

    def _sign(self, payload_b64: str) -> str:
        digest = hmac.new(self._secret_bytes, payload_b64.encode("ascii"), hashlib.sha256).digest()
        return _b64url_encode(digest)

    def issue_token(
        self,
        *,
        subject: str,
        tenant_id: str,
        role: Role = Role.OPERATOR,
        ttl_seconds: int = 3600,
        scopes: Sequence[str] = (),
    ) -> str:
        """Issue a signed HMAC-SHA256 bearer token."""
        if not subject.strip() or not tenant_id.strip():
            raise ValueError("subject and tenant_id must be non-empty")
        now = int(self._clock())
        claims: dict[str, Any] = {
            "sub": subject,
            "tenant_id": tenant_id,
            "role": str(role),
            "scopes": list(scopes),
            "iat": now,
            "exp": now + max(1, ttl_seconds),
        }
        payload_bytes = json.dumps(claims, sort_keys=True, separators=(",", ":")).encode("utf-8")
        payload_b64 = _b64url_encode(payload_bytes)
        signature = self._sign(payload_b64)
        return f"{payload_b64}.{signature}"

    def verify_token(self, token: str) -> Principal:
        """Verify an HMAC-SHA256 token and return the authenticated Principal."""
        parts = token.split(".")
        if len(parts) != 2 or not parts[0] or not parts[1]:
            raise AuthenticationError("Malformed bearer token")

        payload_b64, provided_sig = parts
        expected_sig = self._sign(payload_b64)
        if not hmac.compare_digest(provided_sig, expected_sig):
            raise AuthenticationError("Invalid bearer token signature")

        try:
            decoded = _b64url_decode(payload_b64)
            claims = json.loads(decoded.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise AuthenticationError("Corrupted bearer token payload") from exc

        if not isinstance(claims, dict):
            raise AuthenticationError("Token claims must be a JSON object")

        subject = claims.get("sub")
        tenant_id = claims.get("tenant_id")
        role_raw = claims.get("role")
        issued_at = claims.get("iat")
        expires_at = claims.get("exp")
        scopes_raw = claims.get("scopes", [])

        if (
            not isinstance(subject, str)
            or not subject.strip()
            or not isinstance(tenant_id, str)
            or not tenant_id.strip()
            or not isinstance(role_raw, str)
            or not isinstance(issued_at, int)
            or not isinstance(expires_at, int)
            or not isinstance(scopes_raw, list)
        ):
            raise AuthenticationError("Missing or invalid token claims")

        try:
            role = Role(role_raw)
        except ValueError as exc:
            raise AuthenticationError(f"Unknown role in token: {role_raw}") from exc

        now = int(self._clock())
        if now >= expires_at:
            raise AuthenticationError("Bearer token has expired")

        scopes = tuple(str(item) for item in scopes_raw)
        return Principal(
            subject=subject,
            tenant_id=tenant_id,
            role=role,
            scopes=scopes,
            issued_at=issued_at,
            expires_at=expires_at,
        )

    def authenticate_authorization_header(self, header_value: str | None) -> Principal:
        """Parse and verify an HTTP Authorization: Bearer <token> header."""
        if not header_value:
            raise AuthenticationError("Missing Authorization header")
        prefix = "Bearer "
        if not header_value.startswith(prefix):
            raise AuthenticationError("Authorization header must use Bearer scheme")
        token = header_value[len(prefix) :].strip()
        if not token:
            raise AuthenticationError("Empty Bearer token")
        return self.verify_token(token)


def enforce_tenant_access(principal: Principal, target_tenant_id: str) -> None:
    """Reject cross-tenant access attempts with HTTP 403."""
    if principal.tenant_id != target_tenant_id:
        raise TenantIsolationError(
            f"Principal tenant '{principal.tenant_id}' cannot access tenant '{target_tenant_id}'",
        )


def enforce_role(principal: Principal, minimum_role: Role) -> None:
    """Reject callers whose RBAC role is below minimum_role with HTTP 403."""
    if ROLE_HIERARCHY[principal.role] < ROLE_HIERARCHY[minimum_role]:
        raise AuthorizationError(
            f"Role '{principal.role}' is insufficient; requires at least '{minimum_role}'",
        )
