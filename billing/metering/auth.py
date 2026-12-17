"""HMAC-SHA256 bearer token authentication, RBAC, and multi-tenant isolation for R07-F20."""

from __future__ import annotations

import os
import hmac
import json
import time
import base64
import hashlib
from collections.abc import Sequence
from uuid import uuid4

from pydantic import BaseModel, ConfigDict

from .contracts import BillingRole

_ROLE_RANK: dict[BillingRole, int] = {
    BillingRole.VIEWER: 1,
    BillingRole.OPERATOR: 2,
    BillingRole.ADMIN: 3,
}

_DEFAULT_DEV_SECRET: str = "r07-f20-billing-metering-hmac-secret-v1"


class AuthError(Exception):
    """Base authentication/authorization error with HTTP status metadata."""

    def __init__(self, detail: str, *, status_code: int, code: str) -> None:
        super().__init__(detail)
        self.detail = detail
        self.status_code = status_code
        self.code = code


class AuthenticationError(AuthError):
    """Raised when a bearer token is missing, malformed, tampered, or expired (HTTP 401)."""

    def __init__(self, detail: str, *, code: str = "authentication_failed") -> None:
        super().__init__(detail, status_code=401, code=code)


class AuthorizationError(AuthError):
    """Raised when an authenticated principal lacks required RBAC permissions (HTTP 403)."""

    def __init__(self, detail: str, *, code: str = "authorization_forbidden") -> None:
        super().__init__(detail, status_code=403, code=code)


class TenantIsolationError(AuthorizationError):
    """Raised on cross-tenant IDOR access attempts (HTTP 403)."""

    def __init__(self, principal_tenant: str, target_tenant: str) -> None:
        super().__init__(
            f"Cross-tenant access denied: token tenant '{principal_tenant}' cannot access tenant '{target_tenant}'.",
            code="tenant_idor_forbidden",
        )


class AuthPrincipal(BaseModel):
    """Verified bearer token principal."""

    model_config = ConfigDict(frozen=True)

    subject: str
    tenant_id: str
    roles: tuple[BillingRole, ...]
    issued_at: int
    expires_at: int
    token_id: str

    def has_role(self, required: BillingRole) -> bool:
        """Return True if principal holds the required role or a higher-privilege role."""
        required_rank = _ROLE_RANK[required]
        return any(_ROLE_RANK[role] >= required_rank for role in self.roles)


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode(f"{encoded}{padding}".encode("ascii"))


class HMACTokenAuthenticator:
    """Stateless HMAC-SHA256 bearer token issuer and verifier with RBAC and tenant checks."""

    def __init__(
        self,
        secret_key: str | None = None,
        *,
        default_ttl_seconds: int = 3600,
    ) -> None:
        resolved_secret = secret_key or os.environ.get("R07_F20_HMAC_SECRET") or _DEFAULT_DEV_SECRET
        self._secret_bytes = resolved_secret.encode("utf-8")
        self._default_ttl_seconds = max(60, default_ttl_seconds)

    def issue_token(
        self,
        *,
        subject: str,
        tenant_id: str,
        roles: Sequence[BillingRole | str],
        ttl_seconds: int | None = None,
        issued_at: int | None = None,
    ) -> str:
        """Issue a signed HMAC-SHA256 bearer token for a tenant principal."""
        if not subject.strip() or not tenant_id.strip():
            raise ValueError("subject and tenant_id must be non-empty strings")

        normalized_roles = [BillingRole(str(role)).value for role in roles]
        if not normalized_roles:
            raise ValueError("at least one BillingRole is required")

        now_ts = int(time.time()) if issued_at is None else issued_at
        ttl = self._default_ttl_seconds if ttl_seconds is None else ttl_seconds
        payload = {
            "sub": subject,
            "tid": tenant_id,
            "roles": normalized_roles,
            "iat": now_ts,
            "exp": now_ts + ttl,
            "jti": str(uuid4()),
        }
        payload_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        payload_b64 = _b64url_encode(payload_bytes)
        sig = hmac.new(self._secret_bytes, payload_b64.encode("ascii"), hashlib.sha256).digest()
        sig_b64 = _b64url_encode(sig)
        return f"{payload_b64}.{sig_b64}"

    def verify_token(self, token: str, *, now_ts: int | None = None) -> AuthPrincipal:
        """Verify HMAC-SHA256 signature and claims, returning an AuthPrincipal."""
        parts = token.strip().split(".")
        if len(parts) != 2 or not parts[0] or not parts[1]:
            raise AuthenticationError("Malformed bearer token format.")

        payload_b64, sig_b64 = parts
        expected_sig = hmac.new(self._secret_bytes, payload_b64.encode("ascii"), hashlib.sha256).digest()
        try:
            provided_sig = _b64url_decode(sig_b64)
        except Exception as exc:
            raise AuthenticationError("Invalid bearer token signature encoding.") from exc

        if not hmac.compare_digest(expected_sig, provided_sig):
            raise AuthenticationError("Invalid bearer token signature.")

        try:
            raw_payload = _b64url_decode(payload_b64)
            claims = json.loads(raw_payload.decode("utf-8"))
        except Exception as exc:
            raise AuthenticationError("Invalid bearer token payload.") from exc

        if not isinstance(claims, dict):
            raise AuthenticationError("Bearer token payload must be a JSON object.")

        current_ts = int(time.time()) if now_ts is None else now_ts
        exp = claims.get("exp")
        iat = claims.get("iat")
        sub = claims.get("sub")
        tid = claims.get("tid")
        raw_roles = claims.get("roles")
        jti = claims.get("jti")

        if (
            not isinstance(exp, int)
            or not isinstance(iat, int)
            or not isinstance(sub, str)
            or not sub.strip()
            or not isinstance(tid, str)
            or not tid.strip()
            or not isinstance(jti, str)
            or not isinstance(raw_roles, list)
            or not raw_roles
        ):
            raise AuthenticationError("Bearer token is missing required claims.")

        if current_ts >= exp:
            raise AuthenticationError("Bearer token has expired.", code="token_expired")

        try:
            parsed_roles = tuple(BillingRole(str(role)) for role in raw_roles)
        except ValueError as exc:
            raise AuthenticationError("Bearer token contains unknown billing role.") from exc

        return AuthPrincipal(
            subject=sub,
            tenant_id=tid,
            roles=parsed_roles,
            issued_at=iat,
            expires_at=exp,
            token_id=jti,
        )

    def authenticate_authorization_header(self, authorization: str | None) -> AuthPrincipal:
        """Extract and verify a Bearer token from an Authorization header."""
        if not authorization or not authorization.strip():
            raise AuthenticationError("Missing Authorization header.")
        parts = authorization.strip().split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
            raise AuthenticationError("Authorization header must use Bearer scheme.")
        return self.verify_token(parts[1].strip())

    def enforce_tenant_isolation(self, principal: AuthPrincipal, target_tenant_id: str) -> None:
        """Enforce strict multi-tenant isolation, raising HTTP 403 on cross-tenant IDOR."""
        if principal.tenant_id != target_tenant_id:
            raise TenantIsolationError(principal.tenant_id, target_tenant_id)

    def enforce_role(self, principal: AuthPrincipal, required_role: BillingRole) -> None:
        """Enforce minimum RBAC role, raising HTTP 403 when insufficient."""
        if not principal.has_role(required_role):
            raise AuthorizationError(f"Role '{required_role.value}' is required for this operation.")
