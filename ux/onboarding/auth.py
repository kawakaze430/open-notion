from __future__ import annotations

import hmac
import json
import time
import base64
import hashlib
from collections.abc import Sequence
from typing import Any

from pydantic import BaseModel, ConfigDict

from .contracts import AuthenticationError, AuthorizationError, Role, TenantIsolationError

ROLE_RANK: dict[Role, int] = {
    Role.VIEWER: 1,
    Role.EDITOR: 2,
    Role.ADMIN: 3,
}


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    try:
        return base64.urlsafe_b64decode((encoded + padding).encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise AuthenticationError("Malformed bearer token encoding") from exc


class AuthPrincipal(BaseModel):
    model_config = ConfigDict(frozen=True)

    subject: str
    tenant_id: str
    role: Role
    scopes: tuple[str, ...]
    issued_at: int
    expires_at: int


class HMACTokenAuthority:
    """Stateless HMAC-SHA256 bearer token authority for strict multi-tenant RBAC."""

    def __init__(
        self,
        secret_key: str = "strataiq-r07-f19-dev-hmac-secret-key",
        issuer: str = "strataiq.r07.onboarding",
    ) -> None:
        if not secret_key or len(secret_key) < 16:
            raise ValueError("HMAC secret_key must be at least 16 characters long")
        self._secret_bytes = secret_key.encode("utf-8")
        self._issuer = issuer

    def _sign(self, signing_input: bytes) -> bytes:
        return hmac.new(self._secret_bytes, signing_input, hashlib.sha256).digest()

    def mint_token(
        self,
        *,
        subject: str,
        tenant_id: str,
        role: Role = Role.EDITOR,
        scopes: Sequence[str] = ("onboarding:read", "onboarding:write"),
        ttl_seconds: int = 3600,
        now: int | None = None,
    ) -> str:
        issued_at = int(time.time()) if now is None else int(now)
        expires_at = issued_at + ttl_seconds
        header = {"alg": "HS256", "typ": "JWT"}
        payload: dict[str, Any] = {
            "iss": self._issuer,
            "sub": subject,
            "tenant_id": tenant_id,
            "role": role.value,
            "scopes": list(scopes),
            "iat": issued_at,
            "exp": expires_at,
        }
        header_b64 = _b64url_encode(json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        payload_b64 = _b64url_encode(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        signature_b64 = _b64url_encode(self._sign(signing_input))
        return f"{header_b64}.{payload_b64}.{signature_b64}"

    def verify_token(self, token: str, *, now: int | None = None) -> AuthPrincipal:
        parts = token.strip().split(".")
        if len(parts) != 3:
            raise AuthenticationError("Bearer token must contain three dot-separated segments")
        header_b64, payload_b64, sig_b64 = parts
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        expected_sig = self._sign(signing_input)
        actual_sig = _b64url_decode(sig_b64)
        if not hmac.compare_digest(expected_sig, actual_sig):
            raise AuthenticationError("Invalid bearer token signature")

        try:
            header_data = json.loads(_b64url_decode(header_b64).decode("utf-8"))
            payload_data = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise AuthenticationError("Malformed bearer token JSON payload") from exc

        if not isinstance(header_data, dict) or header_data.get("alg") != "HS256":
            raise AuthenticationError("Unsupported token signing algorithm")
        if not isinstance(payload_data, dict):
            raise AuthenticationError("Token payload must be a JSON object")
        if payload_data.get("iss") != self._issuer:
            raise AuthenticationError("Untrusted token issuer")

        current_ts = int(time.time()) if now is None else int(now)
        expires_at = payload_data.get("exp")
        issued_at = payload_data.get("iat")
        if not isinstance(expires_at, int) or not isinstance(issued_at, int):
            raise AuthenticationError("Token timestamps are missing or invalid")
        if current_ts >= expires_at:
            raise AuthenticationError("Bearer token has expired")

        subject = payload_data.get("sub")
        tenant_id = payload_data.get("tenant_id")
        role_raw = payload_data.get("role")
        scopes_raw = payload_data.get("scopes", [])
        if not isinstance(subject, str) or not subject.strip():
            raise AuthenticationError("Token subject is missing")
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise AuthenticationError("Token tenant_id is missing")
        try:
            role = Role(str(role_raw))
        except ValueError as exc:
            raise AuthenticationError("Token role is unrecognized") from exc

        scopes = tuple(str(scope) for scope in scopes_raw) if isinstance(scopes_raw, list) else ()
        return AuthPrincipal(
            subject=subject,
            tenant_id=tenant_id,
            role=role,
            scopes=scopes,
            issued_at=issued_at,
            expires_at=expires_at,
        )

    def authenticate_header(self, authorization: str | None, *, now: int | None = None) -> AuthPrincipal:
        if not authorization:
            raise AuthenticationError("Missing Authorization header")
        prefix = "Bearer "
        if not authorization.startswith(prefix):
            raise AuthenticationError("Authorization header must use Bearer scheme")
        token = authorization[len(prefix) :].strip()
        if not token:
            raise AuthenticationError("Empty Bearer token")
        return self.verify_token(token, now=now)


def require_role(principal: AuthPrincipal, minimum_role: Role) -> None:
    if ROLE_RANK[principal.role] < ROLE_RANK[minimum_role]:
        raise AuthorizationError(
            f"Role '{principal.role.value}' does not satisfy required minimum role '{minimum_role.value}'"
        )


def enforce_tenant_isolation(principal: AuthPrincipal, resource_tenant_id: str) -> None:
    if principal.tenant_id != resource_tenant_id:
        raise TenantIsolationError("Cross-tenant access to onboarding progress is forbidden")
