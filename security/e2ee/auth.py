from __future__ import annotations

import hmac
import json
import time
import base64
import hashlib
from collections.abc import Mapping, Sequence
from uuid import uuid4

from pydantic import BaseModel, ConfigDict

from .contracts import AuthenticationError, RebacPermission, TenantIsolationError

DEFAULT_HMAC_SECRET = "r07-f18-zero-knowledge-e2ee-vault-hmac-dev-key"
DEFAULT_ISSUER = "strataiq.r08.e2ee"

ROLE_PERMISSIONS: dict[str, frozenset[RebacPermission]] = {
    "vault_admin": frozenset(
        {
            RebacPermission.VAULT_READ,
            RebacPermission.VAULT_WRITE,
            RebacPermission.VAULT_ROTATE,
            RebacPermission.VAULT_AUDIT,
            RebacPermission.VAULT_ADMIN,
        }
    ),
    "vault_writer": frozenset(
        {
            RebacPermission.VAULT_READ,
            RebacPermission.VAULT_WRITE,
            RebacPermission.VAULT_ROTATE,
        }
    ),
    "vault_reader": frozenset({RebacPermission.VAULT_READ}),
    "vault_auditor": frozenset({RebacPermission.VAULT_AUDIT}),
}


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    try:
        return base64.urlsafe_b64decode(f"{encoded}{padding}".encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise AuthenticationError("Malformed base64url segment in bearer token") from exc


class AuthPrincipal(BaseModel):
    """Authenticated multi-tenant caller extracted from an HMAC-SHA256 bearer token."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    subject_id: str
    tenant_id: str
    roles: tuple[str, ...]
    scopes: tuple[str, ...]
    issued_at: int
    expires_at: int
    token_id: str


class HmacBearerAuthenticator:
    """Stateless HMAC-SHA256 bearer token authenticator with RBAC and tenant boundary checks."""

    def __init__(
        self,
        secret_key: str = DEFAULT_HMAC_SECRET,
        *,
        issuer: str = DEFAULT_ISSUER,
        clock_skew_seconds: int = 5,
    ) -> None:
        if not secret_key:
            raise ValueError("secret_key must be non-empty")
        self._secret_bytes = secret_key.encode("utf-8")
        self._issuer = issuer
        self._clock_skew_seconds = clock_skew_seconds

    def _sign(self, signing_input: bytes) -> str:
        digest = hmac.new(self._secret_bytes, signing_input, hashlib.sha256).digest()
        return _b64url_encode(digest)

    def issue_token(
        self,
        *,
        subject_id: str,
        tenant_id: str,
        roles: Sequence[str] = ("vault_writer",),
        scopes: Sequence[str] = (),
        ttl_seconds: int = 3600,
    ) -> str:
        now = int(time.time())
        header = {"alg": "HS256", "typ": "JWT"}
        payload = {
            "iss": self._issuer,
            "sub": subject_id,
            "tenant_id": tenant_id,
            "roles": list(roles),
            "scopes": list(scopes),
            "iat": now,
            "exp": now + ttl_seconds,
            "jti": str(uuid4()),
        }
        header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))
        payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        signature_b64 = self._sign(signing_input)
        return f"{header_b64}.{payload_b64}.{signature_b64}"

    def verify_token(self, raw_token: str) -> AuthPrincipal:
        token = raw_token.strip()
        if token.lower().startswith("bearer "):
            token = token[7:].strip()
        if not token:
            raise AuthenticationError("Missing bearer token")

        parts = token.split(".")
        if len(parts) != 3:
            raise AuthenticationError("Invalid bearer token structure")

        header_b64, payload_b64, signature_b64 = parts
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        expected_sig = self._sign(signing_input)
        if not hmac.compare_digest(expected_sig, signature_b64):
            raise AuthenticationError("Invalid bearer token signature")

        try:
            header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
            payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise AuthenticationError("Corrupted bearer token payload") from exc

        if not isinstance(header, dict) or header.get("alg") != "HS256":
            raise AuthenticationError("Unsupported bearer token algorithm")
        if not isinstance(payload, dict):
            raise AuthenticationError("Invalid bearer token claims")
        if payload.get("iss") != self._issuer:
            raise AuthenticationError("Untrusted bearer token issuer")

        now = int(time.time())
        exp = payload.get("exp")
        iat = payload.get("iat")
        sub = payload.get("sub")
        tenant_id = payload.get("tenant_id")
        jti = payload.get("jti")
        if not isinstance(exp, int) or not isinstance(iat, int):
            raise AuthenticationError("Bearer token missing numeric timestamps")
        if now - self._clock_skew_seconds >= exp:
            raise AuthenticationError("Bearer token has expired")
        if not isinstance(sub, str) or not sub or not isinstance(tenant_id, str) or not tenant_id:
            raise AuthenticationError("Bearer token missing subject or tenant_id")

        raw_roles = payload.get("roles", [])
        raw_scopes = payload.get("scopes", [])
        if not isinstance(raw_roles, list) or not all(isinstance(r, str) for r in raw_roles):
            raise AuthenticationError("Bearer token roles must be a list of strings")
        if not isinstance(raw_scopes, list) or not all(isinstance(s, str) for s in raw_scopes):
            raise AuthenticationError("Bearer token scopes must be a list of strings")

        return AuthPrincipal(
            subject_id=sub,
            tenant_id=tenant_id,
            roles=tuple(raw_roles),
            scopes=tuple(raw_scopes),
            issued_at=iat,
            expires_at=exp,
            token_id=jti if isinstance(jti, str) and jti else "unknown",
        )

    def authenticate_headers(self, headers: Mapping[str, str]) -> AuthPrincipal:
        auth_header: str | None = None
        for key, value in headers.items():
            if key.lower() == "authorization":
                auth_header = value
                break
        if not auth_header:
            raise AuthenticationError("Authorization header is required")
        return self.verify_token(auth_header)

    def enforce_tenant_boundary(self, principal: AuthPrincipal, target_tenant_id: str) -> None:
        if principal.tenant_id != target_tenant_id:
            raise TenantIsolationError(
                f"Cross-tenant access denied: principal tenant '{principal.tenant_id}' "
                f"cannot access tenant '{target_tenant_id}'"
            )

    def has_rbac_permission(self, principal: AuthPrincipal, permission: RebacPermission) -> bool:
        if permission.value in principal.scopes:
            return True
        for role in principal.roles:
            if permission in ROLE_PERMISSIONS.get(role, frozenset()):
                return True
        return False
