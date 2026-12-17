from __future__ import annotations

import os
import hmac
import json
import time
import base64
import hashlib
from collections.abc import Iterable
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, ValidationError

from .contracts import AuthenticationError, PermissionDeniedError, Role, TenantIsolationError

DEFAULT_HMAC_SECRET = "r07-f22-dev-hmac-secret-do-not-use-in-prod"


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    try:
        return base64.urlsafe_b64decode((encoded + padding).encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise AuthenticationError("Malformed bearer token encoding") from exc


class AuthPrincipal(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    subject: str
    tenant_id: str
    workspace_id: str
    roles: tuple[Role, ...]
    issued_at: int
    expires_at: int
    token_id: str


class HMACTokenAuth:
    """HMAC-SHA256 bearer token issuer/verifier with strict tenant isolation & RBAC."""

    def __init__(self, secret: str | None = None) -> None:
        resolved = secret if secret is not None else os.environ.get("R07_F22_HMAC_SECRET", DEFAULT_HMAC_SECRET)
        self._secret_bytes = resolved.encode("utf-8")

    def _sign(self, payload_b64: str) -> str:
        digest = hmac.new(self._secret_bytes, payload_b64.encode("ascii"), hashlib.sha256).digest()
        return _b64url_encode(digest)

    def issue_token(
        self,
        *,
        subject: str,
        tenant_id: str,
        workspace_id: str,
        roles: Iterable[Role | str] = (Role.EDITOR,),
        ttl_seconds: int = 3600,
        now_epoch: int | None = None,
    ) -> str:
        issued_at = int(time.time()) if now_epoch is None else int(now_epoch)
        expires_at = issued_at + int(ttl_seconds)
        normalized_roles = tuple(Role(r) for r in roles)
        principal = AuthPrincipal(
            subject=subject,
            tenant_id=tenant_id,
            workspace_id=workspace_id,
            roles=normalized_roles,
            issued_at=issued_at,
            expires_at=expires_at,
            token_id=str(uuid4()),
        )
        raw_payload = json.dumps(principal.model_dump(mode="json"), separators=(",", ":"), sort_keys=True).encode(
            "utf-8"
        )
        payload_b64 = _b64url_encode(raw_payload)
        sig_b64 = self._sign(payload_b64)
        return f"{payload_b64}.{sig_b64}"

    def verify_token(self, token: str, *, now_epoch: int | None = None) -> AuthPrincipal:
        if not token or "." not in token:
            raise AuthenticationError("Invalid bearer token format")
        parts = token.split(".")
        if len(parts) != 2:
            raise AuthenticationError("Invalid bearer token segments")
        payload_b64, provided_sig = parts
        expected_sig = self._sign(payload_b64)
        if not hmac.compare_digest(provided_sig, expected_sig):
            raise AuthenticationError("Invalid bearer token signature")
        raw_payload = _b64url_decode(payload_b64)
        try:
            data = json.loads(raw_payload.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise AuthenticationError("Malformed bearer token payload") from exc
        if not isinstance(data, dict):
            raise AuthenticationError("Bearer token payload must be a JSON object")
        try:
            principal = AuthPrincipal.model_validate(data)
        except ValidationError as exc:
            raise AuthenticationError("Bearer token claims validation failed") from exc
        current_time = int(time.time()) if now_epoch is None else int(now_epoch)
        if principal.expires_at <= current_time:
            raise AuthenticationError("Bearer token has expired")
        return principal

    def authenticate_header(self, authorization: str | None, *, now_epoch: int | None = None) -> AuthPrincipal:
        if not authorization:
            raise AuthenticationError("Missing Authorization header")
        scheme, _, token = authorization.strip().partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            raise AuthenticationError("Authorization header must use Bearer scheme")
        return self.verify_token(token.strip(), now_epoch=now_epoch)

    @staticmethod
    def authorize_tenant(principal: AuthPrincipal, target_tenant_id: str) -> None:
        if principal.tenant_id != target_tenant_id:
            raise TenantIsolationError(f"Cross-tenant access denied for principal tenant '{principal.tenant_id}'")

    @staticmethod
    def require_role(principal: AuthPrincipal, allowed_roles: Iterable[Role]) -> None:
        allowed = set(allowed_roles)
        if not any(role in allowed for role in principal.roles):
            raise PermissionDeniedError("Insufficient role permissions for requested CRDT operation")
