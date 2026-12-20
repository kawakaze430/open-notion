"""Centralized fail-closed server-side auth, tenant isolation, RBAC, and resilience guard.

Layer 3 security invariant:
- NEVER trust spoofable client headers (`x-tenant-id`, `x-actor-id`, `x-actor-roles`,
  `x-actor-permissions`, `x-user-id`, `x-org-id`). Requests carrying any of these are
  immediately rejected with HTTP 400.
- NEVER fall back to hardcoded signing secrets or empty principal maps.
- Authenticates ONLY via:
  1. Real database API-key lookup (`Authorization: ApiKey <raw>` -> SHA-256 lookup_hash -> OpenNotionApiKey)
  2. Verified HMAC-SHA256 signed bearer token (`Authorization: Bearer <b64_payload>.<hex_sig>`)
     using validated env `OPEN_NOTION_SIGNING_SECRET` (>= 32 chars) AND active DB membership lookup
  3. Authenticated Django session user (`request.user.is_authenticated`) verified against
     `OpenNotionTenantMembership` in the database.
- Enforces `Cache-Control: no-store` on every authenticated response.
"""

from __future__ import annotations

import os
import hmac
import json
import time
import base64
import hashlib
from dataclasses import dataclass
from typing import Any

from django.db import transaction
from django.http import HttpResponse
from django.utils import timezone

from rest_framework.request import Request
from rest_framework.response import Response

from posthog.open_notion_core.models import (
    OpenNotionApiKey,
    OpenNotionCircuitBreakerState,
    OpenNotionIdempotencyRecord,
    OpenNotionRateLimitBucket,
    OpenNotionTenantMembership,
    OpenNotionUsageLedger,
)

FORBIDDEN_SPOOF_HEADERS: frozenset[str] = frozenset(
    {
        "x-tenant-id",
        "x-actor-id",
        "x-actor-roles",
        "x-actor-permissions",
        "x-user-id",
        "x-org-id",
    }
)

SIGNING_SECRET_ENV = "OPEN_NOTION_SIGNING_SECRET"
PERMISSION_ALIASES: dict[str, frozenset[str]] = {
    "open_notion:read": frozenset(
        {"open_notion:read", "r07:read", "open_notion:write", "r07:write", "open_notion:admin", "r07:admin"}
    ),
    "r07:read": frozenset(
        {"open_notion:read", "r07:read", "open_notion:write", "r07:write", "open_notion:admin", "r07:admin"}
    ),
    "open_notion:write": frozenset({"open_notion:write", "r07:write", "open_notion:admin", "r07:admin"}),
    "r07:write": frozenset({"open_notion:write", "r07:write", "open_notion:admin", "r07:admin"}),
    "open_notion:admin": frozenset({"open_notion:admin", "r07:admin"}),
    "r07:admin": frozenset({"open_notion:admin", "r07:admin"}),
}
MIN_SECRET_LENGTH = 32


@dataclass(frozen=True)
class AuthenticatedPrincipal:
    tenant_id: str
    actor_id: str
    roles: frozenset[str]
    permissions: frozenset[str]
    auth_method: str


class AuthGuardError(Exception):
    def __init__(self, status_code: int, code: str, detail: str) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.code = code
        self.detail = detail


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def get_validated_signing_secret() -> bytes:
    """Load and validate signing secret from environment. Fails closed if absent or weak."""
    raw = os.environ.get(SIGNING_SECRET_ENV, "").strip()
    if len(raw) < MIN_SECRET_LENGTH:
        raise AuthGuardError(
            status_code=503,
            code="auth_configuration_error",
            detail=f"{SIGNING_SECRET_ENV} must be configured with at least {MIN_SECRET_LENGTH} characters.",
        )
    return raw.encode("utf-8")


def sign_bearer_token(tenant_id: str, actor_id: str, ttl_seconds: int = 3600) -> str:
    """Mint an HMAC-SHA256 signed bearer token bound to tenant_id and actor_id."""
    secret = get_validated_signing_secret()
    payload = {
        "tenant_id": tenant_id,
        "actor_id": actor_id,
        "iat": int(time.time()),
        "exp": int(time.time()) + ttl_seconds,
    }
    encoded = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    sig = hmac.new(secret, encoded, hashlib.sha256).hexdigest()
    return f"{encoded.decode('ascii')}.{sig}"


def _reject_spoofable_headers(request: Request) -> None:
    for header_name in request.headers.keys():
        if header_name.lower() in FORBIDDEN_SPOOF_HEADERS:
            raise AuthGuardError(
                status_code=400,
                code="spoofable_identity_header_rejected",
                detail=f"Client identity header '{header_name}' is strictly forbidden.",
            )


def _authenticate_api_key(raw_key: str) -> AuthenticatedPrincipal:
    raw_key = raw_key.strip()
    if len(raw_key) < 16:
        raise AuthGuardError(401, "invalid_api_key", "API key format is invalid.")
    digest = sha256_hex(raw_key)
    key_obj = OpenNotionApiKey.objects.filter(lookup_hash=digest, is_active=True).first()
    if key_obj is None:
        raise AuthGuardError(401, "invalid_api_key", "API key not found or revoked.")
    if not hmac.compare_digest(key_obj.lookup_hash, digest):
        raise AuthGuardError(401, "invalid_api_key", "API key verification failed.")
    now = timezone.now()
    if key_obj.expires_at is not None and key_obj.expires_at <= now:
        raise AuthGuardError(401, "expired_api_key", "API key has expired.")
    OpenNotionApiKey.objects.filter(pk=key_obj.pk).update(last_used_at=now)
    return AuthenticatedPrincipal(
        tenant_id=key_obj.tenant_id,
        actor_id=key_obj.actor_id,
        roles=frozenset(str(r) for r in (key_obj.roles or [])),
        permissions=frozenset(str(p) for p in (key_obj.permissions or [])),
        auth_method="api_key",
    )


def _authenticate_bearer_token(token: str) -> AuthenticatedPrincipal:
    parts = token.strip().split(".")
    if len(parts) != 2:
        raise AuthGuardError(401, "invalid_bearer_token", "Malformed bearer token.")
    encoded_str, provided_sig = parts
    secret = get_validated_signing_secret()
    expected_sig = hmac.new(secret, encoded_str.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected_sig, provided_sig):
        raise AuthGuardError(401, "invalid_bearer_signature", "Bearer token signature mismatch.")
    try:
        payload = json.loads(base64.urlsafe_b64decode(encoded_str.encode("ascii")).decode("utf-8"))
    except Exception as exc:
        raise AuthGuardError(401, "invalid_bearer_payload", "Bearer token payload could not be decoded.") from exc
    exp = payload.get("exp")
    if not isinstance(exp, int) or exp <= int(time.time()):
        raise AuthGuardError(401, "expired_bearer_token", "Bearer token has expired.")
    tenant_id = str(payload.get("tenant_id") or "").strip()
    actor_id = str(payload.get("actor_id") or "").strip()
    if not tenant_id or not actor_id:
        raise AuthGuardError(401, "invalid_bearer_claims", "Bearer token missing tenant_id or actor_id.")
    membership = OpenNotionTenantMembership.objects.filter(
        tenant_id=tenant_id,
        actor_id=actor_id,
        is_active=True,
    ).first()
    if membership is None:
        raise AuthGuardError(403, "membership_revoked", "Actor has no active membership in this tenant.")
    return AuthenticatedPrincipal(
        tenant_id=membership.tenant_id,
        actor_id=membership.actor_id,
        roles=frozenset(str(r) for r in (membership.roles or [])),
        permissions=frozenset(str(p) for p in (membership.permissions or [])),
        auth_method="bearer_hmac",
    )


def _authenticate_session(request: Request) -> AuthenticatedPrincipal:
    user = getattr(request, "user", None)
    if user is None or not getattr(user, "is_authenticated", False):
        underlying = getattr(request, "_request", None)
        user = getattr(underlying, "user", None)
    if user is None or not getattr(user, "is_authenticated", False):
        raise AuthGuardError(401, "authentication_required", "Authentication credentials were not provided.")
    actor_id = str(getattr(user, "id", None) or getattr(user, "pk", "") or getattr(user, "username", ""))
    membership = (
        OpenNotionTenantMembership.objects.filter(actor_id=actor_id, is_active=True).order_by("created_at").first()
    )
    if membership is None:
        raise AuthGuardError(403, "tenant_membership_required", "Authenticated user has no active tenant membership.")
    return AuthenticatedPrincipal(
        tenant_id=membership.tenant_id,
        actor_id=membership.actor_id,
        roles=frozenset(str(r) for r in (membership.roles or [])),
        permissions=frozenset(str(p) for p in (membership.permissions or [])),
        auth_method="django_session",
    )


def authenticate_request(
    request: Request,
    *,
    required_permission: str | None = None,
    required_roles: set[str] | None = None,
    target_tenant_id: str | None = None,
) -> AuthenticatedPrincipal:
    """Fail-closed server-side authentication, tenant boundary, and RBAC enforcement."""
    _reject_spoofable_headers(request)
    auth_header = request.headers.get("Authorization", "").strip()
    if auth_header.startswith("ApiKey "):
        principal = _authenticate_api_key(auth_header[len("ApiKey ") :])
    elif auth_header.startswith("Bearer "):
        principal = _authenticate_bearer_token(auth_header[len("Bearer ") :])
    elif auth_header:
        raise AuthGuardError(401, "unsupported_auth_scheme", "Only ApiKey and Bearer authentication are supported.")
    else:
        principal = _authenticate_session(request)

    if target_tenant_id is not None and not hmac.compare_digest(principal.tenant_id, target_tenant_id):
        raise AuthGuardError(403, "cross_tenant_forbidden", "Access to another tenant's resource is forbidden.")

    if required_roles and not (principal.roles & required_roles):
        raise AuthGuardError(403, "insufficient_role", "Actor does not hold a required role.")

    if required_permission and "*" not in principal.permissions:
        accepted = PERMISSION_ALIASES.get(required_permission, frozenset({required_permission}))
        if not (principal.permissions & accepted):
            raise AuthGuardError(
                403, "insufficient_permission", f"Missing required permission '{required_permission}'."
            )

    return principal


def enforce_rate_limit(
    tenant_id: str,
    bucket_key: str,
    *,
    capacity: float = 60.0,
    refill_per_sec: float = 1.0,
    cost: float = 1.0,
) -> None:
    """Persistent DB-backed per-tenant token-bucket rate limiter (raises 429 on exhaustion)."""
    now = time.time()
    with transaction.atomic():
        bucket, _created = OpenNotionRateLimitBucket.objects.select_for_update().get_or_create(
            tenant_id=tenant_id,
            bucket_key=bucket_key,
            defaults={
                "tokens": capacity,
                "capacity": capacity,
                "refill_per_sec": refill_per_sec,
                "last_refill_epoch": now,
            },
        )
        elapsed = max(0.0, now - bucket.last_refill_epoch)
        refilled = min(bucket.capacity, bucket.tokens + elapsed * bucket.refill_per_sec)
        if refilled < cost:
            bucket.tokens = refilled
            bucket.last_refill_epoch = now
            bucket.version += 1
            bucket.save(update_fields=["tokens", "last_refill_epoch", "version"])
            raise AuthGuardError(429, "rate_limit_exceeded", "Per-tenant rate limit exceeded; retry later.")
        bucket.tokens = refilled - cost
        bucket.last_refill_epoch = now
        bucket.version += 1
        bucket.save(update_fields=["tokens", "last_refill_epoch", "version"])


def check_circuit_breaker(tenant_id: str, service_key: str) -> str:
    """Check persistent per-tenant sliding-window circuit breaker (5 fails / 30s)."""
    now = time.time()
    cb = OpenNotionCircuitBreakerState.objects.filter(tenant_id=tenant_id, service_key=service_key).first()
    if cb is None:
        return "closed"
    if cb.state == "open":
        if cb.opened_until_epoch is not None and now < cb.opened_until_epoch:
            raise AuthGuardError(503, "circuit_breaker_open", f"Circuit breaker open for {service_key}.")
        cb.state = "half_open"
        cb.version += 1
        cb.save(update_fields=["state", "version", "updated_at"])
        return "half_open"
    return cb.state


def record_circuit_failure(
    tenant_id: str,
    service_key: str,
    *,
    failure_threshold: int = 5,
    window_seconds: float = 30.0,
    cooldown_seconds: float = 30.0,
) -> str:
    now = time.time()
    with transaction.atomic():
        cb, _ = OpenNotionCircuitBreakerState.objects.select_for_update().get_or_create(
            tenant_id=tenant_id,
            service_key=service_key,
        )
        recent = [float(ts) for ts in (cb.failure_timestamps or []) if now - float(ts) <= window_seconds]
        recent.append(now)
        cb.failure_timestamps = recent
        if len(recent) >= failure_threshold:
            cb.state = "open"
            cb.opened_until_epoch = now + cooldown_seconds
        cb.version += 1
        cb.save(update_fields=["failure_timestamps", "state", "opened_until_epoch", "version", "updated_at"])
        return cb.state


def record_circuit_success(tenant_id: str, service_key: str) -> None:
    with transaction.atomic():
        cb = (
            OpenNotionCircuitBreakerState.objects.select_for_update()
            .filter(tenant_id=tenant_id, service_key=service_key)
            .first()
        )
        if cb is not None:
            cb.failure_timestamps = []
            cb.state = "closed"
            cb.opened_until_epoch = None
            cb.version += 1
            cb.save(update_fields=["failure_timestamps", "state", "opened_until_epoch", "version", "updated_at"])


def check_idempotency(
    tenant_id: str,
    route_key: str,
    idempotency_key: str | None,
    payload: dict[str, Any],
) -> tuple[int, dict[str, Any]] | None:
    """Return cached (status_code, body) for exact replay, or raise 409 on key reuse with different payload."""
    if not idempotency_key:
        return None
    req_hash = sha256_hex(json.dumps(payload, sort_keys=True, separators=(",", ":")))
    existing = OpenNotionIdempotencyRecord.objects.filter(
        tenant_id=tenant_id,
        route_key=route_key,
        idempotency_key=idempotency_key,
    ).first()
    if existing is None:
        return None
    if not hmac.compare_digest(existing.request_sha256, req_hash):
        raise AuthGuardError(
            409,
            "idempotency_key_conflict",
            "Idempotency-Key was already used with a different request payload.",
        )
    return existing.status_code, dict(existing.response_body)


def save_idempotency(
    tenant_id: str,
    route_key: str,
    idempotency_key: str | None,
    payload: dict[str, Any],
    status_code: int,
    response_body: dict[str, Any],
) -> None:
    if not idempotency_key:
        return
    req_hash = sha256_hex(json.dumps(payload, sort_keys=True, separators=(",", ":")))
    OpenNotionIdempotencyRecord.objects.update_or_create(
        tenant_id=tenant_id,
        route_key=route_key,
        idempotency_key=idempotency_key,
        defaults={
            "request_sha256": req_hash,
            "status_code": status_code,
            "response_body": response_body,
        },
    )


def append_usage_ledger(
    *,
    tenant_id: str,
    feature_id: str,
    actor_id: str,
    resource_id: str,
    units_consumed: int,
    cost_usd_micros: int,
) -> OpenNotionUsageLedger:
    """Append an immutable usage ledger row (never deleted or refunded on trace soft-delete)."""
    entry_hash = sha256_hex(f"{tenant_id}|{feature_id}|{actor_id}|{resource_id}|{units_consumed}|{cost_usd_micros}")
    return OpenNotionUsageLedger.objects.create(
        tenant_id=tenant_id,
        feature_id=feature_id,
        actor_id=actor_id,
        resource_id=resource_id,
        units_consumed=max(0, units_consumed),
        cost_usd_micros=max(0, cost_usd_micros),
        entry_hash=entry_hash,
    )


def no_store_response(data: dict[str, Any], status: int = 200) -> Response:
    """Return a DRF JSON response with mandatory Cache-Control: no-store header."""
    resp = Response(data, status=status)
    resp["Cache-Control"] = "no-store"
    return resp


def error_response(exc: AuthGuardError) -> Response:
    return no_store_response({"error": exc.code, "detail": exc.detail}, status=exc.status_code)


def sse_event_response(event_name: str, data: dict[str, Any], status: int = 200) -> HttpResponse:
    """Return a Server-Sent Events (text/event-stream) response with Cache-Control: no-store."""
    body = f"event: {event_name}\ndata: {json.dumps(data, sort_keys=True, separators=(',', ':'), default=str)}\n\n"
    resp = HttpResponse(body, status=status, content_type="text/event-stream")
    resp["Cache-Control"] = "no-store"
    resp["X-Accel-Buffering"] = "no"
    return resp
