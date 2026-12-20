"""Positive and negative regression tests for posthog.open_notion_core.auth_guard."""

from __future__ import annotations

import os
from datetime import timedelta
from types import SimpleNamespace
from typing import Any

import pytest

import django
from django.conf import settings

if not settings.configured:
    settings.configure(
        DEBUG=True,
        SECRET_KEY="test-only-django-settings-key-not-used-for-signing",
        DATABASES={"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}},
        INSTALLED_APPS=[
            "django.contrib.contenttypes",
            "django.contrib.auth",
            "rest_framework",
            "posthog.open_notion_core",
        ],
        DEFAULT_AUTO_FIELD="django.db.models.BigAutoField",
        USE_TZ=True,
        TIME_ZONE="UTC",
    )
    django.setup()

from django.db import connection
from django.utils import timezone

from rest_framework.request import Request
from rest_framework.test import APIRequestFactory, force_authenticate

from posthog.open_notion_core.auth_guard import (
    SIGNING_SECRET_ENV,
    AuthGuardError,
    append_usage_ledger,
    authenticate_request,
    check_circuit_breaker,
    check_idempotency,
    enforce_rate_limit,
    no_store_response,
    record_circuit_failure,
    record_circuit_success,
    save_idempotency,
    sha256_hex,
    sign_bearer_token,
)
from posthog.open_notion_core.models import (
    OpenNotionApiKey,
    OpenNotionCircuitBreakerState,
    OpenNotionIdempotencyRecord,
    OpenNotionRateLimitBucket,
    OpenNotionTenantMembership,
    OpenNotionUsageLedger,
)

CORE_MODELS: list[type[Any]] = [
    OpenNotionApiKey,
    OpenNotionTenantMembership,
    OpenNotionIdempotencyRecord,
    OpenNotionRateLimitBucket,
    OpenNotionCircuitBreakerState,
    OpenNotionUsageLedger,
]


@pytest.fixture(autouse=True)
def _db_schema_and_env(monkeypatch: pytest.MonkeyPatch) -> None:
    existing = set(connection.introspection.table_names())
    with connection.schema_editor() as editor:
        for model in CORE_MODELS:
            if model._meta.db_table not in existing:
                editor.create_model(model)
    for model in CORE_MODELS:
        model.objects.all().delete()
    monkeypatch.setenv(SIGNING_SECRET_ENV, "prod-test-signing-secret-at-least-32-bytes-long-ok")


def _make_req(headers: dict[str, str] | None = None, user: object | None = None) -> Request:
    factory = APIRequestFactory()
    django_req = factory.get("/api/v2/open_notion/test", HTTP_ACCEPT="application/json")
    for k, v in (headers or {}).items():
        django_req.META[f"HTTP_{k.upper().replace('-', '_')}"] = v
    if user is not None:
        force_authenticate(django_req, user=user)
        req = Request(django_req)
        req._user = user
        return req
    return Request(django_req)


def test_rejects_every_spoofable_identity_header() -> None:
    for header in ("X-Tenant-Id", "X-Actor-Id", "X-Actor-Roles", "X-Actor-Permissions", "X-User-Id", "X-Org-Id"):
        req = _make_req(headers={header: "spoofed-value"})
        with pytest.raises(AuthGuardError) as exc:
            authenticate_request(req)
        assert exc.value.status_code == 400
        assert exc.value.code == "spoofable_identity_header_rejected"


def test_api_key_authentication_success_and_revoked_and_expired() -> None:
    raw_key = "on_live_valid_secret_key_0123456789abcdef"
    key = OpenNotionApiKey.objects.create(
        tenant_id="tenant-alpha",
        actor_id="actor-1",
        name="Primary Key",
        key_prefix="on_live_",
        lookup_hash=sha256_hex(raw_key),
        roles=["admin"],
        permissions=["r07:read", "r07:write"],
        is_active=True,
    )
    principal = authenticate_request(
        _make_req(headers={"Authorization": f"ApiKey {raw_key}"}),
        required_permission="r07:write",
        required_roles={"admin"},
        target_tenant_id="tenant-alpha",
    )
    assert principal.tenant_id == "tenant-alpha"
    assert principal.actor_id == "actor-1"
    assert principal.auth_method == "api_key"

    # Cross-tenant denied with 403
    with pytest.raises(AuthGuardError) as cross:
        authenticate_request(
            _make_req(headers={"Authorization": f"ApiKey {raw_key}"}),
            target_tenant_id="tenant-beta",
        )
    assert cross.value.status_code == 403

    # Expired denied with 401
    key.expires_at = timezone.now() - timedelta(seconds=5)
    key.save(update_fields=["expires_at"])
    with pytest.raises(AuthGuardError) as expired:
        authenticate_request(_make_req(headers={"Authorization": f"ApiKey {raw_key}"}))
    assert expired.value.status_code == 401

    # Revoked denied with 401
    key.expires_at = None
    key.is_active = False
    key.save(update_fields=["expires_at", "is_active"])
    with pytest.raises(AuthGuardError) as revoked:
        authenticate_request(_make_req(headers={"Authorization": f"ApiKey {raw_key}"}))
    assert revoked.value.status_code == 401


def test_bearer_hmac_token_and_fail_closed_missing_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    OpenNotionTenantMembership.objects.create(
        tenant_id="tenant-alpha",
        actor_id="actor-2",
        roles=["editor"],
        permissions=["r07:read"],
        is_active=True,
    )
    token = sign_bearer_token("tenant-alpha", "actor-2", ttl_seconds=300)
    principal = authenticate_request(
        _make_req(headers={"Authorization": f"Bearer {token}"}),
        required_permission="r07:read",
    )
    assert principal.auth_method == "bearer_hmac"
    assert principal.tenant_id == "tenant-alpha"

    # Tampered signature fails with 401
    tampered = token[:-4] + "dead"
    with pytest.raises(AuthGuardError) as bad_sig:
        authenticate_request(_make_req(headers={"Authorization": f"Bearer {tampered}"}))
    assert bad_sig.value.status_code == 401

    # Missing/short env signing secret fails closed with 503
    monkeypatch.setenv(SIGNING_SECRET_ENV, "short")
    with pytest.raises(AuthGuardError) as cfg_err:
        authenticate_request(_make_req(headers={"Authorization": f"Bearer {token}"}))
    assert cfg_err.value.status_code == 503


def test_django_session_authentication_and_missing_credentials() -> None:
    # Unauthenticated fails with 401
    with pytest.raises(AuthGuardError) as anon:
        authenticate_request(_make_req())
    assert anon.value.status_code == 401

    OpenNotionTenantMembership.objects.create(
        tenant_id="tenant-gamma",
        actor_id="42",
        roles=["viewer"],
        permissions=["r07:read"],
        is_active=True,
    )
    fake_user = SimpleNamespace(id=42, is_authenticated=True)
    principal = authenticate_request(_make_req(user=fake_user), required_permission="r07:read")
    assert principal.auth_method == "django_session"
    assert principal.tenant_id == "tenant-gamma"

    # Missing permission fails with 403
    with pytest.raises(AuthGuardError) as perm:
        authenticate_request(_make_req(user=fake_user), required_permission="r07:admin")
    assert perm.value.status_code == 403


def test_rate_limiter_circuit_breaker_idempotency_ledger_and_no_store() -> None:
    # Rate limiter: 2 capacity -> 3rd request raises 429
    enforce_rate_limit("t1", "feat-1", capacity=2.0, refill_per_sec=0.0)
    enforce_rate_limit("t1", "feat-1", capacity=2.0, refill_per_sec=0.0)
    with pytest.raises(AuthGuardError) as rl:
        enforce_rate_limit("t1", "feat-1", capacity=2.0, refill_per_sec=0.0)
    assert rl.value.status_code == 429

    # Circuit breaker: 5 failures open circuit -> raises 503
    for _ in range(5):
        state = record_circuit_failure("t1", "llm-router")
    assert state == "open"
    with pytest.raises(AuthGuardError) as cb:
        check_circuit_breaker("t1", "llm-router")
    assert cb.value.status_code == 503
    record_circuit_success("t1", "llm-router")
    assert check_circuit_breaker("t1", "llm-router") == "closed"

    # Idempotency replay & conflict
    save_idempotency("t1", "r07-f01:create", "idem-1", {"name": "a"}, 201, {"id": "123"})
    replayed = check_idempotency("t1", "r07-f01:create", "idem-1", {"name": "a"})
    assert replayed == (201, {"id": "123"})
    with pytest.raises(AuthGuardError) as conflict:
        check_idempotency("t1", "r07-f01:create", "idem-1", {"name": "different"})
    assert conflict.value.status_code == 409

    # Immutable usage ledger & no-store header
    row = append_usage_ledger(
        tenant_id="t1",
        feature_id="R07-F01",
        actor_id="actor-1",
        resource_id="trace-1",
        units_consumed=1200,
        cost_usd_micros=4500,
    )
    assert len(row.entry_hash) == 64
    resp = no_store_response({"ok": True}, status=200)
    assert resp["Cache-Control"] == "no-store"
    assert os.environ.get(SIGNING_SECRET_ENV) is not None
