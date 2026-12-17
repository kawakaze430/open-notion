"""Pytest configuration and shared fixtures for R07-F09."""

from __future__ import annotations

import os
from collections.abc import Iterator

import pytest


def _bootstrap_django() -> bool:
    """Configure minimal Django settings before importing auth.rebac modules."""
    try:
        import django  # noqa: PLC0415
        from django.conf import settings  # noqa: PLC0415
    except ImportError:
        return False

    if not settings.configured:
        installed_apps = [
            "django.contrib.contenttypes",
            "django.contrib.auth",
            "rest_framework",
        ]
        try:
            import drf_spectacular  # noqa: F401, PLC0415

            installed_apps.append("drf_spectacular")
        except ImportError:
            pass

        settings.configure(
            DEBUG=True,
            SECRET_KEY=os.environ.get("DJANGO_SECRET_KEY", "test-r07-f09-django-secret-key"),
            ALLOWED_HOSTS=["*"],
            INSTALLED_APPS=installed_apps,
            ROOT_URLCONF="auth.rebac.urls",
            MIDDLEWARE=[],
            REST_FRAMEWORK={
                "DEFAULT_AUTHENTICATION_CLASSES": [],
                "DEFAULT_PERMISSION_CLASSES": [],
                "DEFAULT_SCHEMA_CLASS": "drf_spectacular.openapi.AutoSchema",
                "UNAUTHENTICATED_USER": None,
            },
            SPECTACULAR_SETTINGS={
                "TITLE": "R07-F09 Authzed ReBAC & Tenant Isolation API",
                "VERSION": "1.0.0",
            },
        )
    django.setup()
    return True


DJANGO_BOOTSTRAPPED: bool = _bootstrap_django()

from auth.rebac.api import ASGIApp, create_standalone_asgi_app, reset_default_service  # noqa: E402
from auth.rebac.auth import DEFAULT_SIGNING_SECRET, Principal, sign_bearer_token  # noqa: E402
from auth.rebac.r22_authzed_rebac_tenant_isolation_adapter import (  # noqa: E402
    AuthzedRebacThinAdapter,
    InMemoryAuthzedGrpcTransport,
    SlidingWindowCircuitBreaker,
    SQLiteFallbackStateStore,
)
from auth.rebac.r22_authzed_rebac_tenant_isolation_service import AdaptiveTokenBucketRateLimiter, R22AuthzedRebacService  # noqa: E402


class FakeClock:
    """Deterministic monotonic clock for circuit-breaker and rate-limiter tests."""

    def __init__(self, initial: float = 1000.0) -> None:
        self.now = initial

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture()
def fake_clock() -> FakeClock:
    return FakeClock()


@pytest.fixture()
def store() -> Iterator[SQLiteFallbackStateStore]:
    state_store = SQLiteFallbackStateStore(":memory:")
    yield state_store
    state_store.close()


@pytest.fixture()
def transport() -> InMemoryAuthzedGrpcTransport:
    return InMemoryAuthzedGrpcTransport()


@pytest.fixture()
def service(
    store: SQLiteFallbackStateStore,
    transport: InMemoryAuthzedGrpcTransport,
    fake_clock: FakeClock,
) -> R22AuthzedRebacService:
    breaker = SlidingWindowCircuitBreaker(
        failure_threshold=5,
        window_seconds=30.0,
        recovery_timeout_seconds=30.0,
        clock=fake_clock,
    )
    adapter = AuthzedRebacThinAdapter(store=store, transport=transport, circuit_breaker=breaker)
    limiter = AdaptiveTokenBucketRateLimiter(
        capacity=50.0,
        base_refill_rate=25.0,
        min_refill_rate=5.0,
        clock=fake_clock,
    )
    svc = R22AuthzedRebacService(store=store, adapter=adapter, rate_limiter=limiter)
    reset_default_service(svc)
    return svc


@pytest.fixture()
def signing_secret() -> str:
    return DEFAULT_SIGNING_SECRET


@pytest.fixture()
def tenant_a_principal() -> Principal:
    return Principal(subject_id="alice", tenant_id="tenant-a", roles=("admin",))


@pytest.fixture()
def tenant_b_principal() -> Principal:
    return Principal(subject_id="bob", tenant_id="tenant-b", roles=("admin",))


@pytest.fixture()
def viewer_principal() -> Principal:
    return Principal(subject_id="charlie", tenant_id="tenant-a", roles=("viewer",))


@pytest.fixture()
def tenant_a_token(signing_secret: str) -> str:
    return sign_bearer_token(
        subject_id="alice",
        tenant_id="tenant-a",
        roles=("admin",),
        secret=signing_secret,
    )


@pytest.fixture()
def tenant_b_token(signing_secret: str) -> str:
    return sign_bearer_token(
        subject_id="bob",
        tenant_id="tenant-b",
        roles=("admin",),
        secret=signing_secret,
    )


@pytest.fixture()
def viewer_token(signing_secret: str) -> str:
    return sign_bearer_token(
        subject_id="charlie",
        tenant_id="tenant-a",
        roles=("viewer",),
        secret=signing_secret,
    )


@pytest.fixture()
def asgi_app(service: R22AuthzedRebacService, signing_secret: str) -> ASGIApp:
    return create_standalone_asgi_app(service=service, signing_secret=signing_secret)


@pytest.fixture()
def django_ready() -> bool:
    return DJANGO_BOOTSTRAPPED


def make_auth_headers(token: str, extra: dict[str, str] | None = None) -> dict[str, str]:
    headers: dict[str, str] = {"Authorization": f"Bearer {token}"}
    if extra:
        headers.update(extra)
    return headers


__all__ = [
    "DJANGO_BOOTSTRAPPED",
    "FakeClock",
    "make_auth_headers",
]
