from __future__ import annotations

import importlib.util
from collections.abc import Iterator
from typing import Any

import pytest


def _bootstrap_django() -> None:
    """Configure minimal Django settings before importing ai.router DRF modules."""
    if importlib.util.find_spec("django") is None:
        return
    import django  # noqa: PLC0415
    from django.conf import settings  # noqa: PLC0415

    if settings.configured:
        return

    installed_apps = [
        "django.contrib.contenttypes",
        "django.contrib.auth",
    ]
    rest_framework_cfg: dict[str, Any] = {
        "UNAUTHENTICATED_USER": None,
        "DEFAULT_AUTHENTICATION_CLASSES": [],
        "DEFAULT_PERMISSION_CLASSES": [],
    }
    if importlib.util.find_spec("rest_framework") is not None:
        installed_apps.append("rest_framework")
    if importlib.util.find_spec("drf_spectacular") is not None:
        installed_apps.append("drf_spectacular")
        rest_framework_cfg["DEFAULT_SCHEMA_CLASS"] = "drf_spectacular.openapi.AutoSchema"

    settings.configure(
        DEBUG=True,
        SECRET_KEY="r07-f10-pytest-django-secret-key",
        ALLOWED_HOSTS=["*"],
        ROOT_URLCONF="ai.router.urls",
        INSTALLED_APPS=installed_apps,
        DATABASES={"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}},
        REST_FRAMEWORK=rest_framework_cfg,
        SPECTACULAR_SETTINGS={
            "TITLE": "R07-F10 Unified AI Router & DLP Guardrails",
            "VERSION": "1.0.0",
        },
        USE_TZ=True,
    )
    django.setup()


_bootstrap_django()

from ai.router.api import ASGIApp, create_standalone_asgi_app, set_default_service, set_default_token_manager  # noqa: E402
from ai.router.auth import TokenManager  # noqa: E402
from ai.router.r38_unified_ai_router_dlp_guardrails_adapter import OpenAIRouterAdapter, SQLiteFallbackStateStore  # noqa: E402
from ai.router.r38_unified_ai_router_dlp_guardrails_service import R38UnifiedAIRouterService  # noqa: E402


@pytest.fixture
def token_manager() -> TokenManager:
    return TokenManager(secret="pytest-r07-f10-hmac-secret")


@pytest.fixture
def tenant_a_token(token_manager: TokenManager) -> str:
    return token_manager.issue_token(subject="alice", tenant_id="tenant-a", roles=("operator",))


@pytest.fixture
def tenant_b_token(token_manager: TokenManager) -> str:
    return token_manager.issue_token(subject="bob", tenant_id="tenant-b", roles=("operator",))


@pytest.fixture
def viewer_token(token_manager: TokenManager) -> str:
    return token_manager.issue_token(subject="carol", tenant_id="tenant-a", roles=("viewer",))


@pytest.fixture
def admin_token(token_manager: TokenManager) -> str:
    return token_manager.issue_token(subject="dana", tenant_id="tenant-a", roles=("admin",))


@pytest.fixture
def store() -> Iterator[SQLiteFallbackStateStore]:
    state_store = SQLiteFallbackStateStore(":memory:")
    yield state_store
    state_store.close()


@pytest.fixture
def adapter() -> OpenAIRouterAdapter:
    return OpenAIRouterAdapter()


@pytest.fixture
def service(
    store: SQLiteFallbackStateStore,
    adapter: OpenAIRouterAdapter,
    token_manager: TokenManager,
) -> Iterator[R38UnifiedAIRouterService]:
    svc = R38UnifiedAIRouterService(store=store, adapter=adapter)
    set_default_service(svc)
    set_default_token_manager(token_manager)
    yield svc
    set_default_service(None)
    set_default_token_manager(None)


@pytest.fixture
def asgi_app(
    service: R38UnifiedAIRouterService,
    token_manager: TokenManager,
) -> ASGIApp:
    return create_standalone_asgi_app(service=service, token_manager=token_manager)
