from __future__ import annotations


def _early_django_bootstrap() -> None:
    import importlib as _il  # noqa: PLC0415

    try:
        _django = _il.import_module("django")
        _conf = _il.import_module("django.conf")
    except ImportError:
        return
    if _conf.settings.configured:
        return
    _apps = ["django.contrib.contenttypes", "django.contrib.auth", "rest_framework"]
    _rf: dict[str, object] = {
        "DEFAULT_AUTHENTICATION_CLASSES": [],
        "DEFAULT_PERMISSION_CLASSES": [],
        "UNAUTHENTICATED_USER": None,
    }
    try:
        _il.import_module("drf_spectacular")
    except ImportError:
        pass
    else:
        _apps.append("drf_spectacular")
        _rf["DEFAULT_SCHEMA_CLASS"] = "drf_spectacular.openapi.AutoSchema"
    _conf.settings.configure(
        DEBUG=True,
        SECRET_KEY="open-notion-test-secret-key",
        ALLOWED_HOSTS=["*"],
        INSTALLED_APPS=_apps,
        MIDDLEWARE=[],
        ROOT_URLCONF="core.ai.urls",
        DATABASES={"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}},
        REST_FRAMEWORK=_rf,
        SPECTACULAR_SETTINGS={"TITLE": "Open-Notion API", "VERSION": "1.0.0"},
    )
    _django.setup()


_early_django_bootstrap()


import importlib  # noqa: E402
from collections.abc import Iterator  # noqa: E402
from pathlib import Path  # noqa: E402
from typing import Any  # noqa: E402

import pytest  # noqa: E402

from core.ai.ai_session_replay_frustration_summary_adapter import (  # noqa: E402
    AISessionReplayFrustrationAdapter,
    SQLiteFallbackStateStore,
)
from core.ai.ai_session_replay_frustration_summary_service import AISessionReplayFrustrationService  # noqa: E402
from core.ai.auth import LocalRBACPolicy, Permission, Principal  # noqa: E402


def _configure_minimal_django() -> None:
    try:
        django = importlib.import_module("django")
        django_conf = importlib.import_module("django.conf")
    except ImportError:
        return

    settings = django_conf.settings
    if settings.configured:
        return

    installed_apps = [
        "django.contrib.contenttypes",
        "django.contrib.auth",
        "rest_framework",
    ]
    rest_framework_cfg: dict[str, Any] = {
        "DEFAULT_AUTHENTICATION_CLASSES": [],
        "DEFAULT_PERMISSION_CLASSES": [],
        "UNAUTHENTICATED_USER": None,
    }
    try:
        importlib.import_module("drf_spectacular")
    except ImportError:
        pass
    else:
        installed_apps.append("drf_spectacular")
        rest_framework_cfg["DEFAULT_SCHEMA_CLASS"] = "drf_spectacular.openapi.AutoSchema"

    settings.configure(
        DEBUG=True,
        SECRET_KEY="r07-f05-test-secret-key-not-for-production",
        ALLOWED_HOSTS=["*"],
        ROOT_URLCONF="core.ai.urls",
        INSTALLED_APPS=installed_apps,
        MIDDLEWARE=[],
        DATABASES={
            "default": {
                "ENGINE": "django.db.backends.sqlite3",
                "NAME": ":memory:",
            }
        },
        REST_FRAMEWORK=rest_framework_cfg,
        SPECTACULAR_SETTINGS={
            "TITLE": "R07-F05 AI Session Replay Frustration Summary",
            "VERSION": "1.0.0",
        },
    )
    django.setup()


_configure_minimal_django()
from core.ai.api import ASGIApp, create_standalone_asgi_app, set_default_service  # noqa: E402


@pytest.fixture()
def tenant_a_token() -> str:
    return "tok-tenant-a-rw-001"


@pytest.fixture()
def tenant_a_readonly_token() -> str:
    return "tok-tenant-a-ro-002"


@pytest.fixture()
def tenant_b_token() -> str:
    return "tok-tenant-b-rw-003"


@pytest.fixture()
def rbac_policy(
    tenant_a_token: str,
    tenant_a_readonly_token: str,
    tenant_b_token: str,
) -> LocalRBACPolicy:
    policy = LocalRBACPolicy()
    policy.register_token(
        tenant_a_token,
        Principal(
            subject="user-a-admin",
            tenant_id="tenant-a",
            permissions=frozenset({Permission.READ, Permission.WRITE}),
            roles=frozenset({"analyst"}),
        ),
    )
    policy.register_token(
        tenant_a_readonly_token,
        Principal(
            subject="user-a-viewer",
            tenant_id="tenant-a",
            permissions=frozenset({Permission.READ}),
            roles=frozenset({"viewer"}),
        ),
    )
    policy.register_token(
        tenant_b_token,
        Principal(
            subject="user-b-admin",
            tenant_id="tenant-b",
            permissions=frozenset({Permission.READ, Permission.WRITE}),
            roles=frozenset({"analyst"}),
        ),
    )
    return policy


@pytest.fixture()
def service(
    tmp_path: Path,
    rbac_policy: LocalRBACPolicy,
) -> Iterator[AISessionReplayFrustrationService]:
    db_file = tmp_path / "r07_f05_state.sqlite3"
    store = SQLiteFallbackStateStore(db_path=db_file)
    adapter = AISessionReplayFrustrationAdapter(
        store=store,
        base_backoff_ms=1.0,
    )
    svc = AISessionReplayFrustrationService(
        adapter=adapter,
        rbac_policy=rbac_policy,
    )
    set_default_service(svc)
    yield svc
    set_default_service(None)
    store.close()


@pytest.fixture()
def asgi_app(service: AISessionReplayFrustrationService) -> ASGIApp:
    return create_standalone_asgi_app(service)
