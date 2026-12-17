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
        ROOT_URLCONF="core.zero_pii.urls",
        DATABASES={"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}},
        REST_FRAMEWORK=_rf,
        SPECTACULAR_SETTINGS={"TITLE": "Open-Notion API", "VERSION": "1.0.0"},
    )
    _django.setup()


_early_django_bootstrap()


import importlib.util  # noqa: E402
from collections.abc import Iterator  # noqa: E402
from pathlib import Path  # noqa: E402
from typing import Any  # noqa: E402

import pytest  # noqa: E402

try:
    import django
    from django.conf import settings as django_settings

    if not django_settings.configured:
        has_spectacular = importlib.util.find_spec("drf_spectacular") is not None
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
        if has_spectacular:
            installed_apps.append("drf_spectacular")
            rest_framework_cfg["DEFAULT_SCHEMA_CLASS"] = "drf_spectacular.openapi.AutoSchema"
        django_settings.configure(
            DEBUG=True,
            SECRET_KEY="r07-f07-zero-pii-test-secret-key",
            ALLOWED_HOSTS=["*"],
            ROOT_URLCONF="core.zero_pii.urls",
            INSTALLED_APPS=installed_apps,
            REST_FRAMEWORK=rest_framework_cfg,
            SPECTACULAR_SETTINGS={
                "TITLE": "R07-F07 Zero-PII Edge Ingress Scrubbing",
                "VERSION": "1.0.0",
            },
        )
        django.setup()
except ImportError:
    pass

from core.zero_pii.api import ASGIApp, create_standalone_asgi_app  # noqa: E402
from core.zero_pii.auth import LocalRBACPolicy, Permission, Principal  # noqa: E402
from core.zero_pii.zero_pii_edge_ingress_scrubbing_adapter import SQLiteFallbackStateStore, ZeroPiiEdgeScrubbingAdapter  # noqa: E402
from core.zero_pii.zero_pii_edge_ingress_scrubbing_schema import CloudEventEnvelope, DownstreamTarget  # noqa: E402
from core.zero_pii.zero_pii_edge_ingress_scrubbing_service import ZeroPiiEdgeScrubbingService  # noqa: E402


@pytest.fixture
def tmp_db_path(tmp_path: Path) -> Path:
    return tmp_path / "zero_pii_f07.sqlite3"


@pytest.fixture
def tenant_a_token() -> str:
    return "tok_tenant_a_write_read_secret_001"


@pytest.fixture
def tenant_b_token() -> str:
    return "tok_tenant_b_write_read_secret_002"


@pytest.fixture
def readonly_token() -> str:
    return "tok_tenant_a_readonly_secret_003"


@pytest.fixture
def rbac_policy(
    tenant_a_token: str,
    tenant_b_token: str,
    readonly_token: str,
) -> LocalRBACPolicy:
    policy = LocalRBACPolicy()
    policy.register_token(
        tenant_a_token,
        Principal(
            subject="svc-tenant-a",
            tenant_id="tenant-a",
            roles=("ingestor",),
            permissions=frozenset({Permission.INGRESS_WRITE, Permission.INGRESS_READ, Permission.HEALTH_READ}),
        ),
    )
    policy.register_token(
        tenant_b_token,
        Principal(
            subject="svc-tenant-b",
            tenant_id="tenant-b",
            roles=("ingestor",),
            permissions=frozenset({Permission.INGRESS_WRITE, Permission.INGRESS_READ, Permission.HEALTH_READ}),
        ),
    )
    policy.register_token(
        readonly_token,
        Principal(
            subject="reader-tenant-a",
            tenant_id="tenant-a",
            roles=("reader",),
            permissions=frozenset({Permission.INGRESS_READ, Permission.HEALTH_READ}),
        ),
    )
    return policy


@pytest.fixture
def delivered_events() -> list[tuple[str, str, CloudEventEnvelope]]:
    return []


@pytest.fixture
def state_store(tmp_db_path: Path) -> Iterator[SQLiteFallbackStateStore]:
    store = SQLiteFallbackStateStore(tmp_db_path)
    yield store
    store.close()


@pytest.fixture
def adapter(
    state_store: SQLiteFallbackStateStore,
    delivered_events: list[tuple[str, str, CloudEventEnvelope]],
) -> ZeroPiiEdgeScrubbingAdapter:
    def _dispatcher(
        target: DownstreamTarget,
        cloud_event: CloudEventEnvelope,
        delivery_key: str,
        timeout_seconds: float,
    ) -> None:
        del timeout_seconds
        delivered_events.append((target.target_id, delivery_key, cloud_event))

    return ZeroPiiEdgeScrubbingAdapter(
        fallback_store=state_store,
        webhook_dispatcher=_dispatcher,
        base_backoff_seconds=0.0,
    )


@pytest.fixture
def service(adapter: ZeroPiiEdgeScrubbingAdapter) -> ZeroPiiEdgeScrubbingService:
    return ZeroPiiEdgeScrubbingService(adapter=adapter)


@pytest.fixture
def asgi_app(
    service: ZeroPiiEdgeScrubbingService,
    rbac_policy: LocalRBACPolicy,
) -> ASGIApp:
    return create_standalone_asgi_app(service=service, rbac_policy=rbac_policy)
