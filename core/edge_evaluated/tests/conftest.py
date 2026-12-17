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
        ROOT_URLCONF="core.edge_evaluated.urls",
        DATABASES={"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}},
        REST_FRAMEWORK=_rf,
        SPECTACULAR_SETTINGS={"TITLE": "Open-Notion API", "VERSION": "1.0.0"},
    )
    _django.setup()


_early_django_bootstrap()


from pathlib import Path  # noqa: E402

import pytest  # noqa: E402

try:
    import django  # type: ignore[import-untyped]
    from django.conf import settings  # type: ignore[import-untyped]

    if not settings.configured:
        installed_apps = [
            "django.contrib.contenttypes",
            "django.contrib.auth",
            "rest_framework",
        ]
        rest_framework_cfg: dict[str, str] = {}
        try:
            import drf_spectacular  # type: ignore[import-untyped]  # noqa: F401

            installed_apps.append("drf_spectacular")
            rest_framework_cfg["DEFAULT_SCHEMA_CLASS"] = "drf_spectacular.openapi.AutoSchema"
        except ImportError:
            pass

        settings.configure(
            DEBUG=True,
            SECRET_KEY="r07-f06-test-secret-key",
            ALLOWED_HOSTS=["*"],
            INSTALLED_APPS=installed_apps,
            DATABASES={
                "default": {
                    "ENGINE": "django.db.backends.sqlite3",
                    "NAME": ":memory:",
                }
            },
            MIDDLEWARE=[],
            ROOT_URLCONF="core.edge_evaluated.urls",
            REST_FRAMEWORK=rest_framework_cfg,
            SPECTACULAR_SETTINGS={
                "TITLE": "R07-F06 Edge-Evaluated Feature Flags",
                "VERSION": "1.0.0",
            },
        )
        django.setup()
except ImportError:
    pass

from core.edge_evaluated.auth import LocalRBACPolicy, Permission, Principal  # noqa: E402
from core.edge_evaluated.edge_evaluated_feature_flags_adapter import (  # noqa: E402
    EdgeEvaluatedFeatureFlagsAdapter,
    ResilienceConfig,
    SQLiteFallbackStateStore,
)
from core.edge_evaluated.edge_evaluated_feature_flags_schema import (  # noqa: E402
    EnvironmentScope,
    FeatureFlagDefinition,
    PredicateClause,
    PredicateOperator,
)
from core.edge_evaluated.edge_evaluated_feature_flags_service import EdgeEvaluatedFeatureFlagsService  # noqa: E402

TENANT_A_TOKEN = "tok-tenant-a-r07-f06"
TENANT_B_TOKEN = "tok-tenant-b-r07-f06"
READONLY_TOKEN = "tok-readonly-r07-f06"
RESTRICTED_TOKEN = "tok-restricted-r07-f06"


@pytest.fixture
def sample_flags() -> list[FeatureFlagDefinition]:
    return [
        FeatureFlagDefinition(
            flag_id="flag_001",
            flag_key="checkout.fast_edge_eval",
            tenant_id="tenant-a",
            environment=EnvironmentScope.PRODUCTION,
            enabled=True,
            rollout_percentage=100.0,
            tags=["checkout", "edge", "payments"],
            cohorts=["enterprise", "beta_testers"],
            targeting_rules=[PredicateClause(field="plan", operator=PredicateOperator.EQ, value="enterprise")],
            default_variant="control",
            active_variant="fast_checkout_v2",
            priority=900,
        ),
        FeatureFlagDefinition(
            flag_id="flag_002",
            flag_key="checkout.smart_retry",
            tenant_id="tenant-a",
            environment=EnvironmentScope.PRODUCTION,
            enabled=True,
            rollout_percentage=75.0,
            tags=["checkout", "resilience"],
            cohorts=["beta_testers"],
            targeting_rules=[PredicateClause(field="region", operator=PredicateOperator.IN, value=["us", "eu"])],
            default_variant="off",
            active_variant="on",
            priority=500,
        ),
        FeatureFlagDefinition(
            flag_id="flag_003",
            flag_key="search.semantic_boost",
            tenant_id="tenant-a",
            environment=EnvironmentScope.PRODUCTION,
            enabled=True,
            rollout_percentage=100.0,
            tags=["search", "ranking"],
            cohorts=["enterprise"],
            targeting_rules=[],
            default_variant="v1",
            active_variant="v2",
            priority=300,
        ),
        FeatureFlagDefinition(
            flag_id="flag_004",
            flag_key="internal.secret_admin_flag",
            tenant_id="tenant-a",
            environment=EnvironmentScope.PRODUCTION,
            enabled=True,
            rollout_percentage=100.0,
            tags=["checkout", "secret", "admin"],
            cohorts=["enterprise", "beta_testers"],
            targeting_rules=[],
            default_variant="hidden",
            active_variant="exposed",
            priority=9999,
        ),
        FeatureFlagDefinition(
            flag_id="flag_005",
            flag_key="staging.experiment_ui",
            tenant_id="tenant-a",
            environment=EnvironmentScope.STAGING,
            enabled=True,
            rollout_percentage=100.0,
            tags=["ui", "staging"],
            cohorts=["internal"],
            targeting_rules=[],
            default_variant="old",
            active_variant="new",
            priority=200,
        ),
    ]


@pytest.fixture
def tenant_a_principal() -> Principal:
    return Principal(
        principal_id="user-a",
        tenant_id="tenant-a",
        roles=("operator",),
        permissions=frozenset({Permission.FLAGS_QUERY, Permission.FLAGS_READ}),
    )


@pytest.fixture
def tenant_b_principal() -> Principal:
    return Principal(
        principal_id="user-b",
        tenant_id="tenant-b",
        roles=("operator",),
        permissions=frozenset({Permission.FLAGS_QUERY, Permission.FLAGS_READ}),
    )


@pytest.fixture
def readonly_principal() -> Principal:
    return Principal(
        principal_id="reader-a",
        tenant_id="tenant-a",
        roles=("viewer",),
        permissions=frozenset({Permission.FLAGS_READ}),
    )


@pytest.fixture
def restricted_principal() -> Principal:
    return Principal(
        principal_id="restricted-a",
        tenant_id="tenant-a",
        roles=("limited",),
        permissions=frozenset({Permission.FLAGS_QUERY, Permission.FLAGS_READ}),
        allowed_flag_ids=frozenset({"flag_001", "flag_002"}),
    )


@pytest.fixture
def rbac_policy(
    tenant_a_principal: Principal,
    tenant_b_principal: Principal,
    readonly_principal: Principal,
    restricted_principal: Principal,
) -> LocalRBACPolicy:
    policy = LocalRBACPolicy()
    policy.register_token(TENANT_A_TOKEN, tenant_a_principal)
    policy.register_token(TENANT_B_TOKEN, tenant_b_principal)
    policy.register_token(READONLY_TOKEN, readonly_principal)
    policy.register_token(RESTRICTED_TOKEN, restricted_principal)
    return policy


@pytest.fixture
def service(
    tmp_path: Path,
    sample_flags: list[FeatureFlagDefinition],
) -> EdgeEvaluatedFeatureFlagsService:
    db_file = tmp_path / "r07_f06_state.sqlite3"
    store = SQLiteFallbackStateStore(str(db_file))
    adapter = EdgeEvaluatedFeatureFlagsAdapter(
        fallback_store=store,
        resilience_config=ResilienceConfig(
            base_backoff_s=0.001,
            max_jitter_s=0.001,
            failure_threshold=5,
            recovery_timeout_s=30.0,
            health_probe_interval_s=15.0,
        ),
        sleeper=lambda _delay: None,
    )
    svc = EdgeEvaluatedFeatureFlagsService(adapter=adapter)
    svc.register_tenant_flags("tenant-a", sample_flags)
    svc.register_tenant_flags(
        "tenant-b",
        [
            FeatureFlagDefinition(
                flag_id="flag_b_001",
                flag_key="tenant_b.exclusive_flag",
                tenant_id="tenant-b",
                environment=EnvironmentScope.PRODUCTION,
                enabled=True,
                rollout_percentage=100.0,
                tags=["exclusive"],
                cohorts=["vip"],
            )
        ],
    )
    return svc
