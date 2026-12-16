from __future__ import annotations

import pytest

import core.clickhouse as clickhouse_pkg
from core.clickhouse.api import DRF_AVAILABLE, SPECTACULAR_AVAILABLE, configure_default_runtime
from core.clickhouse.auth import LocalRBACPolicy, Permission, Principal, extract_bearer_token
from core.clickhouse.clickhouse_s3_cold_storage_tiering_schema import (
    BASE_ROUTE_PATH,
    DOMAIN_EVENT_TYPE,
    FLAGS_CONTRACT_ID,
    OTEL_CONTRACT_ID,
    TieringAnalysisRequest,
)
from core.clickhouse.clickhouse_s3_cold_storage_tiering_service import ClickHouseS3TieringService
from core.clickhouse.contracts import (
    FROZEN_CONTRACTS,
    WEBHOOK_CONTRACT_ID,
    WEBHOOK_SIGNATURE_HEADER,
    FrozenContractSpec,
    export_json_schemas,
    generate_openapi_schema,
    validate_semver_compatibility,
)


def test_own14_frozen_contract_specs() -> None:
    expected_ids = {
        OTEL_CONTRACT_ID,
        FLAGS_CONTRACT_ID,
        DOMAIN_EVENT_TYPE,
        WEBHOOK_CONTRACT_ID,
    }
    assert set(FROZEN_CONTRACTS.keys()) == expected_ids
    for contract_id, spec in FROZEN_CONTRACTS.items():
        assert isinstance(spec, FrozenContractSpec)
        assert spec.contract_id == contract_id
        assert spec.version == "1.0.0"
        assert spec.owner == "R07"
        assert spec.frozen_quarter == "Q1-27"
        assert spec.governance_id == "OWN-14"


def test_openapi_3_1_schema_and_json_schema_exports() -> None:
    openapi = generate_openapi_schema()
    assert openapi["openapi"] == "3.1.0"
    assert openapi["info"]["x-governance-id"] == "OWN-14"

    paths = openapi["paths"]
    route_base = BASE_ROUTE_PATH.rstrip("/")
    assert route_base in paths
    assert f"{route_base}/healthz" in paths
    assert f"{route_base}/{{record_id}}" in paths
    assert "post" in paths[route_base]
    assert "get" in paths[route_base]

    component_schemas = openapi["components"]["schemas"]
    required_models = {
        "TieringAnalysisRequest",
        "TieringExecutionResponse",
        "OpenNotionCoreF04StateRecord",
        "StructuredErrorEnvelope",
        "DomainEventEnvelope",
        "WebhookDeliveryReceipt",
    }
    assert required_models.issubset(set(component_schemas.keys()))
    assert WEBHOOK_SIGNATURE_HEADER in openapi["components"]["headers"]
    assert WEBHOOK_CONTRACT_ID in openapi["webhooks"]

    exported = export_json_schemas()
    assert required_models.issubset(set(exported.keys()))
    for model_name in required_models:
        schema = exported[model_name]
        assert isinstance(schema, dict)
        assert "properties" in schema


def test_validate_semver_compatibility() -> None:
    assert validate_semver_compatibility("1.0.0", "1.0.0") is True
    assert validate_semver_compatibility("1.1.0", "1.0.0") is True
    assert validate_semver_compatibility("1.0.5", "1.0.0") is True
    assert validate_semver_compatibility("1.2.3", "1.2.0") is True

    assert validate_semver_compatibility("2.0.0", "1.0.0") is False
    assert validate_semver_compatibility("0.9.9", "1.0.0") is False
    assert validate_semver_compatibility("1.0.0", "1.1.0") is False
    assert validate_semver_compatibility("1.2.0", "1.2.1") is False
    assert validate_semver_compatibility("not-semver", "1.0.0") is False
    assert validate_semver_compatibility("1.0.0", "1.0") is False


def test_auth_helpers_and_package_lazy_exports() -> None:
    assert extract_bearer_token("Bearer my-token") == "my-token"
    assert extract_bearer_token("bearer my-token") == "my-token"
    assert extract_bearer_token("Basic abc") is None
    assert extract_bearer_token("Bearer") is None
    assert extract_bearer_token(None) is None

    policy = LocalRBACPolicy()
    principal = Principal(
        subject_id="u1",
        tenant_id="t1",
        roles=frozenset({"reader"}),
        permissions=frozenset({Permission.TIERING_READ}),
    )
    digest = policy.register_token("tok-temp", principal)
    assert len(digest) == 64
    assert policy.authenticate("tok-temp") == principal
    assert policy.revoke_token("tok-temp") is True
    assert policy.revoke_token("tok-temp") is False

    # Lazy exports in core.clickhouse.__init__
    assert hasattr(clickhouse_pkg, "FROZEN_CONTRACTS")
    assert hasattr(clickhouse_pkg, "ClickHouseS3TieringClient")
    with pytest.raises(AttributeError):
        _ = clickhouse_pkg.NonExistentSymbolR07F04


@pytest.mark.skipif(
    not DRF_AVAILABLE,
    reason="Django/DRF not available in standalone L1 environment",
)
def test_drf_viewset_and_urls_integration(
    service: ClickHouseS3TieringService,
    rbac_policy: LocalRBACPolicy,
    sample_request: TieringAnalysisRequest,
) -> None:
    from rest_framework.test import APIRequestFactory  # noqa: PLC0415

    from core.clickhouse import urls as ch_urls  # noqa: PLC0415
    from core.clickhouse.api import ClickHouseS3TieringViewSet  # noqa: PLC0415

    configure_default_runtime(service=service, rbac_policy=rbac_policy)
    assert len(ch_urls.urlpatterns) >= 3

    factory = APIRequestFactory()
    health_view = ClickHouseS3TieringViewSet.as_view({"get": "healthz"})
    health_req = factory.get("/healthz")
    health_resp = health_view(health_req)
    assert health_resp.status_code == 200
    assert health_resp.data["status"] == "ok"

    create_view = ClickHouseS3TieringViewSet.as_view({"post": "create"})
    post_req = factory.post(
        "/",
        data=sample_request.model_dump(mode="json"),
        format="json",
        HTTP_AUTHORIZATION="Bearer tok-alpha-admin",
        HTTP_X_TENANT_ID="tenant-alpha",
        HTTP_IDEMPOTENCY_KEY="drf-idem-001",
    )
    post_resp = create_view(post_req)
    assert post_resp.status_code == 201
    record_id = post_resp.data["record_id"]

    retrieve_view = ClickHouseS3TieringViewSet.as_view({"get": "retrieve"})
    get_req = factory.get(
        f"/{record_id}/",
        HTTP_AUTHORIZATION="Bearer tok-alpha-reader",
        HTTP_X_TENANT_ID="tenant-alpha",
    )
    get_resp = retrieve_view(get_req, pk=record_id)
    assert get_resp.status_code == 200
    assert get_resp.data["id"] == record_id


@pytest.mark.skipif(
    not (DRF_AVAILABLE and SPECTACULAR_AVAILABLE),
    reason="drf-spectacular not available in standalone L1 environment",
)
def test_drf_spectacular_schema_generation() -> None:
    from drf_spectacular.generators import SchemaGenerator  # noqa: PLC0415

    from core.clickhouse import urls as ch_urls  # noqa: PLC0415

    generator = SchemaGenerator(patterns=ch_urls.urlpatterns)
    schema = generator.get_schema(request=None, public=True)
    assert isinstance(schema, dict)
    assert "paths" in schema
