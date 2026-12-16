from __future__ import annotations

try:
    import django
    from django.conf import settings as _django_settings

    if not _django_settings.configured:
        _django_settings.configure(
            SECRET_KEY="r07-f04-test-secret",
            DEBUG=True,
            ALLOWED_HOSTS=["*"],
            ROOT_URLCONF="core.clickhouse.urls",
            INSTALLED_APPS=[
                "django.contrib.contenttypes",
                "django.contrib.auth",
                "rest_framework",
                "drf_spectacular",
            ],
            REST_FRAMEWORK={
                "DEFAULT_SCHEMA_CLASS": "drf_spectacular.openapi.AutoSchema",
                "UNAUTHENTICATED_USER": None,
            },
            SPECTACULAR_SETTINGS={
                "TITLE": "Open Notion R07-F04 ClickHouse S3 Tiering",
                "VERSION": "1.0.0",
            },
        )
        django.setup()
except ImportError:
    pass


from collections.abc import Iterator
from pathlib import Path

import pytest

from fastapi import FastAPI

from core.clickhouse.api import create_standalone_asgi_app
from core.clickhouse.auth import LocalRBACPolicy, Permission, Principal
from core.clickhouse.clickhouse_s3_cold_storage_tiering_adapter import (
    ClickHouseS3TieringAdapter,
    SQLiteFallbackStateStore,
)
from core.clickhouse.clickhouse_s3_cold_storage_tiering_schema import (
    PartitionTelemetryInput,
    StorageTier,
    TieringAnalysisRequest,
)
from core.clickhouse.clickhouse_s3_cold_storage_tiering_service import ClickHouseS3TieringService


@pytest.fixture()
def tmp_db_path(tmp_path: Path) -> Path:
    return tmp_path / "f04_clickhouse_tiering.sqlite3"


@pytest.fixture()
def fallback_store(tmp_db_path: Path) -> Iterator[SQLiteFallbackStateStore]:
    store = SQLiteFallbackStateStore(db_path=tmp_db_path)
    try:
        yield store
    finally:
        store.close()


@pytest.fixture()
def adapter(
    fallback_store: SQLiteFallbackStateStore,
) -> Iterator[ClickHouseS3TieringAdapter]:
    instance = ClickHouseS3TieringAdapter(
        primary_backend=None,
        fallback_store=fallback_store,
        allow_fallback=True,
    )
    try:
        yield instance
    finally:
        instance.close()


@pytest.fixture()
def rbac_policy() -> LocalRBACPolicy:
    policy = LocalRBACPolicy()
    policy.register_token(
        "tok-alpha-admin",
        Principal(
            subject_id="svc-alpha-admin",
            tenant_id="tenant-alpha",
            roles=frozenset({"admin"}),
            permissions=frozenset(
                {
                    Permission.TIERING_READ,
                    Permission.TIERING_WRITE,
                    Permission.TIERING_ADMIN,
                }
            ),
        ),
    )
    policy.register_token(
        "tok-alpha-reader",
        Principal(
            subject_id="svc-alpha-reader",
            tenant_id="tenant-alpha",
            roles=frozenset({"reader"}),
            permissions=frozenset({Permission.TIERING_READ}),
        ),
    )
    policy.register_token(
        "tok-beta-admin",
        Principal(
            subject_id="svc-beta-admin",
            tenant_id="tenant-beta",
            roles=frozenset({"admin"}),
            permissions=frozenset(
                {
                    Permission.TIERING_READ,
                    Permission.TIERING_WRITE,
                    Permission.TIERING_ADMIN,
                }
            ),
        ),
    )
    return policy


@pytest.fixture()
def service(adapter: ClickHouseS3TieringAdapter) -> ClickHouseS3TieringService:
    return ClickHouseS3TieringService(persistence=adapter)


@pytest.fixture()
def asgi_app(
    service: ClickHouseS3TieringService,
    rbac_policy: LocalRBACPolicy,
) -> FastAPI:
    return create_standalone_asgi_app(service=service, rbac_policy=rbac_policy)


@pytest.fixture()
def sample_partitions() -> list[PartitionTelemetryInput]:
    return [
        PartitionTelemetryInput(
            partition_id="202401",
            database="analytics",
            table="events_local",
            size_bytes=50 * 1024**3,
            row_count=25_000_000,
            age_days=420.0,
            queries_last_30d=0,
            compression_ratio=6.5,
            current_tier=StorageTier.HOT,
            source_log_excerpt="partition 202401 inactive for 420d, eligible for glacier archive",
        ),
        PartitionTelemetryInput(
            partition_id="202506",
            database="analytics",
            table="events_local",
            size_bytes=20 * 1024**3,
            row_count=10_000_000,
            age_days=145.0,
            queries_last_30d=5,
            compression_ratio=5.2,
            current_tier=StorageTier.HOT,
            source_log_excerpt="partition 202506 low read volume, cold s3 candidate",
        ),
        PartitionTelemetryInput(
            partition_id="202611",
            database="analytics",
            table="events_local",
            size_bytes=8 * 1024**3,
            row_count=4_000_000,
            age_days=45.0,
            queries_last_30d=400,
            compression_ratio=4.1,
            current_tier=StorageTier.HOT,
            source_log_excerpt="partition 202611 moderate query activity, keep warm",
        ),
        PartitionTelemetryInput(
            partition_id="202612",
            database="analytics",
            table="events_local",
            size_bytes=4 * 1024**3,
            row_count=2_000_000,
            age_days=5.0,
            queries_last_30d=12000,
            compression_ratio=3.5,
            current_tier=StorageTier.HOT,
            source_log_excerpt="partition 202612 active ingestion, stay hot",
        ),
    ]


@pytest.fixture()
def sample_request(
    sample_partitions: list[PartitionTelemetryInput],
) -> TieringAnalysisRequest:
    return TieringAnalysisRequest(
        request_batch_id="batch-r07-f04-001",
        partitions=sample_partitions,
    )
