"""Isolated 4-layer regression & schema tests for R07-F75."""

from __future__ import annotations

import re
import importlib
from pathlib import Path
from typing import Any

import pytest

from django.db import connection
from django.test import override_settings

from rest_framework.test import APIClient

from posthog.open_notion_core.auth_guard import sha256_hex
from posthog.open_notion_core.feature_models.f75_models import OpenNotionF75HighCardinalityJsonIndexing
from posthog.open_notion_core.feature_urls.f75_urls import urlpatterns as feature_urlpatterns
from posthog.open_notion_core.models import (
    OpenNotionApiKey,
    OpenNotionCircuitBreakerState,
    OpenNotionIdempotencyRecord,
    OpenNotionRateLimitBucket,
    OpenNotionUsageLedger,
)

# Verify feature module imports cleanly in isolation
importlib.import_module("posthog.open_notion_core.features.f75_high_cardinality_json_indexing")

urlpatterns = list(feature_urlpatterns)

ALL_MODELS: list[Any] = [
    OpenNotionApiKey,
    OpenNotionRateLimitBucket,
    OpenNotionCircuitBreakerState,
    OpenNotionIdempotencyRecord,
    OpenNotionUsageLedger,
    OpenNotionF75HighCardinalityJsonIndexing,
]


@pytest.fixture(autouse=True)
def _isolated_db_fixture(monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.setenv("OPEN_NOTION_SIGNING_SECRET", "isolated-test-signing-secret-with-strong-entropy-32b!")
    with connection.schema_editor() as editor:
        existing = set(connection.introspection.table_names())
        for mdl in ALL_MODELS:
            if mdl._meta.db_table not in existing:
                editor.create_model(mdl)
                existing.add(mdl._meta.db_table)
    for mdl in ALL_MODELS:
        mdl.objects.all().delete()
    yield
    for mdl in ALL_MODELS:
        mdl.objects.all().delete()


def _create_key(
    tenant_id: str,
    actor_id: str,
    raw_key: str,
    *,
    permissions: list[str],
    roles: list[str] | None = None,
) -> dict[str, str]:
    OpenNotionApiKey.objects.create(
        tenant_id=tenant_id,
        actor_id=actor_id,
        key_prefix=raw_key[:8],
        lookup_hash=sha256_hex(raw_key),
        roles=roles or ["member"],
        permissions=permissions,
        is_active=True,
    )
    return {"HTTP_AUTHORIZATION": f"ApiKey {raw_key}"}


def test_f75_sql_ddl_schema_contract() -> None:
    sql_path = Path(__file__).resolve().parents[1] / "migrations/f75_high_cardinality_json_indexing.sql"
    sql = sql_path.read_text(encoding="utf-8")
    assert "CREATE TABLE IF NOT EXISTS open_notion_high_cardinality_json_indexes_f75" in sql
    assert "tenant_id VARCHAR(128) NOT NULL" in sql
    assert "version INTEGER NOT NULL DEFAULT 1" in sql
    assert "domain_ref VARCHAR(128)" in sql
    assert "CREATE INDEX IF NOT EXISTS" in sql
    assert re.search(r"ON\s+open_notion_high_cardinality_json_indexes_f75\s*\(tenant_id", sql) is not None


@override_settings(ROOT_URLCONF=__name__)
def test_f75_unauthenticated_returns_401_and_no_store() -> None:
    client = APIClient()
    resp = client.get("/api/v2/open_notion/f75/high-cardinality-json-index/")
    assert resp.status_code == 401
    assert "no-store" in resp.get("Cache-Control", "")


@override_settings(ROOT_URLCONF=__name__)
def test_f75_missing_permission_returns_403() -> None:
    headers = _create_key("tenant-a", "actor-no-perm", "on_f75_noperm_1234567890", permissions=["unrelated:scope"])
    client = APIClient()
    resp = client.get("/api/v2/open_notion/f75/high-cardinality-json-index/", **headers)
    assert resp.status_code == 403


@override_settings(ROOT_URLCONF=__name__)
def test_f75_authorized_list_and_slug_alias_and_sse() -> None:
    headers = _create_key(
        "tenant-a",
        "actor-admin",
        "on_f75_admin_12345678901",
        permissions=["open_notion:read", "open_notion:write", "open_notion:admin", "finance:read", "finance:write"],
        roles=["admin", "finance"],
    )
    client = APIClient()
    r1 = client.get("/api/v2/open_notion/f75/high-cardinality-json-index/", **headers)
    assert r1.status_code == 200
    assert "no-store" in r1.get("Cache-Control", "")

    r2 = client.get("/api/v2/open_notion/high-cardinality-json-dynamic-indexing/", **headers)
    assert r2.status_code == 200

    r_sse = client.get("/api/v2/open_notion/f75/high-cardinality-json-index/?stream=true", **headers)
    if "text/event-stream" not in r_sse.get("Content-Type", ""):
        r_sse = client.get("/api/v2/open_notion/f75/high-cardinality-json-index/?stream=1", **headers)
    assert r_sse.status_code == 200
    assert "text/event-stream" in r_sse.get("Content-Type", "")
