from __future__ import annotations

import json
import time
import importlib
import importlib.util
from datetime import date
from typing import Any

import pytest

from db.storage.api import ASGIApp, ServerSentEventRenderer, map_exception_to_http, set_default_service
from db.storage.auth import (
    AuthenticationError,
    AuthorizationError,
    LocalRBACPolicy,
    Permission,
    Principal,
    Role,
    TenantIsolationError,
    sign_bearer_token,
    verify_bearer_token,
)
from db.storage.contracts import (
    CANONICAL_OWNER,
    CLOUDEVENT_TYPE,
    CONTRACT_METADATA,
    CONTRACT_NAMESPACE,
    ENDPOINT_PATH,
    FEATURE_ID,
    PRIMARY_TABLE_NAME,
    TARGET_P95_READ_MS,
    is_semver_compatible,
    parse_semver,
)
from db.storage.postgres_object_store_partitioning_backup_adapter import (
    AUDIT_TABLE_NAME,
    PostgresObjectStoreAdapter,
    SQLiteFallbackStateStore,
)
from db.storage.postgres_object_store_partitioning_backup_schema import (
    BackupMode,
    HashAlgorithm,
    IdempotencyConflictError,
    IndexStrategy,
    IntegrityVerificationError,
    PartitionBackupRequest,
    PartitionBackupUpdateRequest,
    PartitionRecordStatus,
    QueryPruningSpec,
    ReadSLAViolationError,
    RecordNotFoundError,
    StorageBackend,
    TimeGranularity,
    canonical_json,
    sha256_hex,
)
from db.storage.postgres_object_store_partitioning_backup_service import (
    PartitionBackupService,
    compute_tenant_hash_bucket,
    estimate_read_sla,
    generate_time_ranges,
)
from db.storage.tests.conftest import TEST_HMAC_SECRET, InMemoryObjectStoreBackend, InMemoryPostgresBackend, call_asgi


def _sample_request(**overrides: Any) -> PartitionBackupRequest:
    base: dict[str, Any] = {
        "table_name": "open_notion_blocks",
        "hash_algorithm": HashAlgorithm.SHA256,
        "hash_bucket_count": 32,
        "time_granularity": TimeGranularity.MONTHLY,
        "window_start": date(2026, 1, 1),
        "window_end": date(2026, 3, 31),
        "total_rows": 50_000_000,
        "index_strategy": IndexStrategy.BTREE_COVERING,
        "cache_hit_ratio": 0.96,
        "backup_mode": BackupMode.HYBRID_PITR_S3,
        "s3_bucket": "strataiq-r07-backups",
        "pitr_retention_days": 35,
        "enforce_read_sla": True,
    }
    base.update(overrides)
    return PartitionBackupRequest(**base)


def test_contract_metadata_and_semver_helpers() -> None:
    meta = CONTRACT_METADATA.as_dict()
    assert meta["feature_id"] == FEATURE_ID == "R07-F17"
    assert meta["canonical_owner"] == CANONICAL_OWNER == "R07"
    assert meta["namespace"] == CONTRACT_NAMESPACE == "internal.core.v1"
    assert meta["endpoint"] == ENDPOINT_PATH
    assert meta["cloudevent_type"] == CLOUDEVENT_TYPE
    assert meta["primary_table"] == PRIMARY_TABLE_NAME
    assert meta["target_p95_read_ms"] == TARGET_P95_READ_MS == 90.0

    assert parse_semver("1.2.3") == (1, 2, 3)
    assert is_semver_compatible("1.0.0", "1.2.0") is True
    assert is_semver_compatible("1.3.0", "1.2.0") is False
    assert is_semver_compatible("2.0.0", "1.2.0") is False
    assert is_semver_compatible("0.1.0", "0.1.2") is True
    assert is_semver_compatible("0.2.0", "0.1.2") is False

    with pytest.raises(ValueError):
        parse_semver("1.2")
    with pytest.raises(ValueError):
        parse_semver("1.a.0")
    with pytest.raises(ValueError):
        parse_semver("-1.0.0")


def test_auth_bearer_token_and_rbac_policy() -> None:
    now = int(time.time())
    token = sign_bearer_token(
        subject="svc-storage",
        tenant_id="tenant-alpha",
        roles=[Role.OPERATOR.value],
        permissions=[Permission.AUDIT_READ.value],
        secret=TEST_HMAC_SECRET,
        ttl_seconds=600,
        now_epoch=now,
    )
    principal = verify_bearer_token(f"Bearer {token}", secret=TEST_HMAC_SECRET, now_epoch=now + 10)
    assert principal.subject == "svc-storage"
    assert principal.tenant_id == "tenant-alpha"
    assert principal.has_permission(Permission.PARTITION_WRITE) is True

    with pytest.raises(AuthenticationError):
        verify_bearer_token("", secret=TEST_HMAC_SECRET)
    with pytest.raises(AuthenticationError):
        verify_bearer_token("not-a-valid-token", secret=TEST_HMAC_SECRET)
    with pytest.raises(AuthenticationError):
        verify_bearer_token(token, secret="wrong-secret", now_epoch=now)
    with pytest.raises(AuthenticationError):
        verify_bearer_token(token, secret=TEST_HMAC_SECRET, now_epoch=now + 1000)

    policy = LocalRBACPolicy()
    viewer = Principal(subject="v1", tenant_id="tenant-alpha", roles=frozenset({Role.VIEWER}))
    policy.authorize(viewer, Permission.PARTITION_READ, resource_tenant_id="tenant-alpha")
    with pytest.raises(AuthorizationError):
        policy.authorize(viewer, Permission.PARTITION_WRITE, resource_tenant_id="tenant-alpha")
    with pytest.raises(TenantIsolationError):
        policy.enforce_tenant_match(viewer, "tenant-beta")


def test_deterministic_tenant_hash_and_time_range_partitioning_with_pruning(
    primary_service: PartitionBackupService,
    tenant_a_principal: Principal,
) -> None:
    b_crc_1 = compute_tenant_hash_bucket("tenant-alpha", HashAlgorithm.CRC32, 32)
    b_crc_2 = compute_tenant_hash_bucket("tenant-alpha", HashAlgorithm.CRC32, 32)
    assert b_crc_1 == b_crc_2
    assert 0 <= b_crc_1 < 32

    b_sha_1 = compute_tenant_hash_bucket("tenant-alpha", HashAlgorithm.SHA256, 32)
    b_sha_2 = compute_tenant_hash_bucket("tenant-alpha", HashAlgorithm.SHA256, 32)
    assert b_sha_1 == b_sha_2
    assert 0 <= b_sha_1 < 32

    monthly = generate_time_ranges(date(2026, 1, 15), date(2026, 3, 5), TimeGranularity.MONTHLY)
    assert len(monthly) == 3
    assert monthly[0] == (date(2026, 1, 1), date(2026, 2, 1))
    assert monthly[-1] == (date(2026, 3, 1), date(2026, 4, 1))

    daily = generate_time_ranges(date(2026, 5, 1), date(2026, 5, 3), TimeGranularity.DAILY)
    assert len(daily) == 3
    assert daily[0] == (date(2026, 5, 1), date(2026, 5, 2))

    req = _sample_request(
        hash_algorithm=HashAlgorithm.CRC32,
        pruning_query=QueryPruningSpec(
            query_tenant_id="tenant-alpha",
            query_start=date(2026, 2, 10),
            query_end=date(2026, 2, 20),
        ),
    )
    record = primary_service.create_partition_backup_plan(tenant_a_principal, req)
    assert record.status == PartitionRecordStatus.APPLIED
    assert record.storage_backend == StorageBackend.POSTGRES_S3
    assert record.degraded_mode is False
    assert record.tenant_hash_bucket == b_crc_1
    assert "PARTITION BY HASH (tenant_hash_bucket)" in record.parent_ddl_sql
    assert record.pruning_summary.total_partitions == 32 * 3
    assert record.pruning_summary.scanned_partition_count == 1
    assert record.pruning_summary.pruned_partition_count == 95
    assert record.pruning_summary.pruning_ratio > 0.98
    assert len(record.pruning_summary.scanned_partitions) == 1
    assert "p202602" in record.pruning_summary.scanned_partitions[0]


def test_read_sla_90ms_gate_at_50m_rows(
    fallback_service: PartitionBackupService,
    tenant_a_principal: Principal,
) -> None:
    compliant = estimate_read_sla(
        total_rows=50_000_000,
        total_partitions=96,
        scanned_partition_count=1,
        index_strategy=IndexStrategy.BTREE_COVERING,
        cache_hit_ratio=0.96,
    )
    assert compliant.sla_compliant is True
    assert compliant.estimated_p95_read_ms < TARGET_P95_READ_MS

    violating = estimate_read_sla(
        total_rows=50_000_000,
        total_partitions=1,
        scanned_partition_count=1,
        index_strategy=IndexStrategy.BRIN,
        cache_hit_ratio=0.50,
    )
    assert violating.sla_compliant is False
    assert violating.estimated_p95_read_ms >= TARGET_P95_READ_MS

    bad_req = _sample_request(
        hash_bucket_count=1,
        window_start=date(2026, 1, 1),
        window_end=date(2026, 1, 15),
        index_strategy=IndexStrategy.BRIN,
        cache_hit_ratio=0.40,
        enforce_read_sla=True,
    )
    with pytest.raises(ReadSLAViolationError):
        fallback_service.create_partition_backup_plan(tenant_a_principal, bad_req)

    advisory_req = _sample_request(
        hash_bucket_count=1,
        window_start=date(2026, 1, 1),
        window_end=date(2026, 1, 15),
        index_strategy=IndexStrategy.BRIN,
        cache_hit_ratio=0.40,
        enforce_read_sla=False,
    )
    advisory_record = fallback_service.create_partition_backup_plan(tenant_a_principal, advisory_req)
    assert advisory_record.read_sla.sla_compliant is False
    assert advisory_record.read_sla.estimated_p95_read_ms >= TARGET_P95_READ_MS


def test_backup_checksum_pitr_verification_and_tamper_detection(
    primary_service: PartitionBackupService,
    primary_backends: tuple[InMemoryPostgresBackend, InMemoryObjectStoreBackend],
    tenant_a_principal: Principal,
) -> None:
    _pg, s3 = primary_backends
    record = primary_service.create_partition_backup_plan(tenant_a_principal, _sample_request())

    report = primary_service.verify_record_integrity(tenant_a_principal, record.record_id)
    assert report.valid is True
    assert report.audit_chain_valid is True
    assert report.backup_checksum_valid is True
    assert report.pitr_restorable is True
    assert report.checked_entries == 1
    assert report.tampered_indices == []
    assert report.observed_checksum_sha256 == record.backup_manifest.checksum_sha256

    s3.objects[record.backup_manifest.s3_uri] = (
        b"corrupted-snapshot-payload",
        record.backup_manifest.checksum_sha256,
    )
    corrupted_report = primary_service.verify_record_integrity(tenant_a_principal, record.record_id)
    assert corrupted_report.valid is False
    assert corrupted_report.backup_checksum_valid is False
    assert corrupted_report.pitr_restorable is False
    assert corrupted_report.audit_chain_valid is True

    conn = primary_service.adapter.fallback_store.connection
    row = conn.execute(
        f"SELECT id, entry_json FROM {AUDIT_TABLE_NAME} WHERE record_id = ?",
        (record.record_id,),
    ).fetchone()
    assert row is not None
    tampered_entry = json.loads(str(row["entry_json"]))
    tampered_entry["actor_id"] = "attacker-tampered"
    conn.execute(
        f"UPDATE {AUDIT_TABLE_NAME} SET entry_json = ? WHERE id = ?",
        (json.dumps(tampered_entry, sort_keys=True), int(row["id"])),
    )
    conn.commit()

    tampered_report = primary_service.verify_record_integrity(tenant_a_principal, record.record_id)
    assert tampered_report.valid is False
    assert tampered_report.audit_chain_valid is False
    assert 0 in tampered_report.tampered_indices


def test_degraded_fallback_when_postgres_and_s3_fail(
    sqlite_store: SQLiteFallbackStateStore,
    tenant_a_principal: Principal,
) -> None:
    failing_pg = InMemoryPostgresBackend(healthy=False)
    failing_s3 = InMemoryObjectStoreBackend(healthy=False)
    adapter = PostgresObjectStoreAdapter(
        fallback_store=sqlite_store,
        postgres_backend=failing_pg,
        object_store_backend=failing_s3,
    )
    svc = PartitionBackupService(adapter=adapter)

    record = svc.create_partition_backup_plan(tenant_a_principal, _sample_request())
    assert record.degraded_mode is True
    assert record.status == PartitionRecordStatus.DEGRADED
    assert record.storage_backend == StorageBackend.SQLITE_LOCAL_FALLBACK
    assert record.backup_manifest.stored_in_fallback is True
    assert record.fallback_reason is not None
    assert "postgres_unavailable" in record.fallback_reason

    report = svc.verify_record_integrity(tenant_a_principal, record.record_id)
    assert report.valid is True
    assert report.backup_checksum_valid is True

    health = svc.health_snapshot()
    assert health.status == "degraded"
    assert health.degraded_mode is True
    assert health.metrics["counters"]["r07_f17_degraded_fallbacks_total"] >= 1


def test_idempotency_replay_and_409_conflict(
    fallback_service: PartitionBackupService,
    tenant_a_principal: Principal,
) -> None:
    req = _sample_request(table_name="open_notion_pages")
    first = fallback_service.create_partition_backup_plan(
        tenant_a_principal,
        req,
        idempotency_key="idem-key-001",
    )
    assert first.idempotent_replay is False

    replay = fallback_service.create_partition_backup_plan(
        tenant_a_principal,
        req,
        idempotency_key="idem-key-001",
    )
    assert replay.idempotent_replay is True
    assert replay.record_id == first.record_id

    conflicting_req = _sample_request(table_name="open_notion_pages", hash_bucket_count=64)
    with pytest.raises(IdempotencyConflictError):
        fallback_service.create_partition_backup_plan(
            tenant_a_principal,
            conflicting_req,
            idempotency_key="idem-key-001",
        )


def test_cross_tenant_idor_403_and_update_delete_lifecycle(
    fallback_service: PartitionBackupService,
    tenant_a_principal: Principal,
    tenant_b_principal: Principal,
) -> None:
    created = fallback_service.create_partition_backup_plan(tenant_a_principal, _sample_request())

    with pytest.raises(TenantIsolationError):
        fallback_service.get_record(tenant_b_principal, created.record_id)

    with pytest.raises(TenantIsolationError):
        fallback_service.verify_record_integrity(tenant_b_principal, created.record_id)

    with pytest.raises(TenantIsolationError):
        fallback_service.delete_record(tenant_b_principal, created.record_id)

    updated = fallback_service.update_record(
        tenant_a_principal,
        created.record_id,
        PartitionBackupUpdateRequest(
            pitr_retention_days=60,
            trigger_backup_refresh=True,
            metadata={"owner": "storage-team"},
        ),
    )
    assert updated.backup_manifest.retention_days == 60
    assert updated.metadata["owner"] == "storage-team"
    assert updated.audit_head_hash != created.audit_head_hash

    audit_entries = fallback_service.get_audit_trail(tenant_a_principal, created.record_id)
    assert len(audit_entries) == 2
    assert audit_entries[1].prev_hash == audit_entries[0].entry_hash

    fallback_service.delete_record(tenant_a_principal, created.record_id)
    with pytest.raises(RecordNotFoundError):
        fallback_service.get_record(tenant_a_principal, created.record_id)


def test_asgi_full_lifecycle_idor_idempotency_sse_and_healthz(
    asgi_app: ASGIApp,
    tenant_a_token: str,
    tenant_b_token: str,
) -> None:
    auth_a = {"Authorization": f"Bearer {tenant_a_token}"}
    auth_b = {"Authorization": f"Bearer {tenant_b_token}"}

    status_h, _hdrs_h, body_h = call_asgi(asgi_app, "GET", f"{ENDPOINT_PATH}/healthz/")
    assert status_h == 200
    health_data = json.loads(body_h.decode("utf-8"))
    assert health_data["feature_id"] == FEATURE_ID

    status_401, _, _ = call_asgi(asgi_app, "GET", "/")
    assert status_401 == 401

    payload = {
        "table_name": "open_notion_docs",
        "hash_algorithm": "sha256",
        "hash_bucket_count": 32,
        "time_granularity": "monthly",
        "window_start": "2026-01-01",
        "window_end": "2026-03-31",
        "total_rows": 50000000,
        "index_strategy": "btree_covering",
        "cache_hit_ratio": 0.96,
    }

    status_c, _, body_c = call_asgi(
        asgi_app,
        "POST",
        f"{ENDPOINT_PATH}/",
        body=payload,
        headers={**auth_a, "Idempotency-Key": "asgi-idem-1"},
    )
    assert status_c == 201
    created = json.loads(body_c.decode("utf-8"))
    record_id = created["record_id"]
    assert created["read_sla"]["sla_compliant"] is True

    status_r, _, body_r = call_asgi(
        asgi_app,
        "POST",
        f"{ENDPOINT_PATH}/",
        body=payload,
        headers={**auth_a, "Idempotency-Key": "asgi-idem-1"},
    )
    assert status_r == 200
    replayed = json.loads(body_r.decode("utf-8"))
    assert replayed["record_id"] == record_id
    assert replayed["idempotent_replay"] is True

    status_409, _, _ = call_asgi(
        asgi_app,
        "POST",
        f"{ENDPOINT_PATH}/",
        body={**payload, "hash_bucket_count": 64},
        headers={**auth_a, "Idempotency-Key": "asgi-idem-1"},
    )
    assert status_409 == 409

    status_403, _, err_403 = call_asgi(asgi_app, "GET", f"{ENDPOINT_PATH}/{record_id}/", headers=auth_b)
    assert status_403 == 403
    assert json.loads(err_403.decode("utf-8"))["error_code"] == "tenant_isolation_violation"

    status_v, _, body_v = call_asgi(asgi_app, "POST", f"{ENDPOINT_PATH}/{record_id}/verify/", headers=auth_a)
    assert status_v == 200
    assert json.loads(body_v.decode("utf-8"))["valid"] is True

    status_sse, hdrs_sse, body_sse = call_asgi(
        asgi_app,
        "GET",
        f"{ENDPOINT_PATH}/{record_id}/",
        headers={**auth_a, "Accept": "text/event-stream"},
    )
    assert status_sse == 200
    assert "text/event-stream" in hdrs_sse["content-type"]
    sse_text = body_sse.decode("utf-8")
    assert f"event: {CLOUDEVENT_TYPE}" in sse_text
    assert record_id in sse_text

    status_list_sse, _, body_list_sse = call_asgi(
        asgi_app,
        "GET",
        "/",
        headers=auth_a,
        query_string="stream=true",
    )
    assert status_list_sse == 200
    assert record_id in body_list_sse.decode("utf-8")

    status_p, _, body_p = call_asgi(
        asgi_app,
        "PATCH",
        f"/{record_id}/",
        body={"pitr_retention_days": 45},
        headers=auth_a,
    )
    assert status_p == 200
    assert json.loads(body_p.decode("utf-8"))["backup_manifest"]["retention_days"] == 45

    status_d, _, _ = call_asgi(asgi_app, "DELETE", f"/{record_id}/", headers=auth_a)
    assert status_d == 204

    status_405, _, _ = call_asgi(asgi_app, "PUT", "/", headers=auth_a)
    assert status_405 == 405
    status_404, _, _ = call_asgi(asgi_app, "GET", "/unknown/extra/segment", headers=auth_a)
    assert status_404 == 404


def test_http_error_mapping_and_sse_renderer() -> None:
    assert map_exception_to_http(AuthenticationError("bad"))[0] == 401
    assert map_exception_to_http(TenantIsolationError("idor"))[0] == 403
    assert map_exception_to_http(AuthorizationError("denied"))[0] == 403
    assert map_exception_to_http(RecordNotFoundError("missing"))[0] == 404
    assert map_exception_to_http(IdempotencyConflictError("dup"))[0] == 409
    assert map_exception_to_http(ReadSLAViolationError("slow"))[0] == 422
    assert map_exception_to_http(IntegrityVerificationError("corrupt"))[0] == 422
    assert map_exception_to_http(ValueError("bad"))[0] == 400
    assert map_exception_to_http(RuntimeError("boom"))[0] == 500

    renderer = ServerSentEventRenderer()
    assert renderer.media_type == "text/event-stream"
    assert renderer.render(b"raw") == b"raw"
    assert renderer.render("event: test\n\n") == b"event: test\n\n"
    assert renderer.render({"ok": True}).startswith(b"data: ")
    assert len(sha256_hex(canonical_json({"a": 1, "b": 2}))) == 64


def test_drf_viewset_and_drf_spectacular_schema(fallback_service: PartitionBackupService) -> None:
    try:
        import django  # noqa: PLC0415
        from django.conf import settings  # noqa: PLC0415
    except ImportError:
        pytest.skip("Django not installed in test environment")

    has_spectacular = importlib.util.find_spec("drf_spectacular") is not None
    if not settings.configured:
        installed_apps = [
            "django.contrib.contenttypes",
            "django.contrib.auth",
            "rest_framework",
        ]
        rest_framework_cfg: dict[str, Any] = {"UNAUTHENTICATED_USER": None}
        if has_spectacular:
            installed_apps.append("drf_spectacular")
            rest_framework_cfg["DEFAULT_SCHEMA_CLASS"] = "drf_spectacular.openapi.AutoSchema"
        settings.configure(
            DEBUG=True,
            SECRET_KEY="r07-f17-test-secret",
            ROOT_URLCONF="db.storage.urls",
            ALLOWED_HOSTS=["*"],
            INSTALLED_APPS=installed_apps,
            REST_FRAMEWORK=rest_framework_cfg,
            SPECTACULAR_SETTINGS={
                "TITLE": "R07-F17 Partitioning & Backup API",
                "VERSION": "1.0.0",
            },
        )
        django.setup()

    import db.storage.api as api_mod  # noqa: PLC0415
    import db.storage.urls as urls_mod  # noqa: PLC0415

    api_mod = importlib.reload(api_mod)
    urls_mod = importlib.reload(urls_mod)
    assert api_mod.DRF_AVAILABLE is True
    assert len(urls_mod.urlpatterns) == 4

    from rest_framework.test import APIRequestFactory  # noqa: PLC0415

    set_default_service(fallback_service)
    api_mod.set_default_service(fallback_service)
    api_mod.PartitionBackupViewSet.token_secret = TEST_HMAC_SECRET

    factory = APIRequestFactory()
    token = sign_bearer_token("drf-user", "tenant-drf", [Role.OPERATOR.value], secret=TEST_HMAC_SECRET)
    auth_meta = {"HTTP_AUTHORIZATION": f"Bearer {token}"}

    health_view = api_mod.PartitionBackupViewSet.as_view({"get": "healthz"})
    resp_h = health_view(factory.get("/healthz/"))
    assert resp_h.status_code == 200
    assert resp_h.data["feature_id"] == FEATURE_ID

    list_create_view = api_mod.PartitionBackupViewSet.as_view({"get": "list", "post": "create"})
    req_post = factory.post(
        "/",
        data={
            "table_name": "open_notion_drf",
            "window_start": "2026-01-01",
            "window_end": "2026-02-28",
            "total_rows": 50_000_000,
        },
        format="json",
        HTTP_IDEMPOTENCY_KEY="drf-idem-1",
        **auth_meta,
    )
    resp_create = list_create_view(req_post)
    assert resp_create.status_code == 201
    rec_id = resp_create.data["record_id"]

    detail_view = api_mod.PartitionBackupViewSet.as_view(
        {"get": "retrieve", "patch": "partial_update", "delete": "destroy"}
    )
    resp_get = detail_view(factory.get(f"/{rec_id}/", **auth_meta), record_id=rec_id)
    assert resp_get.status_code == 200

    verify_view = api_mod.PartitionBackupViewSet.as_view({"post": "verify"})
    resp_verify = verify_view(factory.post(f"/{rec_id}/verify/", **auth_meta), record_id=rec_id)
    assert resp_verify.status_code == 200
    assert resp_verify.data["valid"] is True

    if api_mod.SPECTACULAR_AVAILABLE:
        from drf_spectacular.generators import SchemaGenerator  # noqa: PLC0415

        generator = SchemaGenerator(patterns=urls_mod.urlpatterns)
        schema = generator.get_schema(request=None, public=True)
        assert schema is not None
        assert "paths" in schema
        assert "/" in schema["paths"]
        assert "/healthz/" in schema["paths"]
