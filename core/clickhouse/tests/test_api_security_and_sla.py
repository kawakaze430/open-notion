from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, cast

import pytest

import httpx
from fastapi import FastAPI
from fastapi.testclient import TestClient

from core.clickhouse.auth import TenantAuthorizationError
from core.clickhouse.clickhouse_s3_cold_storage_tiering_schema import (
    BASE_ROUTE_PATH,
    DOMAIN_EVENT_TYPE,
    IdempotencyConflictError,
    RecordNotFoundError,
    TieringAnalysisRequest,
)
from core.clickhouse.clickhouse_s3_cold_storage_tiering_service import ClickHouseS3TieringService
from core.clickhouse.client import ClickHouseS3TieringClient


def _headers(
    *,
    token: str = "tok-alpha-admin",
    tenant_id: str = "tenant-alpha",
    idempotency_key: str | None = None,
    accept: str | None = None,
) -> dict[str, str]:
    result: dict[str, str] = {
        "Authorization": f"Bearer {token}",
        "X-Tenant-ID": tenant_id,
    }
    if idempotency_key is not None:
        result["Idempotency-Key"] = idempotency_key
    if accept is not None:
        result["Accept"] = accept
    return result


def test_asgi_post_lifecycle_security_and_validation(
    asgi_app: FastAPI,
    sample_request: TieringAnalysisRequest,
) -> None:
    client = TestClient(asgi_app)
    payload = sample_request.model_dump(mode="json")

    # 201 Create
    r_create = client.post(
        BASE_ROUTE_PATH,
        json=payload,
        headers=_headers(idempotency_key="api-idem-1"),
    )
    assert r_create.status_code == 201
    assert r_create.headers.get("X-Idempotent-Replay") == "false"
    created = r_create.json()
    assert created["replayed"] is False
    assert created["tenant_id"] == "tenant-alpha"
    record_id = created["record_id"]

    # 200 Idempotent replay
    r_replay = client.post(
        BASE_ROUTE_PATH,
        json=payload,
        headers=_headers(idempotency_key="api-idem-1"),
    )
    assert r_replay.status_code == 200
    assert r_replay.headers.get("X-Idempotent-Replay") == "true"
    replayed = r_replay.json()
    assert replayed["replayed"] is True
    assert replayed["record_id"] == record_id
    assert replayed["audit_checksum"] == created["audit_checksum"]

    # 409 Conflict on mutated payload with same Idempotency-Key
    mutated = dict(payload)
    mutated["request_batch_id"] = "batch-conflict-409"
    r_conflict = client.post(
        BASE_ROUTE_PATH,
        json=mutated,
        headers=_headers(idempotency_key="api-idem-1"),
    )
    assert r_conflict.status_code == 409
    assert r_conflict.json()["error"]["code"] == "OWN14_IDEMPOTENCY_CONFLICT"

    # 422 Schema validation error (empty partitions)
    invalid_payload = dict(payload)
    invalid_payload["partitions"] = []
    r_422_schema = client.post(
        BASE_ROUTE_PATH,
        json=invalid_payload,
        headers=_headers(idempotency_key="api-idem-422"),
    )
    assert r_422_schema.status_code == 422
    assert r_422_schema.json()["error"]["code"] == "OWN14_VALIDATION_ERROR"

    # 422 Missing Idempotency-Key header
    r_422_missing_key = client.post(
        BASE_ROUTE_PATH,
        json=payload,
        headers=_headers(idempotency_key=None),
    )
    assert r_422_missing_key.status_code == 422

    # 413 Payload > 1 MiB
    oversized = b'{"blob":"' + (b"x" * (1_048_576 + 128)) + b'"}'
    r_413 = client.post(
        BASE_ROUTE_PATH,
        content=oversized,
        headers={
            **_headers(idempotency_key="api-idem-413"),
            "Content-Type": "application/json",
        },
    )
    assert r_413.status_code == 413
    assert r_413.json()["error"]["code"] == "OWN14_PAYLOAD_TOO_LARGE"

    # 401 Missing or invalid bearer token
    r_401_missing = client.post(
        BASE_ROUTE_PATH,
        json=payload,
        headers={"X-Tenant-ID": "tenant-alpha", "Idempotency-Key": "k-401"},
    )
    assert r_401_missing.status_code == 401
    r_401_invalid = client.post(
        BASE_ROUTE_PATH,
        json=payload,
        headers=_headers(token="tok-invalid", idempotency_key="k-401-bad"),
    )
    assert r_401_invalid.status_code == 401

    # 403 Cross-tenant IDOR (tok-beta-admin targeting tenant-alpha)
    r_403_idor = client.post(
        BASE_ROUTE_PATH,
        json=payload,
        headers=_headers(
            token="tok-beta-admin",
            tenant_id="tenant-alpha",
            idempotency_key="k-403-idor",
        ),
    )
    assert r_403_idor.status_code == 403
    assert r_403_idor.json()["error"]["code"] == "OWN14_FORBIDDEN"

    # 403 Read-only principal attempting write
    r_403_ro = client.post(
        BASE_ROUTE_PATH,
        json=payload,
        headers=_headers(
            token="tok-alpha-reader",
            tenant_id="tenant-alpha",
            idempotency_key="k-403-ro",
        ),
    )
    assert r_403_ro.status_code == 403

    # GET list & GET /{record_id} (200 own tenant, 404 other tenant — zero leakage)
    r_list = client.get(
        BASE_ROUTE_PATH,
        headers=_headers(token="tok-alpha-reader", tenant_id="tenant-alpha"),
    )
    assert r_list.status_code == 200
    assert r_list.json()["count"] >= 1

    r_get_own = client.get(
        f"{BASE_ROUTE_PATH}/{record_id}",
        headers=_headers(token="tok-alpha-reader", tenant_id="tenant-alpha"),
    )
    assert r_get_own.status_code == 200
    assert r_get_own.json()["id"] == record_id

    r_get_cross_tenant = client.get(
        f"{BASE_ROUTE_PATH}/{record_id}",
        headers=_headers(token="tok-beta-admin", tenant_id="tenant-beta"),
    )
    assert r_get_cross_tenant.status_code == 404
    assert r_get_cross_tenant.json()["error"]["code"] == "OWN14_NOT_FOUND"

    # GET /healthz
    r_health = client.get(f"{BASE_ROUTE_PATH}/healthz")
    assert r_health.status_code == 200
    health_body = r_health.json()
    assert health_body["status"] == "ok"
    assert health_body["base_route_path"] == BASE_ROUTE_PATH


def test_asgi_sse_streaming_endpoint(
    asgi_app: FastAPI,
    sample_request: TieringAnalysisRequest,
) -> None:
    client = TestClient(asgi_app)
    stream_payload = sample_request.model_copy(update={"stream": True}).model_dump(mode="json")
    resp = client.post(
        BASE_ROUTE_PATH,
        json=stream_payload,
        headers=_headers(
            idempotency_key="api-sse-001",
            accept="text/event-stream",
        ),
    )
    assert resp.status_code == 200
    assert "text/event-stream" in resp.headers.get("content-type", "")
    assert f"event: {DOMAIN_EVENT_TYPE}" in resp.text
    assert "event: tiering.completed" in resp.text


def test_typed_client_end_to_end_against_asgi_app(
    asgi_app: FastAPI,
    sample_request: TieringAnalysisRequest,
) -> None:
    transport = httpx.ASGITransport(app=cast(Any, asgi_app))
    with ClickHouseS3TieringClient(
        base_url="http://testserver",
        token="tok-alpha-admin",
        tenant_id="tenant-alpha",
        transport=transport,
    ) as sdk:
        health = sdk.healthz()
        assert health["status"] == "ok"

        exec_resp = sdk.execute_tiering(
            sample_request,
            idempotency_key="sdk-idem-001",
            correlation_id="corr-sdk-001",
        )
        assert exec_resp.replayed is False
        assert exec_resp.tenant_id == "tenant-alpha"

        rec = sdk.get_record(exec_resp.record_id)
        assert rec.id == exec_resp.record_id
        assert rec.audit_checksum == exec_resp.audit_checksum

        listed = sdk.list_records(limit=10)
        assert any(item.id == exec_resp.record_id for item in listed)

        frames = sdk.stream_tiering(
            sample_request,
            idempotency_key="sdk-sse-001",
            correlation_id="corr-sdk-sse",
        )
        event_names = [f["event"] for f in frames]
        assert DOMAIN_EVENT_TYPE in event_names
        assert "tiering.completed" in event_names

        # Verify typed error mapping
        with pytest.raises(RecordNotFoundError):
            sdk.get_record("f04-does-not-exist")

        mutated = sample_request.model_copy(update={"request_batch_id": "sdk-conflict"})
        with pytest.raises(IdempotencyConflictError):
            sdk.execute_tiering(mutated, idempotency_key="sdk-idem-001")

    with ClickHouseS3TieringClient(
        base_url="http://testserver",
        token="tok-beta-admin",
        tenant_id="tenant-alpha",
        transport=httpx.ASGITransport(app=cast(Any, asgi_app)),
    ) as unauthorized_sdk:
        with pytest.raises(TenantAuthorizationError) as auth_err:
            unauthorized_sdk.list_records()
        assert auth_err.value.status_code == 403


def test_concurrent_idempotency_race_ten_threads(
    asgi_app: FastAPI,
    service: ClickHouseS3TieringService,
    sample_request: TieringAnalysisRequest,
) -> None:
    def _worker(_: int) -> tuple[str, str]:
        with ClickHouseS3TieringClient(
            base_url="http://testserver",
            token="tok-alpha-admin",
            tenant_id="tenant-alpha",
            transport=httpx.ASGITransport(app=cast(Any, asgi_app)),
        ) as sdk:
            res = sdk.execute_tiering(
                sample_request,
                idempotency_key="race-idem-shared-key",
            )
            return res.record_id, res.audit_checksum

    with ThreadPoolExecutor(max_workers=10) as pool:
        outcomes = list(pool.map(_worker, range(10)))

    assert len(outcomes) == 10
    record_ids = {item[0] for item in outcomes}
    checksums = {item[1] for item in outcomes}
    assert len(record_ids) == 1
    assert len(checksums) == 1

    persisted = service.list_records("tenant-alpha", limit=50)
    matching = [r for r in persisted if r.idempotency_key == "race-idem-shared-key"]
    assert len(matching) == 1


def test_sla_benchmarks_latency_and_schema_compliance(
    service: ClickHouseS3TieringService,
    sample_request: TieringAnalysisRequest,
) -> None:
    latencies_ms: list[float] = []
    compliant_count = 0
    total_runs = 20

    for idx in range(total_runs):
        started = time.perf_counter()
        resp = service.execute_tiering(
            tenant_id="tenant-alpha",
            idempotency_key=f"sla-bench-{idx}",
            request=sample_request,
        )
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        latencies_ms.append(elapsed_ms)
        if resp.result.schema_compliance_pct == 100.0:
            compliant_count += 1

    sorted_latencies = sorted(latencies_ms)
    p95_index = max(0, int(0.95 * len(sorted_latencies)) - 1)
    p95_ms = sorted_latencies[p95_index]
    compliance_pct = (compliant_count / total_runs) * 100.0

    assert p95_ms < 950.0
    assert sorted_latencies[0] < 35.0
    assert compliance_pct > 95.0
    assert compliance_pct == 100.0
