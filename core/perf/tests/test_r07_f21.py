from __future__ import annotations

import json
import time
import importlib
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import pytest

from pydantic import ValidationError

from ..api import ASGIApp, ServerSentEventRenderer
from ..auth import HmacTokenAuthenticator, enforce_role, enforce_tenant_access
from ..contracts import (
    AUDIT_TABLE,
    CANONICAL_OWNER,
    CLOUDEVENT_TYPE,
    ENDPOINT_PATH,
    FEATURE_ID,
    MIN_P95_REDUCTION_PCT,
    PRIMARY_TABLE,
    SCHEMA_NAMESPACE,
    AuthenticationError,
    AuthorizationError,
    BenchmarkStatus,
    CacheBackendMode,
    CacheStatus,
    IdempotencyConflictError,
    ResourceNotFoundError,
    Role,
    TenantIsolationError,
    canonical_json,
    format_sse_event,
)
from ..edge_caching_streaming_latency_optimization_adapter import (
    AdaptiveTenantLRUCache,
    SingleflightGroup,
    SQLiteFallbackStateStore,
    build_tenant_cache_key,
)
from ..edge_caching_streaming_latency_optimization_schema import (
    BenchmarkRunRequest,
    CacheFetchRequest,
    CachePolicyConfig,
    CloudEventEnvelope,
)
from ..edge_caching_streaming_latency_optimization_service import (
    EdgeCachingStreamingLatencyOptimizationService,
    compute_percentile,
)
from .conftest import call_asgi


class _HealthyFakeRedis:
    """In-memory Redis stub simulating a healthy remote edge cache."""

    def __init__(self) -> None:
        self._data: dict[str, str] = {}

    def get(self, key: str) -> str | None:
        return self._data.get(key)

    def set(self, key: str, value: str, ex: int | None = None) -> bool:
        self._data[key] = value
        return True

    def delete(self, key: str) -> int:
        return 1 if self._data.pop(key, None) is not None else 0

    def ping(self) -> bool:
        return True


class _FailingFakeRedis:
    """Redis stub simulating runtime connection failures after initial probe."""

    def __init__(self, *, fail_on_ping: bool = False) -> None:
        self._fail_on_ping = fail_on_ping

    def get(self, key: str) -> str | None:
        raise ConnectionError("Redis unavailable")

    def set(self, key: str, value: str, ex: int | None = None) -> bool:
        raise ConnectionError("Redis unavailable")

    def delete(self, key: str) -> int:
        raise ConnectionError("Redis unavailable")

    def ping(self) -> bool:
        if self._fail_on_ping:
            raise ConnectionError("Redis ping failed")
        return True


def test_contracts_and_schema_validation() -> None:
    assert FEATURE_ID == "R07-F21"
    assert CANONICAL_OWNER == "R07"
    assert SCHEMA_NAMESPACE == "internal.core.v1"
    assert ENDPOINT_PATH == "/api/v2/open_notion/edge-caching-streaming-latency-optimization"
    assert CLOUDEVENT_TYPE == "com.strataiq.r07.edge_caching_streaming_latency_optimization.v1"
    assert PRIMARY_TABLE == "open_notion_perf_benchmark_runs_f21"
    assert MIN_P95_REDUCTION_PCT == 40.0

    assert canonical_json({"b": 2, "a": 1}) == '{"a":1,"b":2}'
    sse_frame = format_sse_event(event="benchmark_run", data={"ok": True}, event_id="evt_1")
    assert "id: evt_1\n" in sse_frame
    assert "event: benchmark_run\n" in sse_frame
    assert 'data: {"ok":true}\n\n' in sse_frame

    with pytest.raises(ValidationError):
        BenchmarkRunRequest.model_validate(
            {
                "tenant_id": "tenant-a",
                "workload_name": "invalid-lat",
                "baseline_latencies_ms": [100.0, -5.0],
                "optimized_latencies_ms": [20.0],
            }
        )

    assert compute_percentile([10.0, 20.0, 30.0, 40.0, 50.0], 50.0) == 30.0
    assert compute_percentile([42.0], 95.0) == 42.0


def test_hmac_auth_rbac_and_expiration() -> None:
    now = [1_700_000_000.0]
    auth = HmacTokenAuthenticator(secret="unit-test-secret", clock=lambda: now[0])
    token = auth.issue_token(subject="alice", tenant_id="tenant-a", role=Role.VIEWER, ttl_seconds=60)
    principal = auth.authenticate_authorization_header(f"Bearer {token}")
    assert principal.subject == "alice"
    assert principal.tenant_id == "tenant-a"
    assert principal.role == Role.VIEWER

    enforce_tenant_access(principal, "tenant-a")
    with pytest.raises(TenantIsolationError):
        enforce_tenant_access(principal, "tenant-b")

    enforce_role(principal, Role.VIEWER)
    with pytest.raises(AuthorizationError):
        enforce_role(principal, Role.OPERATOR)

    with pytest.raises(AuthenticationError):
        auth.authenticate_authorization_header(None)
    with pytest.raises(AuthenticationError):
        auth.authenticate_authorization_header("Basic abc123")
    with pytest.raises(AuthenticationError):
        auth.verify_token(f"{token}tampered")

    now[0] += 120.0
    with pytest.raises(AuthenticationError):
        auth.verify_token(token)


def test_singleflight_request_coalescing_deduplicates_concurrent_misses(
    service: EdgeCachingStreamingLatencyOptimizationService,
    authenticator: HmacTokenAuthenticator,
    tenant_a_token: str,
    tenant_b_token: str,
) -> None:
    principal_a = authenticator.verify_token(tenant_a_token)
    principal_b = authenticator.verify_token(tenant_b_token)
    loader_calls_a = 0
    loader_calls_b = 0
    counter_lock = threading.Lock()
    barrier = threading.Barrier(6)

    def _loader_a() -> dict[str, Any]:
        nonlocal loader_calls_a
        with counter_lock:
            loader_calls_a += 1
        time.sleep(0.08)
        return {"tenant": "tenant-a", "computed": True}

    def _loader_b() -> dict[str, Any]:
        nonlocal loader_calls_b
        with counter_lock:
            loader_calls_b += 1
        time.sleep(0.08)
        return {"tenant": "tenant-b", "computed": True}

    def _worker_a() -> Any:
        barrier.wait()
        req = CacheFetchRequest.model_validate({"tenant_id": "tenant-a", "cache_key": "hot-doc"})
        return service.fetch_with_coalescing(principal=principal_a, request=req, loader=_loader_a)

    def _worker_b() -> Any:
        barrier.wait()
        req = CacheFetchRequest.model_validate({"tenant_id": "tenant-b", "cache_key": "hot-doc"})
        return service.fetch_with_coalescing(principal=principal_b, request=req, loader=_loader_b)

    with ThreadPoolExecutor(max_workers=6) as pool:
        futures_a = [pool.submit(_worker_a) for _ in range(5)]
        future_b = pool.submit(_worker_b)
        results_a = [f.result() for f in futures_a]
        result_b = future_b.result()

    assert loader_calls_a == 1
    assert loader_calls_b == 1
    assert sum(1 for r in results_a if r.coalesced) == 4
    assert sum(1 for r in results_a if r.status == CacheStatus.MISS) == 1
    assert sum(1 for r in results_a if r.status == CacheStatus.COALESCED_HIT) == 4
    assert all(r.value["tenant"] == "tenant-a" for r in results_a)
    assert result_b.value["tenant"] == "tenant-b"
    assert result_b.namespaced_key != results_a[0].namespaced_key


def test_adaptive_lru_cache_ttl_jitter_swr_eviction_and_tenant_isolation() -> None:
    clock_now = [1000.0]
    cache = AdaptiveTenantLRUCache(capacity=2, clock=lambda: clock_now[0], rng_seed=7)

    entry_a, ns_a = cache.set(
        "tenant-a",
        "shared-key",
        {"secret": "alpha"},
        ttl_seconds=10.0,
        swr_seconds=5.0,
        jitter_ratio=0.15,
    )
    entry_b, ns_b = cache.set(
        "tenant-b",
        "shared-key",
        {"secret": "beta"},
        ttl_seconds=10.0,
        swr_seconds=5.0,
        jitter_ratio=0.15,
    )
    assert ns_a != ns_b
    assert ns_a == build_tenant_cache_key("tenant-a", "shared-key")
    assert 8.5 <= entry_a.ttl_effective <= 11.5

    status_a, hit_a, _ = cache.get("tenant-a", "shared-key")
    status_b, hit_b, _ = cache.get("tenant-b", "shared-key")
    assert status_a == CacheStatus.HIT and hit_a is not None and hit_a.value == {"secret": "alpha"}
    assert status_b == CacheStatus.HIT and hit_b is not None and hit_b.value == {"secret": "beta"}

    # Advance past fresh TTL into stale-while-revalidate window.
    clock_now[0] = entry_a.expires_at + 1.0
    swr_status, swr_entry, _ = cache.get("tenant-a", "shared-key")
    assert swr_status == CacheStatus.STALE_HIT and swr_entry is not None

    # Advance past SWR window -> expired MISS.
    clock_now[0] = entry_a.stale_until + 1.0
    miss_status, miss_entry, _ = cache.get("tenant-a", "shared-key")
    assert miss_status == CacheStatus.MISS and miss_entry is None

    # Test LRU eviction within tenant-a without affecting tenant-b.
    clock_now[0] = 2000.0
    cache.set("tenant-a", "k1", {"v": 1}, ttl_seconds=60.0)
    cache.set("tenant-a", "k2", {"v": 2}, ttl_seconds=60.0)
    cache.get("tenant-a", "k1")  # Promote k1 so k2 is LRU
    cache.set("tenant-a", "k3", {"v": 3}, ttl_seconds=60.0)
    assert cache.evictions >= 1
    assert cache.get("tenant-a", "k2")[0] == CacheStatus.MISS
    assert cache.get("tenant-a", "k1")[0] == CacheStatus.HIT
    assert cache.get("tenant-a", "k3")[0] == CacheStatus.HIT

    # Invalidating tenant-a must not affect tenant-b.
    cache.set("tenant-b", "persist", {"ok": True}, ttl_seconds=60.0)
    removed = cache.invalidate("tenant-a")
    assert removed == 2
    assert cache.get("tenant-b", "persist")[0] == CacheStatus.HIT


def test_redis_mode_and_degraded_local_lru_fallback(
    authenticator: HmacTokenAuthenticator,
    tenant_a_token: str,
) -> None:
    principal_a = authenticator.verify_token(tenant_a_token)

    healthy_redis = _HealthyFakeRedis()
    healthy_cache = AdaptiveTenantLRUCache(capacity=16, redis_client=healthy_redis, rng_seed=1)
    assert healthy_cache.backend_mode == CacheBackendMode.REDIS
    assert not healthy_cache.degraded_mode

    store = SQLiteFallbackStateStore(db_path=":memory:")
    svc_healthy = EdgeCachingStreamingLatencyOptimizationService(
        cache=healthy_cache,
        singleflight=SingleflightGroup(),
        store=store,
        authenticator=authenticator,
    )
    req = BenchmarkRunRequest.model_validate(
        {
            "tenant_id": "tenant-a",
            "workload_name": "redis-edge-bench",
            "baseline_latencies_ms": [200.0, 220.0, 240.0, 260.0, 300.0],
            "optimized_latencies_ms": [50.0, 55.0, 60.0, 70.0, 90.0],
            "cache_hit_ratio": 0.92,
            "coalesced_requests": 14,
        }
    )
    passed_record = svc_healthy.run_benchmark(principal=principal_a, request=req)
    assert passed_record.sla_met is True
    assert passed_record.p95_reduction_pct >= 40.0
    assert passed_record.status == BenchmarkStatus.PASSED
    assert passed_record.backend_mode == CacheBackendMode.REDIS
    assert passed_record.degraded_mode is False

    # Failing Redis automatically degrades to LOCAL_LRU_FALLBACK without errors.
    failing_redis = _FailingFakeRedis(fail_on_ping=False)
    degraded_cache = AdaptiveTenantLRUCache(capacity=16, redis_client=failing_redis, rng_seed=1)
    svc_degraded = EdgeCachingStreamingLatencyOptimizationService(
        cache=degraded_cache,
        singleflight=SingleflightGroup(),
        store=store,
        authenticator=authenticator,
    )
    fetch_res = svc_degraded.fetch_with_coalescing(
        principal=principal_a,
        request=CacheFetchRequest.model_validate({"tenant_id": "tenant-a", "cache_key": "fallback-key"}),
    )
    assert fetch_res.backend_mode == CacheBackendMode.LOCAL_LRU_FALLBACK
    assert degraded_cache.degraded_mode is True

    degraded_bench = svc_degraded.run_benchmark(principal=principal_a, request=req)
    assert degraded_bench.sla_met is True
    assert degraded_bench.status == BenchmarkStatus.DEGRADED
    assert degraded_bench.degraded_mode is True
    store.close()


def test_benchmark_sla_pass_and_fail_evaluation(
    service: EdgeCachingStreamingLatencyOptimizationService,
    authenticator: HmacTokenAuthenticator,
    tenant_a_token: str,
) -> None:
    principal_a = authenticator.verify_token(tenant_a_token)

    # 60%+ P95 reduction passes 40% SLA.
    pass_req = BenchmarkRunRequest.model_validate(
        {
            "tenant_id": "tenant-a",
            "workload_name": "notion-doc-stream",
            "baseline_latencies_ms": [100.0, 120.0, 150.0, 180.0, 250.0],
            "optimized_latencies_ms": [30.0, 35.0, 45.0, 55.0, 75.0],
            "cache_hit_ratio": 0.88,
            "coalesced_requests": 20,
        }
    )
    pass_rec = service.run_benchmark(principal=principal_a, request=pass_req)
    assert pass_rec.sla_met is True
    assert pass_rec.p95_reduction_pct >= 40.0
    ce = CloudEventEnvelope.model_validate(pass_rec.cloudevent)
    assert ce.type == CLOUDEVENT_TYPE
    assert ce.tenantid == "tenant-a"

    # <40% P95 reduction fails SLA.
    fail_req = BenchmarkRunRequest.model_validate(
        {
            "tenant_id": "tenant-a",
            "workload_name": "slow-cold-miss",
            "baseline_latencies_ms": [100.0, 110.0, 120.0, 130.0, 140.0],
            "optimized_latencies_ms": [90.0, 95.0, 100.0, 110.0, 120.0],
        }
    )
    fail_rec = service.run_benchmark(principal=principal_a, request=fail_req)
    assert fail_rec.sla_met is False
    assert fail_rec.p95_reduction_pct < 40.0
    assert fail_rec.status == BenchmarkStatus.FAILED


def test_idempotency_replay_and_409_conflict(
    service: EdgeCachingStreamingLatencyOptimizationService,
    authenticator: HmacTokenAuthenticator,
    tenant_a_token: str,
) -> None:
    principal_a = authenticator.verify_token(tenant_a_token)
    req_one = BenchmarkRunRequest.model_validate(
        {
            "tenant_id": "tenant-a",
            "workload_name": "idem-workload",
            "baseline_latencies_ms": [200.0, 250.0, 300.0],
            "optimized_latencies_ms": [60.0, 70.0, 80.0],
        }
    )
    first = service.run_benchmark(principal=principal_a, request=req_one, idempotency_key="idem-bench-1")
    replay = service.run_benchmark(principal=principal_a, request=req_one, idempotency_key="idem-bench-1")
    assert replay.run_id == first.run_id

    req_conflict = BenchmarkRunRequest.model_validate(
        {
            "tenant_id": "tenant-a",
            "workload_name": "idem-workload-CHANGED",
            "baseline_latencies_ms": [200.0, 250.0, 300.0],
            "optimized_latencies_ms": [60.0, 70.0, 80.0],
        }
    )
    with pytest.raises(IdempotencyConflictError) as exc_info:
        service.run_benchmark(principal=principal_a, request=req_conflict, idempotency_key="idem-bench-1")
    assert exc_info.value.status_code == 409


def test_audit_hash_chain_and_tamper_detection(
    service: EdgeCachingStreamingLatencyOptimizationService,
    state_store: SQLiteFallbackStateStore,
    authenticator: HmacTokenAuthenticator,
    tenant_a_token: str,
) -> None:
    principal_a = authenticator.verify_token(tenant_a_token)
    for idx in range(3):
        service.fetch_with_coalescing(
            principal=principal_a,
            request=CacheFetchRequest.model_validate(
                {
                    "tenant_id": "tenant-a",
                    "cache_key": f"audit-key-{idx}",
                    "policy": CachePolicyConfig(ttl_seconds=30.0).model_dump(),
                }
            ),
        )

    ok_report = service.verify_audit_integrity(principal=principal_a, tenant_id="tenant-a")
    assert ok_report.valid is True
    assert ok_report.checked_entries == 3
    assert ok_report.broken_at_seq is None

    # Simulate direct SQLite tampering on row 2.
    entries = state_store.list_audit_entries("tenant-a")
    target_seq = entries[1].seq
    state_store._conn.execute(  # noqa: SLF001
        f"UPDATE {AUDIT_TABLE} SET resource_id = ? WHERE seq = ?",
        ("tampered-resource", target_seq),
    )
    state_store._conn.commit()  # noqa: SLF001

    tampered_report = service.verify_audit_integrity(principal=principal_a, tenant_id="tenant-a")
    assert tampered_report.valid is False
    assert tampered_report.broken_at_seq == target_seq
    assert tampered_report.reason is not None


def test_standalone_asgi_endpoints_idor_403_idempotency_and_sse(
    asgi_app: ASGIApp,
    tenant_a_token: str,
    tenant_b_token: str,
    viewer_a_token: str,
) -> None:
    headers_a = {"Authorization": f"Bearer {tenant_a_token}"}
    headers_b = {"Authorization": f"Bearer {tenant_b_token}"}
    headers_viewer = {"Authorization": f"Bearer {viewer_a_token}"}

    # Health check (unauthenticated)
    health_resp = call_asgi(asgi_app, "GET", f"{ENDPOINT_PATH}/health")
    assert health_resp.status_code == 200
    assert health_resp.json()["feature_id"] == FEATURE_ID

    # Missing auth -> 401
    unauth_resp = call_asgi(asgi_app, "GET", ENDPOINT_PATH)
    assert unauth_resp.status_code == 401

    # Viewer attempting benchmark creation -> 403
    bench_payload = {
        "tenant_id": "tenant-a",
        "workload_name": "asgi-edge-test",
        "baseline_latencies_ms": [200.0, 240.0, 280.0, 320.0],
        "optimized_latencies_ms": [40.0, 50.0, 60.0, 75.0],
        "cache_hit_ratio": 0.9,
        "coalesced_requests": 8,
    }
    viewer_resp = call_asgi(asgi_app, "POST", ENDPOINT_PATH, json_body=bench_payload, headers=headers_viewer)
    assert viewer_resp.status_code == 403

    # Create benchmark with Idempotency-Key -> 201
    idem_headers = {**headers_a, "Idempotency-Key": "asgi-idem-1"}
    create_resp = call_asgi(asgi_app, "POST", ENDPOINT_PATH, json_body=bench_payload, headers=idem_headers)
    assert create_resp.status_code == 201
    created = create_resp.json()
    run_id = created["run_id"]
    assert created["sla_met"] is True
    assert created["p95_reduction_pct"] >= 40.0

    # Exact replay -> same run_id
    replay_resp = call_asgi(asgi_app, "POST", ENDPOINT_PATH, json_body=bench_payload, headers=idem_headers)
    assert replay_resp.status_code == 201
    assert replay_resp.json()["run_id"] == run_id

    # Conflicting payload with same Idempotency-Key -> 409
    conflict_payload = {**bench_payload, "workload_name": "mutated-workload"}
    conflict_resp = call_asgi(asgi_app, "POST", ENDPOINT_PATH, json_body=conflict_payload, headers=idem_headers)
    assert conflict_resp.status_code == 409

    # Cross-tenant IDOR on GET /{run_id} -> 403
    idor_resp = call_asgi(asgi_app, "GET", f"{ENDPOINT_PATH}/{run_id}", headers=headers_b)
    assert idor_resp.status_code == 403

    # Non-existent run_id -> 404
    missing_resp = call_asgi(asgi_app, "GET", f"{ENDPOINT_PATH}/bench_nonexistent", headers=headers_a)
    assert missing_resp.status_code == 404

    # Owner retrieve & list -> 200
    owner_get = call_asgi(asgi_app, "GET", f"{ENDPOINT_PATH}/{run_id}", headers=headers_a)
    assert owner_get.status_code == 200
    assert owner_get.json()["run_id"] == run_id

    list_resp = call_asgi(asgi_app, "GET", ENDPOINT_PATH, headers=headers_a)
    assert list_resp.status_code == 200
    assert len(list_resp.json()) == 1

    # Cache fetch + hit + invalidate
    fetch_payload = {"tenant_id": "tenant-a", "cache_key": "doc-42", "payload": {"page": 1}}
    miss_resp = call_asgi(asgi_app, "POST", f"{ENDPOINT_PATH}/cache/fetch", json_body=fetch_payload, headers=headers_a)
    assert miss_resp.status_code == 200
    assert miss_resp.json()["status"] == CacheStatus.MISS

    hit_resp = call_asgi(asgi_app, "POST", f"{ENDPOINT_PATH}/cache/fetch", json_body=fetch_payload, headers=headers_a)
    assert hit_resp.status_code == 200
    assert hit_resp.json()["status"] == CacheStatus.HIT

    inv_resp = call_asgi(
        asgi_app,
        "POST",
        f"{ENDPOINT_PATH}/cache/invalidate",
        json_body={"tenant_id": "tenant-a", "cache_key": "doc-42"},
        headers=headers_a,
    )
    assert inv_resp.status_code == 200
    assert inv_resp.json()["evicted_count"] == 1

    # Audit verify -> 200 valid=True
    audit_resp = call_asgi(asgi_app, "GET", f"{ENDPOINT_PATH}/audit/verify", headers=headers_a)
    assert audit_resp.status_code == 200
    assert audit_resp.json()["valid"] is True

    # Metrics snapshot -> 200 & tenant-scoped cache sizes
    metrics_resp = call_asgi(asgi_app, "GET", f"{ENDPOINT_PATH}/metrics", headers=headers_a)
    assert metrics_resp.status_code == 200
    metrics_data = metrics_resp.json()
    assert metrics_data["feature_id"] == FEATURE_ID
    assert metrics_data["benchmark_runs_total"] == 1
    assert set(metrics_data["tenant_cache_sizes"].keys()) == {"tenant-a"}

    # SSE stream -> text/event-stream with CloudEvents 1.0
    sse_resp = call_asgi(asgi_app, "GET", f"{ENDPOINT_PATH}/stream", headers=headers_a)
    assert sse_resp.status_code == 200
    assert "text/event-stream" in sse_resp.headers["content-type"]
    assert "event: benchmark_run" in sse_resp.text
    assert "event: metrics_snapshot" in sse_resp.text
    assert CLOUDEVENT_TYPE in sse_resp.text


def test_sse_renderer_and_resource_not_found(
    service: EdgeCachingStreamingLatencyOptimizationService,
    authenticator: HmacTokenAuthenticator,
    tenant_a_token: str,
) -> None:
    renderer = ServerSentEventRenderer()
    assert renderer.media_type == "text/event-stream"
    assert renderer.render("event: ping\n\n") == b"event: ping\n\n"
    assert renderer.render(b"raw-bytes") == b"raw-bytes"
    assert json.loads(renderer.render({"ok": True}).decode("utf-8")) == {"ok": True}

    principal_a = authenticator.verify_token(tenant_a_token)
    with pytest.raises(ResourceNotFoundError):
        service.get_benchmark_run(principal=principal_a, run_id="missing_id")


def test_drf_viewset_and_spectacular_schema(
    service: EdgeCachingStreamingLatencyOptimizationService,
    tenant_a_token: str,
    tenant_b_token: str,
) -> None:
    try:
        django = importlib.import_module("django")
        django_conf = importlib.import_module("django.conf")
    except ImportError:
        pytest.skip("Django/DRF not installed in this environment")

    if not django_conf.settings.configured:
        django_conf.settings.configure(
            SECRET_KEY="r07-f21-test-secret",
            DEBUG=True,
            ALLOWED_HOSTS=["*"],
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
            DATABASES={"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}},
        )
        django.setup()

    drf_test = importlib.import_module("rest_framework.test")
    api_mod = importlib.import_module("..api", package=__package__)
    urls_mod = importlib.import_module("..urls", package=__package__)
    importlib.reload(api_mod)
    importlib.reload(urls_mod)

    assert api_mod.DRF_AVAILABLE is True
    assert api_mod.EdgeCachingStreamingLatencyOptimizationViewSet is not None
    patterns = urls_mod.get_urlpatterns()
    assert len(patterns) > 0

    api_mod.set_default_service(service)
    try:
        factory = drf_test.APIRequestFactory()
        view_cls = api_mod.EdgeCachingStreamingLatencyOptimizationViewSet
        auth_a = {"HTTP_AUTHORIZATION": f"Bearer {tenant_a_token}"}
        auth_b = {"HTTP_AUTHORIZATION": f"Bearer {tenant_b_token}"}

        create_view = view_cls.as_view({"post": "create", "get": "list"})
        req_create = factory.post(
            ENDPOINT_PATH,
            data={
                "tenant_id": "tenant-a",
                "workload_name": "drf-bench",
                "baseline_latencies_ms": [200.0, 250.0, 300.0],
                "optimized_latencies_ms": [50.0, 60.0, 75.0],
            },
            format="json",
            **auth_a,
        )
        res_create = create_view(req_create)
        assert res_create.status_code == 201
        run_id = res_create.data["run_id"]

        # Retrieve cross-tenant IDOR -> 403
        detail_view = view_cls.as_view({"get": "retrieve"})
        req_idor = factory.get(f"{ENDPOINT_PATH}/{run_id}", **auth_b)
        res_idor = detail_view(req_idor, run_id=run_id)
        assert res_idor.status_code == 403

        # Metrics & SSE stream via DRF ViewSet
        metrics_view = view_cls.as_view({"get": "metrics"})
        res_metrics = metrics_view(factory.get(f"{ENDPOINT_PATH}/metrics", **auth_a))
        assert res_metrics.status_code == 200

        stream_view = view_cls.as_view({"get": "stream"})
        res_stream = stream_view(factory.get(f"{ENDPOINT_PATH}/stream", **auth_a))
        assert res_stream.status_code == 200
        assert "event: benchmark_run" in str(res_stream.data)

        # Verify drf-spectacular OpenAPI schema generation when installed
        try:
            spectacular_gen = importlib.import_module("drf_spectacular.generators")
        except ImportError:
            return
        generator = spectacular_gen.SchemaGenerator(patterns=patterns)
        schema = generator.get_schema(request=None, public=True)
        assert schema is not None
        assert any(ENDPOINT_PATH in path_key for path_key in schema.get("paths", {}))
    finally:
        api_mod.set_default_service(None)
