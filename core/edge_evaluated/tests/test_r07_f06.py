from __future__ import annotations

import json
import time
import asyncio
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest

from core.edge_evaluated.api import (
    DRF_AVAILABLE,
    SPECTACULAR_AVAILABLE,
    EdgeEvaluatedFeatureFlagsViewSet,
    ServerSentEventRenderer,
    create_standalone_asgi_app,
)
from core.edge_evaluated.auth import (
    LocalRBACPolicy,
    Permission,
    Principal,
    TenantAuthorizationError,
    extract_bearer_token,
)
from core.edge_evaluated.contracts import (
    FROZEN_CONTRACTS,
    export_json_schemas,
    generate_openapi_schema,
    validate_semver_compatibility,
)
from core.edge_evaluated.edge_evaluated_feature_flags_adapter import (
    CircuitBreaker,
    EdgeEvaluatedFeatureFlagsAdapter,
    ResilienceConfig,
    SQLiteFallbackStateStore,
)
from core.edge_evaluated.edge_evaluated_feature_flags_schema import (
    BASE_ROUTE_PATH,
    DOMAIN_EVENT_TYPE,
    ENTITY_TABLE_NAME,
    SLA_FALLBACK_MAX_MS,
    SLA_P95_COMPLEX_QUERY_MS,
    CircuitState,
    EdgeFlagQueryRequest,
    EnvironmentScope,
    ExecutionStatus,
    FeatureFlagDefinition,
    IdempotencyConflictError,
    MemoryBudgetExceededError,
    PredicateClause,
    PredicateOperator,
    ProviderUnavailableError,
    RecordNotFoundError,
    ValidationDomainError,
)
from core.edge_evaluated.edge_evaluated_feature_flags_service import (
    BoundedOTelSpanBuffer,
    EdgeEvaluatedFeatureFlagsService,
    LocalFeatureFlagEvaluator,
    compute_sticky_bucket,
    decode_cursor,
)
from core.edge_evaluated.tests.conftest import READONLY_TOKEN, RESTRICTED_TOKEN, TENANT_A_TOKEN, TENANT_B_TOKEN
from core.edge_evaluated.urls import get_urlpatterns


def _asgi_call(
    app: Any,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: dict[str, Any] | bytes | None = None,
    query_string: str = "",
) -> tuple[int, dict[str, str], bytes]:
    raw_body = body if isinstance(body, bytes) else (json.dumps(body).encode("utf-8") if body is not None else b"")
    raw_headers = [(key.lower().encode("latin-1"), val.encode("latin-1")) for key, val in (headers or {}).items()]
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": path,
        "query_string": query_string.encode("latin-1"),
        "headers": raw_headers,
    }
    body_sent = False
    status_holder: list[int] = [500]
    resp_headers: dict[str, str] = {}
    resp_chunks: list[bytes] = []

    async def receive() -> dict[str, Any]:
        nonlocal body_sent
        if not body_sent:
            body_sent = True
            return {"type": "http.request", "body": raw_body, "more_body": False}
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: dict[str, Any]) -> None:
        if message["type"] == "http.response.start":
            status_holder[0] = int(message["status"])
            for k, v in message.get("headers", []):
                resp_headers[bytes(k).decode("latin-1").lower()] = bytes(v).decode("latin-1")
        elif message["type"] == "http.response.body":
            chunk = message.get("body", b"")
            if chunk:
                resp_chunks.append(bytes(chunk))

    asyncio.run(app(scope, receive, send))
    return status_holder[0], resp_headers, b"".join(resp_chunks)


# ---------------------------------------------------------------------------
# FR01: Idempotency create / replay / 409 conflict / cross-tenant isolation
# ---------------------------------------------------------------------------
def test_fr01_idempotency_create_replay_conflict_and_cross_tenant(
    service: EdgeEvaluatedFeatureFlagsService,
    tenant_a_principal: Principal,
    tenant_b_principal: Principal,
) -> None:
    req1 = EdgeFlagQueryRequest(
        query_text="checkout",
        subject_key="subj-001",
        environment=EnvironmentScope.PRODUCTION,
        attributes={"plan": "enterprise", "region": "us"},
        cohorts=["enterprise", "beta_testers"],
    )
    resp1, status1 = service.execute_query(
        tenant_a_principal,
        req1,
        idempotency_key="idem-001",
    )
    assert status1 == 201
    assert resp1.replayed is False
    assert resp1.status == ExecutionStatus.COMPLETED
    assert resp1.event_type == DOMAIN_EVENT_TYPE

    # Identical replay -> 200 with same record_id & audit_checksum
    resp2, status2 = service.execute_query(
        tenant_a_principal,
        req1,
        idempotency_key="idem-001",
    )
    assert status2 == 200
    assert resp2.replayed is True
    assert resp2.record_id == resp1.record_id
    assert resp2.audit_checksum == resp1.audit_checksum

    # Different payload with same tenant + Idempotency-Key -> 409 conflict
    req_conflict = req1.model_copy(update={"subject_key": "subj-different"})
    with pytest.raises(IdempotencyConflictError) as exc_info:
        service.execute_query(
            tenant_a_principal,
            req_conflict,
            idempotency_key="idem-001",
        )
    assert exc_info.value.status_code == 409
    assert exc_info.value.code == "OWN14_IDEMPOTENCY_CONFLICT"

    # Cross-tenant with identical Idempotency-Key is isolated and succeeds (201)
    resp_b, status_b = service.execute_query(
        tenant_b_principal,
        req_conflict,
        idempotency_key="idem-001",
    )
    assert status_b == 201
    assert resp_b.tenant_id == "tenant-b"
    assert resp_b.record_id != resp1.record_id

    # Tenant B cannot read Tenant A's record
    with pytest.raises(RecordNotFoundError):
        service.get_record(tenant_b_principal, resp1.record_id)


# ---------------------------------------------------------------------------
# Cost-based query planner with predicate pushdown ordering
# ---------------------------------------------------------------------------
def test_cost_based_query_planner_predicate_pushdown_ordering(
    service: EdgeEvaluatedFeatureFlagsService,
    tenant_a_principal: Principal,
) -> None:
    req = EdgeFlagQueryRequest(
        query_text="checkout",
        subject_key="subj-plan",
        environment=EnvironmentScope.PRODUCTION,
        attributes={"plan": "enterprise", "region": "us"},
        predicates=[
            PredicateClause(field="enabled", operator=PredicateOperator.NEQ, value=False),
            PredicateClause(field="rollout_percentage", operator=PredicateOperator.GTE, value=50.0),
            PredicateClause(field="plan", operator=PredicateOperator.EQ, value="enterprise"),
        ],
    )
    resp, status = service.execute_query(
        tenant_a_principal,
        req,
        idempotency_key="idem-plan-order",
    )
    assert status == 201
    selectivities = [step.estimated_selectivity for step in resp.plan.steps]
    assert selectivities == sorted(selectivities)
    assert resp.plan.steps[0].field == "tenant_id"
    assert all(step.pushed_down for step in resp.plan.steps)


# ---------------------------------------------------------------------------
# Multi-source Reciprocal Rank Fusion (RRF k=60) determinism & sticky buckets
# ---------------------------------------------------------------------------
def test_rrf_fusion_determinism_and_sticky_bucketing(
    service: EdgeEvaluatedFeatureFlagsService,
    tenant_a_principal: Principal,
) -> None:
    req = EdgeFlagQueryRequest(
        query_text="checkout fast edge",
        subject_key="sticky-user-42",
        environment=EnvironmentScope.PRODUCTION,
        attributes={"plan": "enterprise", "region": "us"},
        cohorts=["enterprise", "beta_testers"],
    )
    resp_a, _ = service.execute_query(tenant_a_principal, req, idempotency_key="idem-rrf-1")
    resp_b, _ = service.execute_query(tenant_a_principal, req, idempotency_key="idem-rrf-2")

    ids_a = [item.flag_id for item in resp_a.results]
    ids_b = [item.flag_id for item in resp_b.results]
    assert ids_a == ids_b
    assert resp_a.results[0].flag_id == "flag_001"
    assert resp_a.results[0].evaluated_variant == "fast_checkout_v2"

    b1 = compute_sticky_bucket("tenant-a", "checkout.fast_edge_eval", "sticky-user-42")
    b2 = compute_sticky_bucket("tenant-a", "checkout.fast_edge_eval", "sticky-user-42")
    assert b1 == b2
    assert 0.0 <= b1 < 100.0


# ---------------------------------------------------------------------------
# R22 Pre-filter bitmap intersection zero-leakage
# ---------------------------------------------------------------------------
def test_r22_bitmap_prefilter_zero_leakage(
    service: EdgeEvaluatedFeatureFlagsService,
    restricted_principal: Principal,
) -> None:
    req = EdgeFlagQueryRequest(
        query_text="checkout secret admin",
        subject_key="subj-r22",
        environment=EnvironmentScope.PRODUCTION,
        cohorts=["enterprise", "beta_testers"],
        allowed_flag_ids=["flag_001", "flag_004"],
    )
    resp, status = service.execute_query(
        restricted_principal,
        req,
        idempotency_key="idem-r22-zero-leak",
    )
    assert status == 201
    returned_ids = {item.flag_id for item in resp.results}
    assert returned_ids == {"flag_001"}
    assert "flag_004" not in returned_ids
    assert resp.plan.prefilter_bitmap_size == 1
    assert resp.plan.candidate_count_after_prefilter == 1


# ---------------------------------------------------------------------------
# Deterministic cursor pagination & memory budget guard
# ---------------------------------------------------------------------------
def test_cursor_pagination_and_memory_budget_guard(
    service: EdgeEvaluatedFeatureFlagsService,
    tenant_a_principal: Principal,
) -> None:
    req_p1 = EdgeFlagQueryRequest(
        query_text="checkout",
        subject_key="subj-page",
        environment=EnvironmentScope.PRODUCTION,
        page_size=2,
    )
    p1, _ = service.execute_query(tenant_a_principal, req_p1, idempotency_key="idem-page-1")
    assert len(p1.results) == 2
    assert p1.next_cursor is not None

    req_p2 = req_p1.model_copy(update={"cursor": p1.next_cursor})
    p2, _ = service.execute_query(tenant_a_principal, req_p2, idempotency_key="idem-page-2")
    assert len(p2.results) == 2
    assert p2.next_cursor is None

    combined = [r.flag_id for r in p1.results] + [r.flag_id for r in p2.results]
    assert len(set(combined)) == 4

    with pytest.raises(ValidationDomainError):
        decode_cursor("!!!not-base64!!!")

    req_tiny_mem = EdgeFlagQueryRequest(
        query_text="checkout",
        subject_key="subj-mem",
        memory_budget_bytes=4096,
    )
    with pytest.raises(MemoryBudgetExceededError) as mem_exc:
        service.execute_query(tenant_a_principal, req_tiny_mem, idempotency_key="idem-mem")
    assert mem_exc.value.status_code == 422


# ---------------------------------------------------------------------------
# FR03: Chained SHA-256 audit checksum & tamper detection
# ---------------------------------------------------------------------------
def test_fr03_sha256_audit_chain_and_tamper_detection(
    service: EdgeEvaluatedFeatureFlagsService,
    tenant_a_principal: Principal,
) -> None:
    req = EdgeFlagQueryRequest(
        query_text="search",
        subject_key="subj-audit",
        environment=EnvironmentScope.PRODUCTION,
    )
    resp, _ = service.execute_query(tenant_a_principal, req, idempotency_key="idem-audit")
    assert len(resp.audit_chain) == 3
    assert [t.to_status for t in resp.audit_chain] == [
        ExecutionStatus.PENDING,
        ExecutionStatus.PLANNING,
        ExecutionStatus.COMPLETED,
    ]
    assert service.verify_record_integrity(tenant_a_principal, resp.record_id) is True

    tampered = resp.model_copy(update={"total_matched": 999})
    service.adapter.fallback_store.execute_raw_update_for_testing_only(
        f"UPDATE {ENTITY_TABLE_NAME} SET payload_json = ? WHERE id = ? AND tenant_id = ?;",
        (tampered.model_dump_json(), resp.record_id, tenant_a_principal.tenant_id),
    )
    assert service.verify_record_integrity(tenant_a_principal, resp.record_id) is False


# ---------------------------------------------------------------------------
# SES-2: CircuitBreaker single-probe HALF_OPEN + <500ms SQLite fallback + 503 strict
# ---------------------------------------------------------------------------
def test_circuit_breaker_half_open_and_sqlite_fallback_and_strict_503(
    tmp_path: Path,
    sample_flags: list[FeatureFlagDefinition],
    tenant_a_principal: Principal,
) -> None:
    fake_now = [100.0]
    breaker = CircuitBreaker(
        failure_threshold=5,
        recovery_timeout_s=30.0,
        health_probe_interval_s=15.0,
        clock=lambda: fake_now[0],
    )
    for _ in range(5):
        assert breaker.allow_request() is True
        breaker.record_failure()
    assert breaker.state == CircuitState.OPEN
    assert breaker.allow_request() is False

    fake_now[0] += 31.0
    assert breaker.state == CircuitState.HALF_OPEN
    assert breaker.allow_request() is True
    assert breaker.allow_request() is False
    breaker.record_success()
    assert breaker.state == CircuitState.CLOSED

    store = SQLiteFallbackStateStore(str(tmp_path / "fallback.sqlite3"))

    def failing_provider(_tenant_id: str) -> list[FeatureFlagDefinition]:
        raise RuntimeError("upstream edge cluster unreachable")

    adapter = EdgeEvaluatedFeatureFlagsAdapter(
        fallback_store=store,
        circuit_breaker=CircuitBreaker(failure_threshold=5, recovery_timeout_s=30.0),
        resilience_config=ResilienceConfig(max_retries=3, base_backoff_s=0.001, max_jitter_s=0.001),
        primary_provider=failing_provider,
        sleeper=lambda _s: None,
    )
    adapter.register_flags("tenant-a", sample_flags)
    svc = EdgeEvaluatedFeatureFlagsService(adapter=adapter)

    t0 = time.perf_counter()
    req_fallback = EdgeFlagQueryRequest(query_text="checkout", subject_key="subj-fb")
    resp_fb, status_fb = svc.execute_query(
        tenant_a_principal,
        req_fallback,
        idempotency_key="idem-fallback",
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert status_fb == 201
    assert resp_fb.degraded is True
    assert resp_fb.status == ExecutionStatus.DEGRADED_COMPLETED
    assert elapsed_ms < SLA_FALLBACK_MAX_MS

    req_strict = EdgeFlagQueryRequest(
        query_text="checkout",
        subject_key="subj-strict",
        strict_provider=True,
    )
    with pytest.raises(ProviderUnavailableError) as exc_info:
        svc.execute_query(tenant_a_principal, req_strict, idempotency_key="idem-strict")
    assert exc_info.value.status_code == 503
    assert exc_info.value.code == "OWN14_PROVIDER_UNAVAILABLE"


# ---------------------------------------------------------------------------
# SES-3: BoundedOTelSpanBuffer(1000) & LocalFeatureFlagEvaluator (4 defaults)
# ---------------------------------------------------------------------------
def test_otel_buffer_1000_cap_and_local_feature_flags() -> None:
    buf = BoundedOTelSpanBuffer(maxlen=1000)
    for i in range(1250):
        buf.record_span(
            name=f"span.{i}",
            start_time_ns=i * 1000,
            end_time_ns=(i * 1000) + 500,
            attributes={"idx": i},
        )
    assert len(buf) == 1000
    snap = buf.snapshot()
    assert snap[0].name == "span.250"
    assert snap[-1].name == "span.1249"

    evaluator = LocalFeatureFlagEvaluator()
    defaults = evaluator.snapshot()
    assert len(defaults) == 4
    assert all(defaults.values())
    evaluator.set_override("r07_f06_rrf_fusion_enabled", False)
    assert evaluator.is_enabled("r07_f06_rrf_fusion_enabled") is False
    evaluator.clear_overrides()
    assert evaluator.is_enabled("r07_f06_rrf_fusion_enabled") is True


# ---------------------------------------------------------------------------
# ASGI endpoints: 201/200/409/422/401/403/404/SSE/healthz
# ---------------------------------------------------------------------------
def test_asgi_endpoints_full_matrix(
    service: EdgeEvaluatedFeatureFlagsService,
    rbac_policy: LocalRBACPolicy,
) -> None:
    app = create_standalone_asgi_app(service, rbac_policy)

    status, _hdrs, body = _asgi_call(app, "GET", f"{BASE_ROUTE_PATH}/healthz")
    assert status == 200
    health_data = json.loads(body)
    assert health_data["status"] == "ok"
    assert health_data["fallback_store_ok"] is True

    status, _, _ = _asgi_call(app, "POST", BASE_ROUTE_PATH, body={"subject_key": "u1"})
    assert status == 401

    status, _, _ = _asgi_call(
        app,
        "POST",
        BASE_ROUTE_PATH,
        headers={
            "Authorization": f"Bearer {READONLY_TOKEN}",
            "Idempotency-Key": "asgi-forbid",
        },
        body={"subject_key": "u1"},
    )
    assert status == 403

    status, _, _ = _asgi_call(
        app,
        "POST",
        BASE_ROUTE_PATH,
        headers={
            "Authorization": f"Bearer {TENANT_A_TOKEN}",
            "Idempotency-Key": "asgi-422",
        },
        body={"subject_key": "u1", "unexpected_field": True},
    )
    assert status == 422

    payload = {"query_text": "checkout", "subject_key": "asgi-user-1"}
    status, _, body = _asgi_call(
        app,
        "POST",
        BASE_ROUTE_PATH,
        headers={
            "Authorization": f"Bearer {TENANT_A_TOKEN}",
            "Idempotency-Key": "asgi-idem-1",
        },
        body=payload,
    )
    assert status == 201
    created = json.loads(body)
    record_id = created["record_id"]

    status, _, body = _asgi_call(
        app,
        "POST",
        BASE_ROUTE_PATH,
        headers={
            "Authorization": f"Bearer {TENANT_A_TOKEN}",
            "Idempotency-Key": "asgi-idem-1",
        },
        body=payload,
    )
    assert status == 200
    assert json.loads(body)["replayed"] is True

    status, _, body = _asgi_call(
        app,
        "POST",
        BASE_ROUTE_PATH,
        headers={
            "Authorization": f"Bearer {TENANT_A_TOKEN}",
            "Idempotency-Key": "asgi-idem-1",
        },
        body={"query_text": "different", "subject_key": "asgi-user-2"},
    )
    assert status == 409
    assert json.loads(body)["error"]["code"] == "OWN14_IDEMPOTENCY_CONFLICT"

    status, _, body = _asgi_call(
        app,
        "GET",
        f"{BASE_ROUTE_PATH}/{record_id}",
        headers={"Authorization": f"Bearer {TENANT_A_TOKEN}"},
    )
    assert status == 200
    assert json.loads(body)["record_id"] == record_id

    status, _, body = _asgi_call(
        app,
        "GET",
        f"{BASE_ROUTE_PATH}/{record_id}/verify",
        headers={"Authorization": f"Bearer {TENANT_A_TOKEN}"},
    )
    assert status == 200
    assert json.loads(body)["valid"] is True

    status, _, _ = _asgi_call(
        app,
        "GET",
        f"{BASE_ROUTE_PATH}/efq_nonexistent",
        headers={"Authorization": f"Bearer {TENANT_A_TOKEN}"},
    )
    assert status == 404

    status, _, _ = _asgi_call(
        app,
        "GET",
        f"{BASE_ROUTE_PATH}/{record_id}",
        headers={"Authorization": f"Bearer {TENANT_B_TOKEN}"},
    )
    assert status == 404

    status, hdrs, sse_body = _asgi_call(
        app,
        "POST",
        BASE_ROUTE_PATH,
        headers={
            "Authorization": f"Bearer {RESTRICTED_TOKEN}",
            "Idempotency-Key": "asgi-sse-1",
            "Accept": "text/event-stream",
        },
        body={"query_text": "checkout", "subject_key": "sse-user"},
    )
    assert status == 200
    assert "text/event-stream" in hdrs["content-type"]
    sse_text = sse_body.decode("utf-8")
    assert "event: progress" in sse_text
    assert "event: completed" in sse_text
    assert DOMAIN_EVENT_TYPE in sse_text


# ---------------------------------------------------------------------------
# P95 < 120ms SLA benchmark & 10-thread concurrency race
# ---------------------------------------------------------------------------
def test_p95_complex_query_sla_and_10_thread_concurrency_race(
    service: EdgeEvaluatedFeatureFlagsService,
    tenant_a_principal: Principal,
) -> None:
    bulk_flags = [
        FeatureFlagDefinition(
            flag_id=f"bench_flag_{i:03d}",
            flag_key=f"service_{i % 7}.feature_{i:03d}",
            tenant_id="tenant-a",
            environment=EnvironmentScope.PRODUCTION,
            enabled=(i % 5 != 0),
            rollout_percentage=float((i * 13) % 101),
            tags=["edge", f"group_{i % 5}", "checkout" if i % 3 == 0 else "search"],
            cohorts=["enterprise", f"cohort_{i % 4}"],
            targeting_rules=[PredicateClause(field="plan", operator=PredicateOperator.EQ, value="enterprise")],
            priority=i * 5,
        )
        for i in range(150)
    ]
    service.register_tenant_flags("tenant-a", bulk_flags)

    latencies_ms: list[float] = []
    for i in range(25):
        req = EdgeFlagQueryRequest(
            query_text="checkout edge",
            subject_key=f"bench-subj-{i}",
            environment=EnvironmentScope.PRODUCTION,
            attributes={"plan": "enterprise"},
            cohorts=["enterprise", "cohort_1"],
            predicates=[
                PredicateClause(field="enabled", operator=PredicateOperator.EQ, value=True),
                PredicateClause(
                    field="rollout_percentage",
                    operator=PredicateOperator.GTE,
                    value=20.0,
                ),
            ],
        )
        t0 = time.perf_counter()
        service.execute_query(
            tenant_a_principal,
            req,
            idempotency_key=f"bench-idem-{i}",
        )
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)

    latencies_ms.sort()
    p95 = latencies_ms[int(len(latencies_ms) * 0.95) - 1]
    assert p95 < SLA_P95_COMPLEX_QUERY_MS

    race_req = EdgeFlagQueryRequest(
        query_text="checkout",
        subject_key="race-subject",
        environment=EnvironmentScope.PRODUCTION,
    )

    def worker(_idx: int) -> tuple[str, int]:
        resp, status = service.execute_query(
            tenant_a_principal,
            race_req,
            idempotency_key="race-idem-shared",
        )
        return resp.record_id, status

    with ThreadPoolExecutor(max_workers=10) as pool:
        outcomes = list(pool.map(worker, range(10)))

    record_ids = {rec_id for rec_id, _ in outcomes}
    statuses = [st for _, st in outcomes]
    assert len(record_ids) == 1
    assert statuses.count(201) == 1
    assert statuses.count(200) == 9


# ---------------------------------------------------------------------------
# OWN-14 Frozen Contracts & Auth helper coverage
# ---------------------------------------------------------------------------
def test_own14_contracts_and_auth_helpers(
    rbac_policy: LocalRBACPolicy,
    tenant_a_principal: Principal,
) -> None:
    assert "contracts.telemetry.otel.v1" in FROZEN_CONTRACTS
    assert "contracts.flags.eval.v1" in FROZEN_CONTRACTS
    assert FROZEN_CONTRACTS["contracts.flags.eval.v1"]["owner"] == "OWN-14"
    assert FROZEN_CONTRACTS["contracts.flags.eval.v1"]["freeze_window"] == "Q1-27"

    openapi = generate_openapi_schema()
    assert openapi["openapi"] == "3.1.0"
    assert BASE_ROUTE_PATH in openapi["paths"]

    schemas = export_json_schemas()
    assert "EdgeFlagQueryRequest" in schemas
    assert "EdgeFlagQueryResponse" in schemas

    assert validate_semver_compatibility("1.0.0", "1.2.3") is True
    assert validate_semver_compatibility("1.2.0", "1.1.9") is False
    assert validate_semver_compatibility("1.0.0", "2.0.0") is False
    with pytest.raises(ValueError):
        validate_semver_compatibility("bad-ver", "1.0.0")

    assert extract_bearer_token("Bearer secret-abc") == "secret-abc"
    with pytest.raises(TenantAuthorizationError):
        extract_bearer_token("Basic abc")
    with pytest.raises(TenantAuthorizationError):
        extract_bearer_token(None)

    rbac_policy.authorize(tenant_a_principal, Permission.FLAGS_QUERY, tenant_id="tenant-a")
    with pytest.raises(TenantAuthorizationError):
        rbac_policy.authorize(tenant_a_principal, Permission.FLAGS_QUERY, tenant_id="tenant-b")

    temp_hash = rbac_policy.register_token("temp-token", tenant_a_principal)
    assert rbac_policy.revoke_token_hash(temp_hash) is True


# ---------------------------------------------------------------------------
# DRF ViewSet, ServerSentEventRenderer, URLs & drf-spectacular (guarded)
# ---------------------------------------------------------------------------
@pytest.mark.skipif(not DRF_AVAILABLE, reason="Django REST Framework not installed")
def test_drf_viewset_sse_renderer_urls_and_spectacular(
    service: EdgeEvaluatedFeatureFlagsService,
    rbac_policy: LocalRBACPolicy,
) -> None:
    from rest_framework.test import APIRequestFactory  # type: ignore[import-untyped]  # noqa: PLC0415

    factory = APIRequestFactory()
    assert EdgeEvaluatedFeatureFlagsViewSet is not None
    assert ServerSentEventRenderer is not None

    renderer = ServerSentEventRenderer()

    class _FakeResp:
        status_code = 422

    err_bytes = renderer.render(
        {"error": {"code": "OWN14_VALIDATION_ERROR"}},
        renderer_context={"response": _FakeResp()},
    )
    assert err_bytes.startswith(b"event: error\n")

    create_view = EdgeEvaluatedFeatureFlagsViewSet.as_view(
        {"post": "create", "get": "list"},
        service=service,
        rbac_policy=rbac_policy,
    )
    req = factory.post(
        BASE_ROUTE_PATH,
        data={"query_text": "checkout", "subject_key": "drf-user"},
        format="json",
        HTTP_AUTHORIZATION=f"Bearer {TENANT_A_TOKEN}",
        HTTP_IDEMPOTENCY_KEY="drf-idem-1",
    )
    resp = create_view(req)
    assert resp.status_code == 201
    record_id = resp.data["record_id"]

    retrieve_view = EdgeEvaluatedFeatureFlagsViewSet.as_view(
        {"get": "retrieve"},
        service=service,
        rbac_policy=rbac_policy,
    )
    get_req = factory.get(
        f"{BASE_ROUTE_PATH}/{record_id}/",
        HTTP_AUTHORIZATION=f"Bearer {TENANT_A_TOKEN}",
    )
    get_resp = retrieve_view(get_req, pk=record_id)
    assert get_resp.status_code == 200
    assert get_resp.data["record_id"] == record_id

    health_view = EdgeEvaluatedFeatureFlagsViewSet.as_view(
        {"get": "healthz"},
        service=service,
        rbac_policy=rbac_policy,
    )
    h_resp = health_view(factory.get(f"{BASE_ROUTE_PATH}/healthz/"))
    assert h_resp.status_code == 200
    assert h_resp.data["status"] == "ok"

    patterns = get_urlpatterns(service=service, rbac_policy=rbac_policy)
    assert len(patterns) == 3

    if SPECTACULAR_AVAILABLE:
        from drf_spectacular.generators import SchemaGenerator  # type: ignore[import-untyped]  # noqa: PLC0415

        generator = SchemaGenerator(patterns=patterns)
        schema = generator.get_schema(request=None, public=True)
        assert isinstance(schema, dict)
        assert "paths" in schema
