from __future__ import annotations

import json
import time
import asyncio
import importlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest

from core.ai.ai_session_replay_frustration_summary_adapter import (
    AISessionReplayFrustrationAdapter,
    CircuitBreaker,
    CircuitState,
    SQLiteFallbackStateStore,
)
from core.ai.ai_session_replay_frustration_summary_schema import (
    BASE_ROUTE_PATH,
    DOMAIN_EVENT_TYPE,
    ENTITY_TABLE_NAME,
    FLAGS_CONTRACT_ID,
    FROZEN_QUARTER,
    OTEL_BUFFER_MAXLEN,
    OTEL_CONTRACT_ID,
    OWNER_ID,
    CyclicDAGError,
    DAGRuleNode,
    FrustrationSeverity,
    FrustrationSignals,
    FrustrationSummaryRequest,
    FrustrationValidationError,
    IdempotencyConflictError,
    ProviderUnavailableError,
    RecordNotFoundError,
    RuleOperator,
    SignalType,
    SignatureAlgorithm,
    SummaryStatus,
)
from core.ai.ai_session_replay_frustration_summary_service import (
    ED25519_AVAILABLE,
    AISessionReplayFrustrationService,
    BoundedOTelSpanBuffer,
    DAGRuleEvaluator,
    LocalFeatureFlagEvaluator,
    TenantScopedLRUCache,
)
from core.ai.api import DRF_AVAILABLE, SPECTACULAR_AVAILABLE, ASGIApp, create_standalone_asgi_app
from core.ai.auth import LocalRBACPolicy, Permission, TenantAuthorizationError, extract_bearer_token
from core.ai.contracts import (
    FROZEN_CONTRACTS,
    export_json_schemas,
    generate_openapi_schema,
    validate_semver_compatibility,
)


async def _call_asgi(
    app: ASGIApp,
    *,
    method: str,
    path: str,
    headers: dict[str, str] | None = None,
    body: bytes = b"",
) -> tuple[int, dict[str, str], bytes]:
    raw_headers: list[tuple[bytes, bytes]] = []
    if headers is not None:
        for key, value in headers.items():
            raw_headers.append((key.lower().encode("latin-1"), value.encode("latin-1")))

    body_sent = False

    async def receive() -> dict[str, Any]:
        nonlocal body_sent
        if not body_sent:
            body_sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.request", "body": b"", "more_body": False}

    status_code = 500
    response_headers: dict[str, str] = {}
    response_chunks: list[bytes] = []

    async def send(message: dict[str, Any]) -> None:
        nonlocal status_code
        msg_type = message.get("type")
        if msg_type == "http.response.start":
            status_code = int(message["status"])
            for k, v in message.get("headers", []):
                response_headers[k.decode("latin-1").lower()] = v.decode("latin-1")
        elif msg_type == "http.response.body":
            chunk = message.get("body", b"")
            if isinstance(chunk, (bytes, bytearray)):
                response_chunks.append(bytes(chunk))

    scope: dict[str, Any] = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "path": path,
        "headers": raw_headers,
    }
    await app(scope, receive, send)
    return status_code, response_headers, b"".join(response_chunks)


def _sample_request(
    *,
    session_id: str = "sess_001",
    rage_clicks: int = 5,
    dead_clicks: int = 4,
    error_spikes: int = 2,
    thrashing_navigation: int = 3,
    form_abandonment: int = 1,
    latency_stalls: int = 2,
    strict_provider: bool = False,
    stream: bool = False,
    rules: list[DAGRuleNode] | None = None,
) -> FrustrationSummaryRequest:
    return FrustrationSummaryRequest(
        session_id=session_id,
        signals=FrustrationSignals(
            rage_clicks=rage_clicks,
            dead_clicks=dead_clicks,
            error_spikes=error_spikes,
            thrashing_navigation=thrashing_navigation,
            form_abandonment=form_abandonment,
            latency_stalls=latency_stalls,
            page_url="/checkout",
        ),
        rules=rules if rules is not None else [],
        strict_provider=strict_provider,
        stream=stream,
    )


def test_fr01_idempotent_create_replay_conflict_and_tenant_isolation(
    service: AISessionReplayFrustrationService,
    rbac_policy: LocalRBACPolicy,
    tenant_a_token: str,
    tenant_b_token: str,
) -> None:
    principal_a = rbac_policy.authenticate(tenant_a_token)
    principal_b = rbac_policy.authenticate(tenant_b_token)
    req = _sample_request(session_id="sess-fr01")

    rec1, code1 = service.execute_summary(
        principal=principal_a,
        tenant_id="tenant-a",
        idempotency_key="idem-001",
        request=req,
    )
    assert code1 == 201
    assert rec1.status is SummaryStatus.COMPLETED
    assert rec1.payload.severity is FrustrationSeverity.CRITICAL

    rec2, code2 = service.execute_summary(
        principal=principal_a,
        tenant_id="tenant-a",
        idempotency_key="idem-001",
        request=req,
    )
    assert code2 == 200
    assert rec2.id == rec1.id
    assert rec2.audit_checksum == rec1.audit_checksum

    modified_req = _sample_request(session_id="sess-fr01", rage_clicks=99)
    with pytest.raises(IdempotencyConflictError) as exc_info:
        service.execute_summary(
            principal=principal_a,
            tenant_id="tenant-a",
            idempotency_key="idem-001",
            request=modified_req,
        )
    assert exc_info.value.status_code == 409
    assert exc_info.value.code == "OWN14_IDEMPOTENCY_CONFLICT"

    rec_b, code_b = service.execute_summary(
        principal=principal_b,
        tenant_id="tenant-b",
        idempotency_key="idem-001",
        request=modified_req,
    )
    assert code_b == 201
    assert rec_b.id != rec1.id
    assert rec_b.tenant_id == "tenant-b"

    with pytest.raises(FrustrationValidationError):
        service.execute_summary(
            principal=principal_a,
            tenant_id="tenant-a",
            idempotency_key="   ",
            request=req,
        )


def test_dag_topological_evaluation_and_cycle_rejection() -> None:
    evaluator = DAGRuleEvaluator()
    rules = [
        DAGRuleNode(
            rule_id="child_abandon",
            signal=SignalType.FORM_ABANDONMENT,
            operator=RuleOperator.EQ,
            threshold=1.0,
            weight=0.4,
            depends_on=["root_rage"],
        ),
        DAGRuleNode(
            rule_id="root_rage",
            signal=SignalType.RAGE_CLICKS,
            operator=RuleOperator.GT,
            threshold=2.0,
            weight=0.35,
            depends_on=[],
        ),
        DAGRuleNode(
            rule_id="low_latency_guard",
            signal=SignalType.LATENCY_STALLS,
            operator=RuleOperator.LTE,
            threshold=1.0,
            weight=0.1,
            depends_on=[],
        ),
        DAGRuleNode(
            rule_id="strict_lt_rule",
            signal=SignalType.DEAD_CLICKS,
            operator=RuleOperator.LT,
            threshold=2.0,
            weight=0.05,
            depends_on=[],
        ),
    ]
    signals = FrustrationSignals(
        rage_clicks=4,
        dead_clicks=1,
        form_abandonment=1,
        latency_stalls=1,
    )
    score, severity, matched, topo, traces, summary = evaluator.evaluate(
        session_id="sess-dag",
        signals=signals,
        rules=rules,
    )
    assert topo.index("root_rage") < topo.index("child_abandon")
    assert set(matched) == {
        "root_rage",
        "child_abandon",
        "low_latency_guard",
        "strict_lt_rule",
    }
    assert score == pytest.approx(0.9, abs=1e-4)
    assert severity is FrustrationSeverity.CRITICAL
    assert len(traces) == 4
    assert "sess-dag" in summary

    cyclic_rules = [
        DAGRuleNode(
            rule_id="a",
            signal=SignalType.RAGE_CLICKS,
            threshold=1.0,
            weight=0.5,
            depends_on=["b"],
        ),
        DAGRuleNode(
            rule_id="b",
            signal=SignalType.DEAD_CLICKS,
            threshold=1.0,
            weight=0.5,
            depends_on=["a"],
        ),
    ]
    with pytest.raises(CyclicDAGError) as cycle_exc:
        evaluator.topological_sort(cyclic_rules)
    assert cycle_exc.value.status_code == 422
    assert cycle_exc.value.code == "OWN14_CYCLIC_DAG"

    self_loop = [
        DAGRuleNode(
            rule_id="loop",
            signal=SignalType.RAGE_CLICKS,
            threshold=1.0,
            weight=0.5,
            depends_on=["loop"],
        )
    ]
    with pytest.raises(CyclicDAGError):
        evaluator.topological_sort(self_loop)

    duplicate = [
        DAGRuleNode(rule_id="dup", signal=SignalType.RAGE_CLICKS, threshold=1.0, weight=0.2),
        DAGRuleNode(rule_id="dup", signal=SignalType.DEAD_CLICKS, threshold=1.0, weight=0.2),
    ]
    with pytest.raises(FrustrationValidationError):
        evaluator.topological_sort(duplicate)

    missing_dep = [
        DAGRuleNode(
            rule_id="orphan",
            signal=SignalType.RAGE_CLICKS,
            threshold=1.0,
            weight=0.2,
            depends_on=["ghost"],
        )
    ]
    with pytest.raises(FrustrationValidationError):
        evaluator.topological_sort(missing_dep)


def test_cryptographic_digest_ed25519_hmac_and_tamper_detection(
    service: AISessionReplayFrustrationService,
    rbac_policy: LocalRBACPolicy,
    tenant_a_token: str,
) -> None:
    principal = rbac_policy.authenticate(tenant_a_token)
    req = _sample_request(session_id="sess-crypto")

    record, status = service.execute_summary(
        principal=principal,
        tenant_id="tenant-a",
        idempotency_key="idem-crypto-1",
        request=req,
    )
    assert status == 201
    expected_algo = SignatureAlgorithm.ED25519 if ED25519_AVAILABLE else SignatureAlgorithm.HMAC_SHA256
    assert record.payload.crypto_proof.algorithm is expected_algo
    assert len(record.payload.transitions) == 3
    assert [t.to_status for t in record.payload.transitions] == [
        SummaryStatus.PENDING,
        SummaryStatus.VERIFYING,
        SummaryStatus.COMPLETED,
    ]
    assert service.verify_record_integrity(
        principal=principal,
        tenant_id="tenant-a",
        record_id=record.id,
    )

    service.flag_evaluator.set_override(
        "r07_f05_enable_ed25519_verification",
        False,
        tenant_id="tenant-a",
    )
    hmac_rec, hmac_status = service.execute_summary(
        principal=principal,
        tenant_id="tenant-a",
        idempotency_key="idem-crypto-hmac",
        request=_sample_request(session_id="sess-hmac"),
    )
    assert hmac_status == 201
    assert hmac_rec.payload.crypto_proof.algorithm is SignatureAlgorithm.HMAC_SHA256
    assert service.verify_record_integrity(
        principal=principal,
        tenant_id="tenant-a",
        record_id=hmac_rec.id,
    )

    tampered_payload = record.payload.model_dump(mode="json")
    tampered_payload["frustration_score"] = 0.01
    rows = service.adapter.store.tamper_payload_for_testing_only(
        "tenant-a",
        record.id,
        json.dumps(tampered_payload),
    )
    assert rows == 1
    assert (
        service.verify_record_integrity(
            principal=principal,
            tenant_id="tenant-a",
            record_id=record.id,
        )
        is False
    )


def test_cached_and_cold_verification_sla_benchmark(
    service: AISessionReplayFrustrationService,
    rbac_policy: LocalRBACPolicy,
    tenant_a_token: str,
) -> None:
    principal = rbac_policy.authenticate(tenant_a_token)
    record, _ = service.execute_summary(
        principal=principal,
        tenant_id="tenant-a",
        idempotency_key="idem-sla",
        request=_sample_request(session_id="sess-sla"),
    )

    cached_latencies_ms: list[float] = []
    for _ in range(50):
        t0 = time.perf_counter()
        resp = service.check_cached(
            principal=principal,
            tenant_id="tenant-a",
            record_id=record.id,
        )
        cached_latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        assert resp.valid is True
        assert resp.cache_hit is True

    cached_latencies_ms.sort()
    cached_p99 = cached_latencies_ms[int(0.99 * len(cached_latencies_ms)) - 1]
    assert cached_p99 < 12.0

    cold_latencies_ms: list[float] = []
    for _ in range(30):
        service.verification_cache.invalidate("tenant-a", record.id)
        t0 = time.perf_counter()
        resp = service.check_cached(
            principal=principal,
            tenant_id="tenant-a",
            record_id=record.id,
        )
        cold_latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        assert resp.valid is True
        assert resp.cache_hit is False

    cold_latencies_ms.sort()
    cold_p99 = cold_latencies_ms[int(0.99 * len(cold_latencies_ms)) - 1]
    assert cold_p99 < 45.0

    small_cache = TenantScopedLRUCache(max_entries=2)
    small_cache.put("t1", "r1", audit_checksum="a" * 64, valid=True, algorithm=SignatureAlgorithm.HMAC_SHA256)
    small_cache.put("t1", "r2", audit_checksum="b" * 64, valid=True, algorithm=SignatureAlgorithm.HMAC_SHA256)
    small_cache.put("t1", "r3", audit_checksum="c" * 64, valid=True, algorithm=SignatureAlgorithm.HMAC_SHA256)
    assert small_cache.size == 2
    assert small_cache.get("t1", "r1") is None


def test_circuit_breaker_fallback_and_strict_503(
    tmp_path: Path,
    rbac_policy: LocalRBACPolicy,
    tenant_a_token: str,
) -> None:
    now = [100.0]

    def fake_clock() -> float:
        return now[0]

    cb = CircuitBreaker(
        failure_threshold=5,
        recovery_timeout_seconds=30.0,
        clock=fake_clock,
    )
    for _ in range(5):
        assert cb.allow_request() is True
        cb.record_failure()
    assert cb.state is CircuitState.OPEN
    assert cb.allow_request() is False

    now[0] += 31.0
    assert cb.state is CircuitState.HALF_OPEN
    assert cb.allow_request() is True
    assert cb.allow_request() is False
    cb.record_success()
    assert cb.state is CircuitState.CLOSED

    def failing_provider(_req: FrustrationSummaryRequest, _tenant: str) -> dict[str, Any]:
        raise RuntimeError("upstream_timeout")

    store = SQLiteFallbackStateStore(db_path=tmp_path / "fallback.sqlite3")
    adapter = AISessionReplayFrustrationAdapter(
        store=store,
        circuit_breaker=CircuitBreaker(failure_threshold=2, recovery_timeout_seconds=30.0),
        provider=failing_provider,
        max_retries=3,
        base_backoff_ms=1.0,
        sleeper=lambda _s: None,
    )
    svc = AISessionReplayFrustrationService(adapter=adapter, rbac_policy=rbac_policy)
    principal = rbac_policy.authenticate(tenant_a_token)

    t0 = time.perf_counter()
    degraded_rec, code = svc.execute_summary(
        principal=principal,
        tenant_id="tenant-a",
        idempotency_key="idem-fallback-1",
        request=_sample_request(session_id="sess-fallback", strict_provider=False),
    )
    fallback_ms = (time.perf_counter() - t0) * 1000.0
    assert fallback_ms < 500.0
    assert code == 201
    assert degraded_rec.status is SummaryStatus.DEGRADED_COMPLETED
    assert degraded_rec.payload.degraded is True
    assert degraded_rec.payload.fallback_reason is not None

    with pytest.raises(ProviderUnavailableError) as err_503:
        svc.execute_summary(
            principal=principal,
            tenant_id="tenant-a",
            idempotency_key="idem-strict-503",
            request=_sample_request(session_id="sess-strict", strict_provider=True),
        )
    assert err_503.value.status_code == 503
    assert err_503.value.code == "OWN14_PROVIDER_UNAVAILABLE"

    health = svc.healthz(force_probe=True)
    assert health.circuit_state == CircuitState.OPEN.value
    assert health.status == "degraded"
    assert health.fallback_store_ok is True
    store.close()


def test_ses3_otel_bounded_buffer_and_local_feature_flags() -> None:
    buffer = BoundedOTelSpanBuffer(maxlen=OTEL_BUFFER_MAXLEN)
    assert buffer.contract_id == OTEL_CONTRACT_ID
    for i in range(1250):
        buffer.record_span(f"op_{i}", tenant_id="tenant-a", duration_ms=0.5)
    assert len(buffer) == OTEL_BUFFER_MAXLEN
    snap = buffer.snapshot()
    assert snap[0]["name"] == "op_250"
    assert snap[-1]["name"] == "op_1249"
    buffer.clear()
    assert len(buffer) == 0

    flags = LocalFeatureFlagEvaluator()
    assert flags.contract_id == FLAGS_CONTRACT_ID
    listed = flags.list_flags()
    assert len(listed) == 4
    assert all(val is True for val in listed.values())
    flags.set_override("r07_f05_enable_sse_streaming", False, tenant_id="tenant-a")
    assert flags.evaluate("r07_f05_enable_sse_streaming", tenant_id="tenant-a") is False
    assert flags.evaluate("r07_f05_enable_sse_streaming", tenant_id="tenant-b") is True


def test_auth_rbac_and_extract_bearer_token(
    rbac_policy: LocalRBACPolicy,
    tenant_a_token: str,
    tenant_a_readonly_token: str,
) -> None:
    assert extract_bearer_token(None) is None
    assert extract_bearer_token("Basic abc") is None
    assert extract_bearer_token("Bearer   ") is None
    assert extract_bearer_token("bearer my-token") == "my-token"

    with pytest.raises(TenantAuthorizationError) as exc_401:
        rbac_policy.authenticate("unknown-token")
    assert exc_401.value.status_code == 401

    readonly_principal = rbac_policy.authenticate(tenant_a_readonly_token)
    with pytest.raises(TenantAuthorizationError) as exc_write:
        rbac_policy.authorize(
            readonly_principal,
            tenant_id="tenant-a",
            required_permission=Permission.WRITE,
        )
    assert exc_write.value.status_code == 403

    rw_principal = rbac_policy.authenticate(tenant_a_token)
    with pytest.raises(TenantAuthorizationError) as exc_idor:
        rbac_policy.authorize(
            rw_principal,
            tenant_id="tenant-b",
            required_permission=Permission.READ,
        )
    assert exc_idor.value.status_code == 403


def test_asgi_endpoints_status_codes_and_sse(
    asgi_app: ASGIApp,
    tenant_a_token: str,
    tenant_a_readonly_token: str,
    tenant_b_token: str,
) -> None:
    payload_bytes = json.dumps(
        {
            "session_id": "sess-asgi-1",
            "signals": {
                "rage_clicks": 5,
                "dead_clicks": 4,
                "error_spikes": 2,
                "page_url": "/billing",
            },
        }
    ).encode("utf-8")

    # 401 unauthenticated
    status_401, _, _ = asyncio.run(_call_asgi(asgi_app, method="POST", path=BASE_ROUTE_PATH, body=payload_bytes))
    assert status_401 == 401

    # 403 missing write permission
    status_ro, _, _ = asyncio.run(
        _call_asgi(
            asgi_app,
            method="POST",
            path=BASE_ROUTE_PATH,
            headers={
                "Authorization": f"Bearer {tenant_a_readonly_token}",
                "Idempotency-Key": "idem-ro",
            },
            body=payload_bytes,
        )
    )
    assert status_ro == 403

    # 403 cross-tenant IDOR
    status_idor, _, _ = asyncio.run(
        _call_asgi(
            asgi_app,
            method="POST",
            path=BASE_ROUTE_PATH,
            headers={
                "Authorization": f"Bearer {tenant_a_token}",
                "X-Tenant-Id": "tenant-b",
                "Idempotency-Key": "idem-idor",
            },
            body=payload_bytes,
        )
    )
    assert status_idor == 403

    # 201 create
    status_201, _, body_201 = asyncio.run(
        _call_asgi(
            asgi_app,
            method="POST",
            path=BASE_ROUTE_PATH,
            headers={
                "Authorization": f"Bearer {tenant_a_token}",
                "Idempotency-Key": "idem-asgi-1",
            },
            body=payload_bytes,
        )
    )
    assert status_201 == 201
    created = json.loads(body_201.decode("utf-8"))
    record_id = created["id"]

    # 200 idempotent replay
    status_200, _, body_200 = asyncio.run(
        _call_asgi(
            asgi_app,
            method="POST",
            path=BASE_ROUTE_PATH,
            headers={
                "Authorization": f"Bearer {tenant_a_token}",
                "Idempotency-Key": "idem-asgi-1",
            },
            body=payload_bytes,
        )
    )
    assert status_200 == 200
    assert json.loads(body_200.decode("utf-8"))["id"] == record_id

    # 409 conflict
    status_409, _, _ = asyncio.run(
        _call_asgi(
            asgi_app,
            method="POST",
            path=BASE_ROUTE_PATH,
            headers={
                "Authorization": f"Bearer {tenant_a_token}",
                "Idempotency-Key": "idem-asgi-1",
            },
            body=json.dumps({"session_id": "different", "signals": {"rage_clicks": 1}}).encode("utf-8"),
        )
    )
    assert status_409 == 409

    # 422 invalid schema / cyclic DAG
    status_422, _, _ = asyncio.run(
        _call_asgi(
            asgi_app,
            method="POST",
            path=BASE_ROUTE_PATH,
            headers={
                "Authorization": f"Bearer {tenant_a_token}",
                "Idempotency-Key": "idem-422",
            },
            body=json.dumps({"unknown_field": True}).encode("utf-8"),
        )
    )
    assert status_422 == 422

    # POST /check
    status_check, _, body_check = asyncio.run(
        _call_asgi(
            asgi_app,
            method="POST",
            path=f"{BASE_ROUTE_PATH}/check",
            headers={"Authorization": f"Bearer {tenant_a_token}"},
            body=json.dumps({"record_id": record_id}).encode("utf-8"),
        )
    )
    assert status_check == 200
    assert json.loads(body_check.decode("utf-8"))["valid"] is True

    # GET list and detail
    status_list, _, body_list = asyncio.run(
        _call_asgi(
            asgi_app,
            method="GET",
            path=BASE_ROUTE_PATH,
            headers={"Authorization": f"Bearer {tenant_a_token}"},
        )
    )
    assert status_list == 200
    assert len(json.loads(body_list.decode("utf-8"))) == 1

    status_get, _, body_get = asyncio.run(
        _call_asgi(
            asgi_app,
            method="GET",
            path=f"{BASE_ROUTE_PATH}/{record_id}",
            headers={"Authorization": f"Bearer {tenant_a_token}"},
        )
    )
    assert status_get == 200
    assert json.loads(body_get.decode("utf-8"))["id"] == record_id

    # 404 cross-tenant record lookup (tenant B cannot see tenant A's record)
    status_404_other, _, _ = asyncio.run(
        _call_asgi(
            asgi_app,
            method="GET",
            path=f"{BASE_ROUTE_PATH}/{record_id}",
            headers={"Authorization": f"Bearer {tenant_b_token}"},
        )
    )
    assert status_404_other == 404

    # SSE stream
    status_sse, sse_headers, sse_body = asyncio.run(
        _call_asgi(
            asgi_app,
            method="POST",
            path=BASE_ROUTE_PATH,
            headers={
                "Authorization": f"Bearer {tenant_a_token}",
                "Idempotency-Key": "idem-sse-1",
                "Accept": "text/event-stream",
            },
            body=payload_bytes,
        )
    )
    assert status_sse == 200
    assert "text/event-stream" in sse_headers["content-type"]
    sse_text = sse_body.decode("utf-8")
    assert f"event: {DOMAIN_EVENT_TYPE}" in sse_text
    assert sse_text.count("data: ") == 3

    # GET /healthz
    status_hz, _, body_hz = asyncio.run(_call_asgi(asgi_app, method="GET", path=f"{BASE_ROUTE_PATH}/healthz"))
    assert status_hz == 200
    assert json.loads(body_hz.decode("utf-8"))["status"] == "ok"


def test_10_thread_idempotency_concurrency_race(
    service: AISessionReplayFrustrationService,
    rbac_policy: LocalRBACPolicy,
    tenant_a_token: str,
) -> None:
    principal = rbac_policy.authenticate(tenant_a_token)
    req = _sample_request(session_id="sess-concurrent")

    def worker(_idx: int) -> tuple[str, int]:
        rec, code = service.execute_summary(
            principal=principal,
            tenant_id="tenant-a",
            idempotency_key="idem-race-10",
            request=req,
        )
        return rec.id, code

    with ThreadPoolExecutor(max_workers=10) as pool:
        results = list(pool.map(worker, range(10)))

    record_ids = {rid for rid, _ in results}
    codes = [code for _, code in results]
    assert len(record_ids) == 1
    assert codes.count(201) == 1
    assert codes.count(200) == 9


def test_own14_contracts_openapi_json_schema_and_semver() -> None:
    assert OTEL_CONTRACT_ID in FROZEN_CONTRACTS
    assert FLAGS_CONTRACT_ID in FROZEN_CONTRACTS
    assert DOMAIN_EVENT_TYPE in FROZEN_CONTRACTS
    assert FROZEN_CONTRACTS[DOMAIN_EVENT_TYPE]["owner"] == OWNER_ID
    assert FROZEN_CONTRACTS[DOMAIN_EVENT_TYPE]["frozen_quarter"] == FROZEN_QUARTER
    assert FROZEN_CONTRACTS[DOMAIN_EVENT_TYPE]["entity_table"] == ENTITY_TABLE_NAME

    schemas = export_json_schemas()
    assert "FrustrationSummaryRequest" in schemas
    assert "FrustrationSummaryRecord" in schemas
    assert "CheckVerificationResponse" in schemas

    openapi = generate_openapi_schema()
    assert openapi["openapi"] == "3.1.0"
    assert BASE_ROUTE_PATH in openapi["paths"]
    assert f"{BASE_ROUTE_PATH}/check" in openapi["paths"]
    assert f"{BASE_ROUTE_PATH}/healthz" in openapi["paths"]

    assert validate_semver_compatibility("1.0.0", "1.0.0") is True
    assert validate_semver_compatibility("1.0.0", "1.2.0") is True
    assert validate_semver_compatibility("1.2.0", "1.1.9") is False
    assert validate_semver_compatibility("1.0.0", "2.0.0") is False
    with pytest.raises(ValueError):
        validate_semver_compatibility("1.0", "1.0.0")


@pytest.mark.skipif(not DRF_AVAILABLE, reason="Django REST Framework is not installed")
def test_drf_viewset_sse_renderer_and_spectacular_schema(
    service: AISessionReplayFrustrationService,
    tenant_a_token: str,
) -> None:
    drf_test = importlib.import_module("rest_framework.test")
    api_module = importlib.import_module("core.ai.api")
    urls_module = importlib.import_module("core.ai.urls")

    assert len(urls_module.urlpatterns) == 4

    renderer = api_module.ServerSentEventRenderer()

    class _FakeErrResponse:
        status_code = 403

    err_bytes = renderer.render(
        {"error": {"code": "OWN14_FORBIDDEN"}},
        renderer_context={"response": _FakeErrResponse()},
    )
    assert err_bytes.startswith(b"event: error\ndata: ")

    client = drf_test.APIClient()
    hz_resp = client.get("/healthz/")
    assert hz_resp.status_code == 200
    assert hz_resp.json()["status"] == "ok"

    create_resp = client.post(
        "/",
        data=json.dumps(
            {
                "session_id": "sess-drf-1",
                "signals": {"rage_clicks": 5, "error_spikes": 3},
            }
        ),
        content_type="application/json",
        HTTP_AUTHORIZATION=f"Bearer {tenant_a_token}",
        HTTP_IDEMPOTENCY_KEY="idem-drf-1",
    )
    assert create_resp.status_code == 201
    record_id = create_resp.json()["id"]

    check_resp = client.post(
        "/check/",
        data=json.dumps({"record_id": record_id}),
        content_type="application/json",
        HTTP_AUTHORIZATION=f"Bearer {tenant_a_token}",
    )
    assert check_resp.status_code == 200
    assert check_resp.json()["valid"] is True

    detail_resp = client.get(
        f"/{record_id}/",
        HTTP_AUTHORIZATION=f"Bearer {tenant_a_token}",
    )
    assert detail_resp.status_code == 200
    assert detail_resp.json()["id"] == record_id

    if SPECTACULAR_AVAILABLE:
        generators = importlib.import_module("drf_spectacular.generators")
        generator = generators.SchemaGenerator()
        schema = generator.get_schema(request=None, public=True)
        assert isinstance(schema, dict)
        assert "paths" in schema


def test_get_record_not_found_raises(
    service: AISessionReplayFrustrationService,
    rbac_policy: LocalRBACPolicy,
    tenant_a_token: str,
) -> None:
    principal = rbac_policy.authenticate(tenant_a_token)
    with pytest.raises(RecordNotFoundError):
        service.get_record(principal=principal, tenant_id="tenant-a", record_id="missing-id")
    app = create_standalone_asgi_app(service)
    status_404, _, _ = asyncio.run(_call_asgi(app, method="GET", path="/unknown"))
    assert status_404 == 404
