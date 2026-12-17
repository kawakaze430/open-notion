"""Comprehensive test suite for R07-F15 Automated Contract, Load & Regression CI Suite."""

from __future__ import annotations

import json
import importlib
import importlib.util
from collections.abc import Callable
from typing import Any

import pytest

from ..api import ASGIApp, ServerSentEventRenderer, map_exception_to_http
from ..auth import (
    ForbiddenError,
    LocalRBACPolicy,
    Permission,
    Principal,
    Role,
    TenantIsolationError,
    UnauthenticatedError,
    sign_bearer_token,
    verify_bearer_token,
)
from ..automated_contract_load_regression_ci_suite_adapter import (
    AUDIT_CHAIN_TABLE,
    RemoteCIRunnerAdapter,
    SQLiteFallbackStateStore,
)
from ..automated_contract_load_regression_ci_suite_schema import (
    CISuiteRunRequest,
    ContainerFixtureSpec,
    DriftChangeKind,
    DriftSeverity,
    ExecutionMode,
    FieldSchemaSpec,
    FuzzOutcome,
    IdempotencyConflictError,
    LoadRegressionInput,
    OpenAPISchemaSnapshot,
    OperationSchemaSpec,
    SnapshotNotFoundError,
    SuiteRunStatus,
    ValidationDomainError,
)
from ..automated_contract_load_regression_ci_suite_service import (
    AutomatedContractLoadRegressionCISuiteService,
    HermeticFixtureOrchestrator,
    LoadRegressionGateEvaluator,
    PropertyBasedIDORFuzzer,
    SchemaDriftDetector,
)
from ..contracts import (
    API_ENDPOINT,
    CANONICAL_OWNER,
    CLOUDEVENT_TYPE,
    CONTRACT_NAMESPACE,
    FEATURE_ID,
    SLA_MAX_RUNTIME_SECONDS,
    SQLITE_TABLE,
    AuthPolicyProtocol,
    CIRunnerBackendProtocol,
    StateStoreProtocol,
    get_contract_metadata,
    is_semver_compatible,
    parse_semver,
)


def test_contract_metadata_and_protocols(
    sqlite_store: SQLiteFallbackStateStore,
    rbac_policy: LocalRBACPolicy,
    remote_runner_adapter: RemoteCIRunnerAdapter,
) -> None:
    meta = get_contract_metadata()
    assert meta.feature_id == FEATURE_ID == "R07-F15"
    assert meta.canonical_owner == CANONICAL_OWNER == "R07"
    assert meta.namespace == CONTRACT_NAMESPACE == "internal.core.v1"
    assert meta.endpoint == API_ENDPOINT
    assert meta.cloudevent_type == CLOUDEVENT_TYPE
    assert meta.sqlite_table == SQLITE_TABLE
    assert meta.sla_max_runtime_seconds == SLA_MAX_RUNTIME_SECONDS == 480.0

    assert isinstance(sqlite_store, StateStoreProtocol)
    assert isinstance(rbac_policy, AuthPolicyProtocol)
    assert isinstance(remote_runner_adapter, CIRunnerBackendProtocol)


def test_semver_compatibility_rules() -> None:
    assert str(parse_semver("v1.2.3-rc1")) == "1.2.3"
    assert is_semver_compatible("1.2.0", "1.0.0") is True
    assert is_semver_compatible("1.0.0", "1.2.0") is False
    assert is_semver_compatible("2.0.0", "1.9.9") is False
    assert is_semver_compatible("0.3.5", "0.3.2") is True
    assert is_semver_compatible("0.4.0", "0.3.2") is False

    with pytest.raises(ValueError, match="Invalid semantic version"):
        parse_semver("1.2")


def test_hmac_bearer_auth_and_rbac_enforcement(rbac_policy: LocalRBACPolicy) -> None:
    token = rbac_policy.issue_token(
        subject="alice@alpha.io",
        tenant_id="tenant-alpha",
        roles=[Role.OPERATOR],
        scopes=["ci:run"],
        ttl_seconds=600,
        now=1000,
    )
    principal = rbac_policy.authenticate(f"Bearer {token}", now=1200)
    assert principal.subject == "alice@alpha.io"
    assert principal.tenant_id == "tenant-alpha"
    assert principal.has_permission(Permission.CI_SUITE_EXECUTE) is True
    assert principal.has_permission(Permission.CI_SUITE_ADMIN) is False

    # Valid same-tenant authorization
    rbac_policy.authorize(principal, Permission.CI_SUITE_EXECUTE, "tenant-alpha")

    # Cross-tenant IDOR attempt -> TenantIsolationError (403)
    with pytest.raises(TenantIsolationError):
        rbac_policy.authorize(principal, Permission.CI_SUITE_READ, "tenant-beta")

    # Missing role permission -> ForbiddenError (403)
    viewer_token = rbac_policy.issue_token(
        subject="viewer@alpha.io",
        tenant_id="tenant-alpha",
        roles=[Role.VIEWER],
        now=1000,
    )
    viewer = rbac_policy.authenticate(f"Bearer {viewer_token}", now=1100)
    with pytest.raises(ForbiddenError):
        rbac_policy.authorize(viewer, Permission.CI_SUITE_EXECUTE, "tenant-alpha")

    # Expired token -> UnauthenticatedError (401)
    with pytest.raises(UnauthenticatedError, match="expired"):
        rbac_policy.authenticate(f"Bearer {token}", now=2000)

    # Tampered signature -> UnauthenticatedError (401)
    tampered = f"{token[:-2]}xx"
    with pytest.raises(UnauthenticatedError, match="signature"):
        verify_bearer_token(tampered, "r07-f15-test-hmac-secret-key-2026", now=1200)

    # Missing or non-Bearer header -> UnauthenticatedError (401)
    with pytest.raises(UnauthenticatedError):
        rbac_policy.authenticate(None)
    with pytest.raises(UnauthenticatedError):
        rbac_policy.authenticate("Basic dXNlcjpwYXNz")

    # Direct sign_bearer_token empty secret guard
    with pytest.raises(ValueError, match="Signing secret"):
        sign_bearer_token(
            Principal(subject="u", tenant_id="t", roles=(Role.VIEWER,)),
            "",
        )


def test_hermetic_fixture_orchestrator_determinism() -> None:
    orchestrator = HermeticFixtureOrchestrator()
    plan_a = orchestrator.build_plan(fixtures=[], seed=99, pipeline_ref="refs/heads/main")
    plan_b = orchestrator.build_plan(fixtures=[], seed=99, pipeline_ref="refs/heads/main")

    assert len(plan_a.fixtures) == 3
    assert plan_a.plan_id == plan_b.plan_id
    assert plan_a.network_name == plan_b.network_name
    assert plan_a.deterministic_hash == plan_b.deterministic_hash
    assert plan_a.estimated_boot_seconds > 0.0

    custom_plan = orchestrator.build_plan(
        fixtures=[
            ContainerFixtureSpec(
                name="clickhouse-hermetic",
                image="clickhouse/clickhouse-server:24.8",
                ports=[8123],
                memory_mb=1024,
            )
        ],
        seed=7,
        pipeline_ref="refs/pull/12/merge",
    )
    assert len(custom_plan.fixtures) == 1
    assert custom_plan.fixtures[0].name == "clickhouse-hermetic"


def test_schema_drift_detector_breaking_and_non_breaking(
    baseline_schema: OpenAPISchemaSnapshot,
    compatible_candidate_schema: OpenAPISchemaSnapshot,
) -> None:
    detector = SchemaDriftDetector()

    # Non-breaking evolution passes
    ok_report = detector.detect(baseline=baseline_schema, candidate=compatible_candidate_schema)
    assert ok_report.passed is True
    assert ok_report.semver_compatible is True
    assert ok_report.breaking_count == 0
    assert ok_report.non_breaking_count >= 3
    kinds = {f.change_kind for f in ok_report.findings}
    assert DriftChangeKind.FIELD_ADDED_OPTIONAL in kinds
    assert DriftChangeKind.TYPE_WIDENED in kinds

    # Breaking changes: field removal, type narrowing, required-field addition, method removal
    breaking_candidate = OpenAPISchemaSnapshot(
        version="1.2.0",
        endpoints={
            "/api/v2/open_notion/pages": {
                "GET": OperationSchemaSpec(
                    request_fields={
                        "limit": FieldSchemaSpec(type="integer", required=True),
                        "tenant_filter": FieldSchemaSpec(type="string", required=True),
                    },
                    response_fields={
                        "id": FieldSchemaSpec(type="integer", required=True),
                        "score": FieldSchemaSpec(type="integer", required=False),
                    },
                ),
            }
        },
    )
    breaking_report = detector.detect(baseline=baseline_schema, candidate=breaking_candidate)
    assert breaking_report.passed is False
    assert breaking_report.breaking_count >= 5
    breaking_kinds = {f.change_kind for f in breaking_report.findings if f.severity == DriftSeverity.BREAKING}
    assert DriftChangeKind.METHOD_REMOVED in breaking_kinds
    assert DriftChangeKind.FIELD_REMOVED in breaking_kinds
    assert DriftChangeKind.TYPE_NARROWED in breaking_kinds
    assert DriftChangeKind.REQUIRED_FIELD_ADDED in breaking_kinds

    # Path removal detection
    empty_candidate = OpenAPISchemaSnapshot(version="2.0.0", endpoints={})
    removed_path_report = detector.detect(baseline=baseline_schema, candidate=empty_candidate)
    assert removed_path_report.passed is False
    assert removed_path_report.semver_compatible is False
    assert any(f.change_kind == DriftChangeKind.PATH_REMOVED for f in removed_path_report.findings)


def test_property_based_idor_fuzzer_blocks_and_detects_leaks(rbac_policy: LocalRBACPolicy) -> None:
    fuzzer = PropertyBasedIDORFuzzer()

    clean_report = fuzzer.generate_and_evaluate(
        actor_tenant_id="tenant-alpha",
        target_tenants=["tenant-alpha", "tenant-beta", "tenant-gamma"],
        seed=123,
        vectors_per_pair=3,
        policy=rbac_policy,
        simulate_leak=False,
    )
    assert clean_report.passed is True
    assert clean_report.total_cases == 6
    assert clean_report.passed_cases == 6
    assert clean_report.leaked_cases == 0
    assert all(c.outcome == FuzzOutcome.BLOCKED_403 for c in clean_report.cases)

    leaked_report = fuzzer.generate_and_evaluate(
        actor_tenant_id="tenant-alpha",
        target_tenants=["tenant-beta"],
        seed=123,
        vectors_per_pair=2,
        policy=rbac_policy,
        simulate_leak=True,
    )
    assert leaked_report.passed is False
    assert leaked_report.leaked_cases == 1
    assert leaked_report.cases[0].outcome == FuzzOutcome.LEAKED_200


def test_load_regression_and_8_minute_sla_gate() -> None:
    evaluator = LoadRegressionGateEvaluator()

    fast_metrics = LoadRegressionInput(
        p50_ms=30.0,
        p95_ms=110.0,
        p99_ms=160.0,
        baseline_p95_ms=100.0,
        error_rate=0.005,
        stage_durations_seconds={"boot": 40.0, "tests": 280.0, "load": 120.0},
    )
    fast_report = evaluator.evaluate(metrics=fast_metrics)
    assert fast_report.passed is True
    assert fast_report.within_sla is True
    assert fast_report.total_pipeline_seconds == 440.0
    assert fast_report.violations == []

    # Exceeds < 8 min (480s) SLA + p95 regression + error rate
    slow_metrics = LoadRegressionInput(
        p50_ms=80.0,
        p95_ms=145.0,
        p99_ms=300.0,
        baseline_p95_ms=100.0,
        error_rate=0.03,
        stage_durations_seconds={"boot": 60.0, "tests": 250.0, "load": 180.0},
    )
    slow_report = evaluator.evaluate(metrics=slow_metrics)
    assert slow_report.passed is False
    assert slow_report.within_sla is False
    assert slow_report.total_pipeline_seconds == 490.0
    assert slow_report.latency_gate_passed is False
    assert len(slow_report.violations) == 3


def test_service_idempotency_replay_conflict_and_audit_tamper_detection(
    ci_service: AutomatedContractLoadRegressionCISuiteService,
    rbac_policy: LocalRBACPolicy,
    valid_run_request: CISuiteRunRequest,
    auth_tokens: dict[str, str],
) -> None:
    alpha_principal = rbac_policy.authenticate(f"Bearer {auth_tokens['alpha_operator']}")
    beta_principal = rbac_policy.authenticate(f"Bearer {auth_tokens['beta_operator']}")

    snapshot, replayed = ci_service.run_suite(
        principal=alpha_principal,
        request=valid_run_request,
        idempotency_key="idem-key-001",
    )
    assert replayed is False
    assert snapshot.status == SuiteRunStatus.PASSED
    assert snapshot.execution_mode == ExecutionMode.REMOTE_CI
    assert snapshot.degraded is False
    assert snapshot.cloudevent.type == CLOUDEVENT_TYPE
    assert snapshot.cloudevent.specversion == "1.0"

    # Exact replay returns identical snapshot with replayed=True
    replayed_snap, is_replay = ci_service.run_suite(
        principal=alpha_principal,
        request=valid_run_request,
        idempotency_key="idem-key-001",
    )
    assert is_replay is True
    assert replayed_snap.record_id == snapshot.record_id

    # Conflicting payload with same idempotency key raises 409 IdempotencyConflictError
    conflicting_req = valid_run_request.model_copy(update={"commit_sha": "ffffffff99999999"})
    with pytest.raises(IdempotencyConflictError):
        ci_service.run_suite(
            principal=alpha_principal,
            request=conflicting_req,
            idempotency_key="idem-key-001",
        )

    # Cross-tenant read & verify blocked with TenantIsolationError (403)
    with pytest.raises(TenantIsolationError):
        ci_service.get_snapshot(principal=beta_principal, record_id=snapshot.record_id)
    with pytest.raises(TenantIsolationError):
        ci_service.verify_audit_chain(principal=beta_principal, record_id=snapshot.record_id)

    # Valid audit verification
    verify_ok = ci_service.verify_audit_chain(principal=alpha_principal, record_id=snapshot.record_id)
    assert verify_ok.valid is True
    assert verify_ok.checked_entries == 1
    assert verify_ok.head_hash == snapshot.audit_head_hash

    # Tamper with stored SQLite audit payload_hash -> verify must detect tampering
    conn = ci_service.store.connection
    conn.execute(
        f"UPDATE {AUDIT_CHAIN_TABLE} SET payload_hash = ? WHERE record_id = ?",
        ("tampered_hash_value", snapshot.record_id),
    )
    conn.commit()
    verify_tampered = ci_service.verify_audit_chain(
        principal=alpha_principal,
        record_id=snapshot.record_id,
    )
    assert verify_tampered.valid is False
    assert verify_tampered.mismatch_seq is not None
    assert "Tampered" in (verify_tampered.reason or "")

    # OTel metrics reflect replay and execution
    metrics = ci_service.get_metrics()
    assert metrics.total_runs == 1
    assert metrics.passed_runs == 1
    assert metrics.idempotency_replays == 1


def test_degraded_fallback_when_remote_ci_unavailable(
    sqlite_store: SQLiteFallbackStateStore,
    rbac_policy: LocalRBACPolicy,
    valid_run_request: CISuiteRunRequest,
    auth_tokens: dict[str, str],
) -> None:
    def _failing_remote(_plan: dict[str, Any]) -> dict[str, Any]:
        raise ConnectionError("remote runner cluster unreachable")

    degraded_service = AutomatedContractLoadRegressionCISuiteService(
        store=sqlite_store,
        policy=rbac_policy,
        runner_adapter=RemoteCIRunnerAdapter(remote_executor=_failing_remote),
    )
    principal = rbac_policy.authenticate(f"Bearer {auth_tokens['alpha_operator']}")
    snapshot, _ = degraded_service.run_suite(principal=principal, request=valid_run_request)

    assert snapshot.degraded is True
    assert snapshot.execution_mode == ExecutionMode.LOCAL_DETERMINISTIC_FALLBACK
    assert snapshot.status == SuiteRunStatus.DEGRADED_PASSED
    assert "remote runner cluster unreachable" in (snapshot.fallback_reason or "")

    health = degraded_service.health_check()
    assert health.status == "degraded"
    assert health.sqlite_ok is True
    assert health.remote_ci_ok is False
    assert health.degraded is True
    assert health.metrics.degraded_runs == 1


def test_standalone_asgi_app_end_to_end(
    asgi_app: ASGIApp,
    asgi_call: Callable[..., tuple[int, dict[str, str], bytes]],
    valid_run_request: CISuiteRunRequest,
    auth_tokens: dict[str, str],
) -> None:
    # 1. Healthz (unauthenticated)
    status_code, _, body = asgi_call(asgi_app, method="GET", path=f"{API_ENDPOINT}/healthz")
    assert status_code == 200
    health_payload = json.loads(body.decode("utf-8"))
    assert health_payload["feature_id"] == FEATURE_ID
    assert health_payload["sqlite_ok"] is True

    # 2. Unauthenticated POST -> 401
    status_code, _, _ = asgi_call(
        asgi_app,
        method="POST",
        path=API_ENDPOINT,
        json_body=valid_run_request.model_dump(mode="json"),
    )
    assert status_code == 401

    # 3. Create snapshot -> 201
    alpha_headers = {
        "Authorization": f"Bearer {auth_tokens['alpha_operator']}",
        "Idempotency-Key": "asgi-idem-1",
    }
    status_code, headers, body = asgi_call(
        asgi_app,
        method="POST",
        path=API_ENDPOINT,
        headers=alpha_headers,
        json_body=valid_run_request.model_dump(mode="json"),
    )
    assert status_code == 201
    assert headers.get("x-idempotency-replayed") == "false"
    created = json.loads(body.decode("utf-8"))
    record_id = created["record_id"]

    # 4. Exact replay -> 200
    status_code, headers, body = asgi_call(
        asgi_app,
        method="POST",
        path=API_ENDPOINT,
        headers=alpha_headers,
        json_body=valid_run_request.model_dump(mode="json"),
    )
    assert status_code == 200
    assert headers.get("x-idempotency-replayed") == "true"
    assert json.loads(body.decode("utf-8"))["record_id"] == record_id

    # 5. Conflicting idempotency payload -> 409
    bad_payload = valid_run_request.model_dump(mode="json")
    bad_payload["pipeline_ref"] = "refs/pull/999/merge"
    status_code, _, _ = asgi_call(
        asgi_app,
        method="POST",
        path=API_ENDPOINT,
        headers=alpha_headers,
        json_body=bad_payload,
    )
    assert status_code == 409

    # 6. List snapshots for tenant-alpha -> 200
    status_code, _, body = asgi_call(
        asgi_app,
        method="GET",
        path=API_ENDPOINT,
        headers={"Authorization": f"Bearer {auth_tokens['alpha_viewer']}"},
    )
    assert status_code == 200
    listed = json.loads(body.decode("utf-8"))
    assert len(listed["results"]) == 1

    # 7. Retrieve snapshot -> 200
    status_code, _, body = asgi_call(
        asgi_app,
        method="GET",
        path=f"{API_ENDPOINT}/{record_id}",
        headers={"Authorization": f"Bearer {auth_tokens['alpha_viewer']}"},
    )
    assert status_code == 200
    assert json.loads(body.decode("utf-8"))["record_id"] == record_id

    # 8. Cross-tenant retrieve -> 403 IDOR protection
    status_code, _, _ = asgi_call(
        asgi_app,
        method="GET",
        path=f"{API_ENDPOINT}/{record_id}",
        headers={"Authorization": f"Bearer {auth_tokens['beta_operator']}"},
    )
    assert status_code == 403

    # 9. SSE stream via Accept: text/event-stream -> 200
    status_code, headers, body = asgi_call(
        asgi_app,
        method="GET",
        path=f"{API_ENDPOINT}/{record_id}",
        headers={
            "Authorization": f"Bearer {auth_tokens['alpha_viewer']}",
            "Accept": "text/event-stream",
        },
    )
    assert status_code == 200
    assert "text/event-stream" in headers.get("content-type", "")
    sse_text = body.decode("utf-8")
    assert "event: ci.stage" in sse_text
    assert "event: ci.cloudevent" in sse_text
    assert "event: ci.complete" in sse_text

    # 10. Verify audit chain -> 200 valid=True
    status_code, _, body = asgi_call(
        asgi_app,
        method="GET",
        path=f"{API_ENDPOINT}/{record_id}/verify",
        headers={"Authorization": f"Bearer {auth_tokens['alpha_viewer']}"},
    )
    assert status_code == 200
    assert json.loads(body.decode("utf-8"))["valid"] is True

    # 11. Invalid JSON -> 400 and unknown snapshot -> 404
    status_code, _, _ = asgi_call(
        asgi_app,
        method="POST",
        path=API_ENDPOINT,
        headers={"Authorization": f"Bearer {auth_tokens['alpha_operator']}"},
        raw_body=b"{invalid json",
    )
    assert status_code == 400

    status_code, _, _ = asgi_call(
        asgi_app,
        method="GET",
        path=f"{API_ENDPOINT}/does-not-exist",
        headers={"Authorization": f"Bearer {auth_tokens['alpha_viewer']}"},
    )
    assert status_code == 404


def test_sse_renderer_and_http_error_mapping() -> None:
    renderer = ServerSentEventRenderer()
    assert renderer.media_type == "text/event-stream"
    assert renderer.render("event: ping\ndata: ok\n\n") == b"event: ping\ndata: ok\n\n"
    assert renderer.render(b"raw") == b"raw"
    assert renderer.render({"ok": True}) == b'data: {"ok": true}\n\n'
    assert renderer.render(None) == b""

    assert map_exception_to_http(ValidationDomainError("bad input"))[0] == 400
    assert map_exception_to_http(SnapshotNotFoundError("missing"))[0] == 404
    assert map_exception_to_http(IdempotencyConflictError("conflict"))[0] == 409
    assert map_exception_to_http(RuntimeError("boom"))[0] == 500


def test_drf_viewset_urls_and_spectacular_schema(
    ci_service: AutomatedContractLoadRegressionCISuiteService,
    valid_run_request: CISuiteRunRequest,
    auth_tokens: dict[str, str],
) -> None:
    if importlib.util.find_spec("django") is None or importlib.util.find_spec("rest_framework") is None:
        pytest.skip("Django / DRF not installed in current environment")

    import django  # noqa: PLC0415
    from django.conf import settings as django_settings  # noqa: PLC0415

    if not django_settings.configured:
        installed = [
            "django.contrib.contenttypes",
            "django.contrib.auth",
            "rest_framework",
        ]
        if importlib.util.find_spec("drf_spectacular") is not None:
            installed.append("drf_spectacular")
        django_settings.configure(
            SECRET_KEY="r07-f15-drf-test-secret",
            DEBUG=True,
            ALLOWED_HOSTS=["*"],
            INSTALLED_APPS=installed,
            DATABASES={"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}},
            REST_FRAMEWORK=(
                {"DEFAULT_SCHEMA_CLASS": "drf_spectacular.openapi.AutoSchema"}
                if importlib.util.find_spec("drf_spectacular") is not None
                else {}
            ),
            USE_TZ=True,
        )
        django.setup()

    api_mod: Any = importlib.import_module("tests.ci_suite.api")
    urls_mod: Any = importlib.import_module("tests.ci_suite.urls")

    if not api_mod.DRF_AVAILABLE:
        api_mod = importlib.reload(api_mod)
    urls_mod = importlib.reload(urls_mod)

    assert api_mod.DRF_AVAILABLE is True
    patterns = urls_mod.get_urlpatterns(ci_service)
    assert len(patterns) == 4

    from rest_framework.test import APIRequestFactory  # noqa: PLC0415

    factory = APIRequestFactory()
    list_create_view = api_mod.AutomatedContractLoadRegressionCISuiteViewSet.as_view(
        {"get": "list", "post": "create"},
        service=ci_service,
    )
    detail_view = api_mod.AutomatedContractLoadRegressionCISuiteViewSet.as_view(
        {"get": "retrieve"},
        service=ci_service,
    )
    verify_view = api_mod.AutomatedContractLoadRegressionCISuiteViewSet.as_view(
        {"get": "verify"},
        service=ci_service,
    )
    healthz_view = api_mod.AutomatedContractLoadRegressionCISuiteViewSet.as_view(
        {"get": "healthz"},
        service=ci_service,
    )

    # POST create
    post_req = factory.post(
        "/",
        data=valid_run_request.model_dump(mode="json"),
        format="json",
        HTTP_AUTHORIZATION=f"Bearer {auth_tokens['alpha_operator']}",
        HTTP_IDEMPOTENCY_KEY="drf-idem-1",
    )
    post_resp = list_create_view(post_req)
    assert post_resp.status_code == 201
    record_id = post_resp.data["record_id"]

    # GET list
    list_req = factory.get(
        "/",
        HTTP_AUTHORIZATION=f"Bearer {auth_tokens['alpha_viewer']}",
    )
    list_resp = list_create_view(list_req)
    assert list_resp.status_code == 200
    assert len(list_resp.data["results"]) == 1

    # GET detail & SSE
    get_req = factory.get(
        f"/{record_id}/",
        HTTP_AUTHORIZATION=f"Bearer {auth_tokens['alpha_viewer']}",
    )
    get_resp = detail_view(get_req, record_id=record_id)
    assert get_resp.status_code == 200

    sse_req = factory.get(
        f"/{record_id}/?stream=1",
        HTTP_AUTHORIZATION=f"Bearer {auth_tokens['alpha_viewer']}",
    )
    sse_resp = detail_view(sse_req, record_id=record_id)
    assert sse_resp.status_code == 200
    assert "text/event-stream" in sse_resp["Content-Type"]

    # GET verify
    verify_req = factory.get(
        f"/{record_id}/verify/",
        HTTP_AUTHORIZATION=f"Bearer {auth_tokens['alpha_viewer']}",
    )
    verify_resp = verify_view(verify_req, record_id=record_id)
    assert verify_resp.status_code == 200
    assert verify_resp.data["valid"] is True

    # GET healthz
    health_req = factory.get("/healthz/")
    health_resp = healthz_view(health_req)
    assert health_resp.status_code == 200

    # Cross-tenant IDOR -> 403
    idor_req = factory.get(
        f"/{record_id}/",
        HTTP_AUTHORIZATION=f"Bearer {auth_tokens['beta_operator']}",
    )
    idor_resp = detail_view(idor_req, record_id=record_id)
    assert idor_resp.status_code == 403

    # drf-spectacular OpenAPI schema generation
    if api_mod.SPECTACULAR_AVAILABLE:
        from drf_spectacular.generators import SchemaGenerator  # noqa: PLC0415

        generator = SchemaGenerator(patterns=patterns)
        schema = generator.get_schema(request=None, public=True)
        assert isinstance(schema, dict)
        assert "paths" in schema
        assert len(schema["paths"]) >= 3
