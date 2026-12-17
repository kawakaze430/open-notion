"""Comprehensive tests for R07-F11 Telemetry, Error & Usage Metering Hook."""

from __future__ import annotations

import json
import time
import importlib
import importlib.util
from typing import Any

import pytest

from telemetry.otel.api import ServerSentEventRenderer, configure_runtime, map_exception_to_http
from telemetry.otel.auth import (
    AuthenticationError,
    AuthorizationError,
    HMACTokenSigner,
    LocalRBACPolicy,
    Permission,
    Principal,
    TenantIsolationError,
)
from telemetry.otel.contracts import (
    CANONICAL_OWNER,
    CLOUDEVENT_TYPE,
    CONTRACT_ID,
    CONTRACT_METADATA,
    CONTRACT_VERSION,
    CPU_OVERHEAD_BUDGET_PCT,
    ENDPOINT_PATH,
    FEATURE_ID,
    PRIMARY_TABLE,
    OtlpExporterProtocol,
    SemVer,
    TelemetryMeteringServiceProtocol,
    TelemetryStateStoreProtocol,
    is_contract_compatible,
)
from telemetry.otel.r07_telemetry_error_usage_metering_hook_adapter import (
    OtlpTelemetryAdapter,
    SQLiteFallbackStateStore,
)
from telemetry.otel.r07_telemetry_error_usage_metering_hook_schema import (
    AuditIntegrityError,
    BurnRateSeverity,
    ExporterMode,
    ExporterUnavailableError,
    IdempotencyConflictError,
    RecordNotFoundError,
    SamplingDecision,
    SamplingPolicyConfig,
    SpanStatus,
    TelemetryIngestRequest,
    TelemetrySpanInput,
    ValidationDomainError,
    canonical_json,
    sha256_hex,
)
from telemetry.otel.r07_telemetry_error_usage_metering_hook_service import (
    AdaptiveTelemetrySampler,
    TelemetryMeteringService,
)
from telemetry.otel.tests.conftest import ASGICallFn


def _make_span(
    span_id: str,
    trace_id: str = "trace-1",
    operation: str = "notion.block.query",
    status: SpanStatus = SpanStatus.OK,
    latency_ms: float = 45.0,
    tokens_used: int = 120,
    compute_cost_usd: float = 0.002,
    error_type: str | None = None,
) -> TelemetrySpanInput:
    return TelemetrySpanInput(
        span_id=span_id,
        trace_id=trace_id,
        operation=operation,
        status=status,
        latency_ms=latency_ms,
        tokens_used=tokens_used,
        compute_cost_usd=compute_cost_usd,
        error_type=error_type,
    )


class TestContractsAndProtocols:
    """Verify R07-F11 contract metadata, SemVer rules, and protocol conformance."""

    def test_contract_metadata_constants(self) -> None:
        assert CONTRACT_METADATA.feature_id == FEATURE_ID == "R07-F11"
        assert CONTRACT_METADATA.canonical_owner == CANONICAL_OWNER == "OWN-14"
        assert CONTRACT_METADATA.contract_id == CONTRACT_ID == "contracts.telemetry.otel.v1"
        assert CONTRACT_METADATA.endpoint_path == ENDPOINT_PATH
        assert CONTRACT_METADATA.cloudevent_type == CLOUDEVENT_TYPE
        assert CONTRACT_METADATA.primary_table == PRIMARY_TABLE == "open_notion_telemetry_slo_windows_f11"
        assert CONTRACT_METADATA.cpu_overhead_budget_pct == CPU_OVERHEAD_BUDGET_PCT == 1.5

    def test_semver_compatibility_and_parsing(self) -> None:
        assert str(SemVer.parse(CONTRACT_VERSION)) == CONTRACT_VERSION
        assert is_contract_compatible("1.2.3", "1.0.0") is True
        assert is_contract_compatible("1.0.5", "1.0.2") is True
        assert is_contract_compatible("1.0.1", "1.0.2") is False
        assert is_contract_compatible("1.0.9", "1.1.0") is False
        assert is_contract_compatible("2.0.0", "1.0.0") is False

        with pytest.raises(ValueError, match="Invalid SemVer"):
            SemVer.parse("1.0")
        with pytest.raises(ValueError, match="Invalid numeric"):
            SemVer.parse("1.a.0")
        with pytest.raises(ValueError, match="non-negative"):
            SemVer.parse("1.-1.0")

    def test_runtime_protocol_conformance(
        self,
        state_store: SQLiteFallbackStateStore,
        otlp_adapter: OtlpTelemetryAdapter,
        service: TelemetryMeteringService,
    ) -> None:
        assert isinstance(state_store, TelemetryStateStoreProtocol)
        assert isinstance(otlp_adapter, OtlpExporterProtocol)
        assert isinstance(service, TelemetryMeteringServiceProtocol)


class TestAuthAndMultiTenantRBAC:
    """Verify HMAC-SHA256 bearer tokens, RBAC roles, and strict tenant isolation."""

    def test_hmac_sign_and_verify(self, signer: HMACTokenSigner, tenant_a_admin: Principal) -> None:
        now = 1_700_000_000
        token = signer.sign(tenant_a_admin, ttl_seconds=120, now=now)
        verified = signer.verify(f"Bearer {token}", now=now + 60)
        assert verified.subject == tenant_a_admin.subject
        assert verified.tenant_id == tenant_a_admin.tenant_id
        assert verified.roles == tenant_a_admin.roles

        with pytest.raises(AuthenticationError):
            signer.verify(token, now=now + 121)

    def test_invalid_tokens_and_secret(self, signer: HMACTokenSigner, tenant_a_admin: Principal) -> None:
        with pytest.raises(ValueError, match="non-empty"):
            HMACTokenSigner(secret="")

        with pytest.raises(AuthenticationError):
            signer.verify(None)
        with pytest.raises(AuthenticationError):
            signer.verify("not-a-valid-token")

        valid_token = signer.sign(tenant_a_admin)
        tampered = valid_token[:-2] + ("AA" if not valid_token.endswith("AA") else "BB")
        with pytest.raises(AuthenticationError):
            signer.verify(tampered)

    def test_rbac_permissions_and_cross_tenant_idor(
        self,
        tenant_a_admin: Principal,
        tenant_b_admin: Principal,
        tenant_a_viewer: Principal,
        tenant_a_auditor: Principal,
    ) -> None:
        policy = LocalRBACPolicy()
        policy.authorize(tenant_a_admin, Permission.TELEMETRY_INGEST, target_tenant_id="tenant-a")
        policy.authorize(tenant_a_auditor, Permission.TELEMETRY_VERIFY, target_tenant_id="tenant-a")

        scoped_principal = Principal(
            subject="svc@tenant-a",
            tenant_id="tenant-a",
            roles=(),
            scopes=(Permission.TELEMETRY_VERIFY.value, "unknown:scope"),
        )
        assert policy.has_permission(scoped_principal, Permission.TELEMETRY_VERIFY)

        with pytest.raises(AuthorizationError) as exc_info:
            policy.authorize(tenant_a_viewer, Permission.TELEMETRY_INGEST, target_tenant_id="tenant-a")
        assert exc_info.value.status_code == 403

        with pytest.raises(TenantIsolationError) as idor_info:
            policy.authorize(tenant_b_admin, Permission.TELEMETRY_READ, target_tenant_id="tenant-a")
        assert idor_info.value.status_code == 403


class TestAdaptiveSamplingAndSLOMetering:
    """Verify head+tail adaptive sampling, 100% anomaly retention, SLO burn-rate, and CPU overhead."""

    def test_tail_preserves_100_percent_errors_high_latency_and_cost_anomalies(self) -> None:
        sampler = AdaptiveTelemetrySampler()
        policy = SamplingPolicyConfig(
            head_sample_rate=0.0,
            latency_slo_ms=500.0,
            cost_anomaly_usd=0.05,
            cost_anomaly_tokens=4000,
        )
        spans = [
            _make_span("ok-1", trace_id="t-1", latency_ms=25.0, tokens_used=50, compute_cost_usd=0.001),
            _make_span("ok-2", trace_id="t-2", latency_ms=40.0, tokens_used=80, compute_cost_usd=0.002),
            _make_span("err-1", trace_id="t-3", status=SpanStatus.ERROR, error_type="TimeoutError"),
            _make_span("err-2", trace_id="t-4", status=SpanStatus.OK, error_type="RateLimitError"),
            _make_span("slow-1", trace_id="t-5", latency_ms=750.0),
            _make_span("cost-usd", trace_id="t-6", compute_cost_usd=0.12),
            _make_span("cost-tok", trace_id="t-7", tokens_used=6500),
        ]

        results = sampler.sample_batch("tenant-a", spans, policy)
        by_id = {item.span_id: item for item in results}

        assert by_id["ok-1"].decision == SamplingDecision.DROPPED
        assert by_id["ok-1"].retained is False
        assert by_id["ok-2"].decision == SamplingDecision.DROPPED
        assert by_id["err-1"].decision == SamplingDecision.TAIL_ERROR
        assert by_id["err-1"].retained is True
        assert by_id["err-2"].decision == SamplingDecision.TAIL_ERROR
        assert by_id["err-2"].retained is True
        assert by_id["slow-1"].decision == SamplingDecision.TAIL_HIGH_LATENCY
        assert by_id["slow-1"].retained is True
        assert by_id["cost-usd"].decision == SamplingDecision.TAIL_COST_ANOMALY
        assert by_id["cost-usd"].retained is True
        assert by_id["cost-tok"].decision == SamplingDecision.TAIL_COST_ANOMALY
        assert by_id["cost-tok"].retained is True

    def test_deterministic_head_sampling(self) -> None:
        sampler = AdaptiveTelemetrySampler()
        policy = SamplingPolicyConfig(head_sample_rate=0.5)
        span = _make_span("s-det", trace_id="deterministic-trace-42")
        first = sampler.evaluate_span("tenant-a", span, policy)
        second = sampler.evaluate_span("tenant-a", span, policy)
        assert first.decision == second.decision
        assert first.retained == second.retained

        full_policy = SamplingPolicyConfig(head_sample_rate=1.0)
        always_kept = sampler.evaluate_span("tenant-a", span, full_policy)
        assert always_kept.decision == SamplingDecision.HEAD_SAMPLED
        assert always_kept.retained is True

    @pytest.mark.parametrize(
        ("error_count", "expected_severity"),
        [
            (0, BurnRateSeverity.HEALTHY),
            (1, BurnRateSeverity.WARNING),
            (3, BurnRateSeverity.CRITICAL),
            (15, BurnRateSeverity.EXHAUSTED),
        ],
    )
    def test_slo_burn_rate_severities(
        self,
        service: TelemetryMeteringService,
        tenant_a_admin: Principal,
        error_count: int,
        expected_severity: BurnRateSeverity,
    ) -> None:
        total = 100
        spans = [
            _make_span(
                span_id=f"sp-{i}",
                trace_id=f"tr-{i}",
                status=SpanStatus.ERROR if i < error_count else SpanStatus.OK,
                latency_ms=40.0 + (i % 10),
                tokens_used=100,
                compute_cost_usd=0.001,
            )
            for i in range(total)
        ]
        req = TelemetryIngestRequest(
            tenant_id="tenant-a",
            policy=SamplingPolicyConfig(head_sample_rate=0.1, error_budget_rate=0.01),
            spans=spans,
        )
        resp = service.ingest_telemetry(tenant_a_admin, req)
        assert resp.record.slo.severity == expected_severity
        assert resp.record.usage.error_spans == error_count
        assert resp.record.usage.tail_error_spans == error_count
        assert resp.record.usage.total_tokens == 10_000
        assert resp.record.usage.total_compute_cost_usd == pytest.approx(0.1, rel=1e-4)

    def test_cpu_overhead_below_1_5_percent_sla_budget(
        self,
        service: TelemetryMeteringService,
        tenant_a_admin: Principal,
    ) -> None:
        spans = [
            _make_span(
                span_id=f"bench-{i}",
                trace_id=f"bench-trace-{i}",
                latency_ms=50.0,
                status=SpanStatus.ERROR if i % 50 == 0 else SpanStatus.OK,
            )
            for i in range(200)
        ]
        req = TelemetryIngestRequest(tenant_id="tenant-a", spans=spans)
        start = time.perf_counter()
        resp = service.ingest_telemetry(tenant_a_admin, req)
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        simulated_span_compute_ms = 200 * 50.0
        observed_pct = (resp.processing_overhead_ms / simulated_span_compute_ms) * 100.0

        assert observed_pct < CPU_OVERHEAD_BUDGET_PCT
        assert elapsed_ms < 500.0
        health = service.healthz()
        assert health.observed_overhead_pct < CPU_OVERHEAD_BUDGET_PCT


class TestIdempotencyAuditAndDegradedFallback:
    """Verify idempotency replay/conflict, SHA-256 audit tamper detection, and OTLP fallback."""

    def test_idempotency_replay_and_conflict(
        self,
        service: TelemetryMeteringService,
        tenant_a_admin: Principal,
    ) -> None:
        req = TelemetryIngestRequest(
            tenant_id="tenant-a",
            spans=[_make_span("idem-1", latency_ms=30.0)],
        )
        first = service.ingest_telemetry(tenant_a_admin, req, idempotency_key="key-001")
        assert first.idempotent_replay is False

        replay = service.ingest_telemetry(tenant_a_admin, req, idempotency_key="key-001")
        assert replay.idempotent_replay is True
        assert replay.record.record_id == first.record.record_id

        mutated = TelemetryIngestRequest(
            tenant_id="tenant-a",
            spans=[_make_span("idem-1", latency_ms=999.0)],
        )
        with pytest.raises(IdempotencyConflictError) as conflict:
            service.ingest_telemetry(tenant_a_admin, mutated, idempotency_key="key-001")
        assert conflict.value.status_code == 409

    def test_audit_chain_verification_and_tamper_detection(
        self,
        service: TelemetryMeteringService,
        state_store: SQLiteFallbackStateStore,
        tenant_a_admin: Principal,
        tenant_a_auditor: Principal,
    ) -> None:
        req1 = TelemetryIngestRequest(
            tenant_id="tenant-a",
            window_id="slo-audit-001",
            spans=[_make_span("a-1")],
        )
        req2 = TelemetryIngestRequest(
            tenant_id="tenant-a",
            window_id="slo-audit-001",
            spans=[_make_span("a-2", status=SpanStatus.ERROR)],
        )
        service.ingest_telemetry(tenant_a_admin, req1)
        service.ingest_telemetry(tenant_a_admin, req2)

        verified = service.verify_window_audit(tenant_a_auditor, "slo-audit-001")
        assert verified.valid is True
        assert verified.checked_events == 2
        assert verified.broken_at_seq is None

        state_store.connection.execute(
            f"UPDATE {PRIMARY_TABLE}_audit SET payload_hash = ? WHERE record_id = ? AND seq = 1",
            ("deadbeef" * 8, "slo-audit-001"),
        )
        state_store.connection.commit()

        tampered = service.verify_window_audit(tenant_a_auditor, "slo-audit-001")
        assert tampered.valid is False
        assert tampered.broken_at_seq == 1

    def test_degraded_fallback_when_otlp_exporter_unavailable_or_failing(
        self,
        state_store: SQLiteFallbackStateStore,
        tenant_a_admin: Principal,
    ) -> None:
        def _failing_exporter(_tenant_id: str, _record_id: str, _spans: list[dict[str, Any]]) -> None:
            raise ConnectionError("collector timeout")

        failing_adapter = OtlpTelemetryAdapter(exporter_fn=_failing_exporter, available=True)
        svc = TelemetryMeteringService(store=state_store, exporter=failing_adapter)

        req = TelemetryIngestRequest(
            tenant_id="tenant-a",
            spans=[_make_span("deg-1", status=SpanStatus.ERROR)],
        )
        resp = svc.ingest_telemetry(tenant_a_admin, req)
        assert resp.record.exporter_mode == ExporterMode.SQLITE_DEGRADED
        assert resp.record.degraded_reason is not None
        assert "ConnectionError" in resp.record.degraded_reason
        assert len(failing_adapter.degraded_buffer) == 1

        failing_adapter.set_available(False)
        health = svc.healthz()
        assert health.status == "degraded"
        assert health.exporter_mode == ExporterMode.SQLITE_DEGRADED
        assert health.storage_ok is True


class TestStandaloneASGIAndSSE:
    """End-to-end tests against the standalone ASGI app, SSE renderer, and error mapping."""

    def test_asgi_full_lifecycle_and_idor_protection(
        self,
        asgi_call: ASGICallFn,
        tenant_a_token: str,
        tenant_b_token: str,
        viewer_token: str,
    ) -> None:
        status, _, raw = asgi_call("GET", f"{ENDPOINT_PATH}/healthz", None, None, "")
        assert status == 200
        assert json.loads(raw)["status"] == "ok"

        status, _, _ = asgi_call("GET", ENDPOINT_PATH, None, None, "")
        assert status == 401

        payload = {
            "tenant_id": "tenant-a",
            "spans": [
                {
                    "span_id": "asgi-1",
                    "trace_id": "trace-asgi-1",
                    "operation": "doc.render",
                    "status": "error",
                    "latency_ms": 620.0,
                    "tokens_used": 250,
                    "compute_cost_usd": 0.01,
                }
            ],
        }
        status, _, _ = asgi_call(
            "POST",
            ENDPOINT_PATH,
            payload,
            {"Authorization": f"Bearer {viewer_token}"},
            "",
        )
        assert status == 403

        headers_a = {"Authorization": f"Bearer {tenant_a_token}", "Idempotency-Key": "asgi-idem-1"}
        status, _, raw = asgi_call("POST", ENDPOINT_PATH, payload, headers_a, "")
        assert status == 201
        body = json.loads(raw)
        record_id = body["record"]["record_id"]
        assert body["cloudevent"]["type"] == CLOUDEVENT_TYPE
        assert body["cloudevent"]["specversion"] == "1.0"

        status, _, raw_replay = asgi_call("POST", ENDPOINT_PATH, payload, headers_a, "")
        assert status == 200
        assert json.loads(raw_replay)["idempotent_replay"] is True

        conflict_payload = dict(payload, service_name="other-service")
        status, _, _ = asgi_call("POST", ENDPOINT_PATH, conflict_payload, headers_a, "")
        assert status == 409

        headers_b = {"Authorization": f"Bearer {tenant_b_token}"}
        status, _, _ = asgi_call("GET", f"{ENDPOINT_PATH}/{record_id}/", None, headers_b, "")
        assert status == 403
        status, _, _ = asgi_call("GET", f"{ENDPOINT_PATH}/{record_id}/verify/", None, headers_b, "")
        assert status == 403

        status, _, raw_get = asgi_call("GET", f"{ENDPOINT_PATH}/{record_id}/", None, headers_a, "")
        assert status == 200
        assert json.loads(raw_get)["record_id"] == record_id

        status, _, raw_verify = asgi_call("GET", f"{ENDPOINT_PATH}/{record_id}/verify/", None, headers_a, "")
        assert status == 200
        assert json.loads(raw_verify)["valid"] is True

        status, _, raw_list = asgi_call("GET", ENDPOINT_PATH, None, headers_a, "")
        assert status == 200
        assert json.loads(raw_list)["count"] == 1

        status, _, raw_metrics = asgi_call("GET", f"{ENDPOINT_PATH}/metrics", None, headers_a, "")
        assert status == 200
        assert json.loads(raw_metrics)["counters"]["windows_created"] == 1

        status, _, _ = asgi_call("GET", f"{ENDPOINT_PATH}/nonexistent-id/", None, headers_a, "")
        assert status == 404
        status, _, _ = asgi_call("GET", f"{ENDPOINT_PATH}/a/b/c", None, headers_a, "")
        assert status == 404
        status, _, _ = asgi_call("POST", ENDPOINT_PATH, b"{bad-json", headers_a, "")
        assert status == 400

    def test_sse_streaming_and_renderer(
        self,
        asgi_call: ASGICallFn,
        tenant_a_token: str,
    ) -> None:
        renderer = ServerSentEventRenderer()
        assert renderer.media_type == "text/event-stream"
        assert renderer.render(None) == b""
        assert renderer.render(b"raw") == b"raw"
        assert renderer.render("event: test\n\n") == b"event: test\n\n"
        assert renderer.render({"ok": True}) == b'data: {"ok": true}\n\n'

        headers_sse = {"Authorization": f"Bearer {tenant_a_token}", "Accept": "text/event-stream"}
        status, resp_headers, raw_idle = asgi_call("GET", ENDPOINT_PATH, None, headers_sse, "")
        assert status == 200
        assert "text/event-stream" in resp_headers["content-type"]
        assert CLOUDEVENT_TYPE in raw_idle.decode("utf-8")

        payload = {"tenant_id": "tenant-a", "spans": [_make_span("sse-1").model_dump(mode="json")]}
        asgi_call("POST", ENDPOINT_PATH, payload, {"Authorization": f"Bearer {tenant_a_token}"}, "")

        status, _, raw_events = asgi_call(
            "GET",
            ENDPOINT_PATH,
            None,
            {"Authorization": f"Bearer {tenant_a_token}"},
            "stream=1",
        )
        assert status == 200
        decoded = raw_events.decode("utf-8")
        assert f"event: {CLOUDEVENT_TYPE}" in decoded
        assert "slo-" in decoded

    def test_exception_mapping_and_hashing_helpers(self) -> None:
        assert canonical_json({"b": 1, "a": 2}) == '{"a":2,"b":1}'
        assert len(sha256_hex("hello")) == 64

        assert map_exception_to_http(ValidationDomainError("bad"))[0] == 400
        assert map_exception_to_http(RecordNotFoundError("r1"))[0] == 404
        assert map_exception_to_http(AuditIntegrityError("r1", "broken"))[0] == 422
        assert map_exception_to_http(ExporterUnavailableError())[0] == 503
        assert map_exception_to_http(RuntimeError("boom"))[0] == 500


class TestDRFAndSpectacularIntegration:
    """Verify DRF ViewSet, URL patterns, and drf-spectacular schema generation when installed."""

    def test_drf_viewset_and_spectacular_schema(
        self,
        service: TelemetryMeteringService,
        signer: HMACTokenSigner,
        tenant_a_token: str,
    ) -> None:
        django = pytest.importorskip("django")
        pytest.importorskip("rest_framework")

        from django.conf import settings as django_settings  # noqa: PLC0415

        installed_apps = [
            "django.contrib.contenttypes",
            "django.contrib.auth",
            "rest_framework",
        ]
        if importlib.util.find_spec("drf_spectacular") is not None:
            installed_apps.append("drf_spectacular")

        if not django_settings.configured:
            django_settings.configure(
                SECRET_KEY="test-r07-f11-django-secret",
                DEBUG=True,
                ALLOWED_HOSTS=["*"],
                ROOT_URLCONF="telemetry.otel.urls",
                INSTALLED_APPS=installed_apps,
                REST_FRAMEWORK={
                    "DEFAULT_SCHEMA_CLASS": "drf_spectacular.openapi.AutoSchema",
                    "UNAUTHENTICATED_USER": None,
                },
            )
            django.setup()

        import telemetry.otel.api as api_mod  # noqa: PLC0415
        import telemetry.otel.urls as urls_mod  # noqa: PLC0415

        api_mod = importlib.reload(api_mod)
        urls_mod = importlib.reload(urls_mod)
        configure_runtime(service=service, signer=signer)
        api_mod.configure_runtime(service=service, signer=signer)

        assert api_mod.DRF_AVAILABLE is True
        assert len(urls_mod.get_urlpatterns()) >= 4

        from rest_framework.test import APIRequestFactory  # noqa: PLC0415

        factory = APIRequestFactory()
        view_health = api_mod.R07TelemetryErrorUsageMeteringHookViewSet.as_view({"get": "healthz"})
        resp_health = view_health(factory.get("/healthz/"))
        assert resp_health.status_code == 200
        assert resp_health.data["feature_id"] == FEATURE_ID

        view_create = api_mod.R07TelemetryErrorUsageMeteringHookViewSet.as_view({"post": "create"})
        post_req = factory.post(
            "/",
            data={"tenant_id": "tenant-a", "spans": [_make_span("drf-1").model_dump(mode="json")]},
            format="json",
            HTTP_AUTHORIZATION=f"Bearer {tenant_a_token}",
        )
        resp_create = view_create(post_req)
        assert resp_create.status_code == 201
        record_id = resp_create.data["record"]["record_id"]

        view_verify = api_mod.R07TelemetryErrorUsageMeteringHookViewSet.as_view({"get": "verify"})
        verify_req = factory.get(
            f"/{record_id}/verify/",
            HTTP_AUTHORIZATION=f"Bearer {tenant_a_token}",
        )
        resp_verify = view_verify(verify_req, record_id=record_id)
        assert resp_verify.status_code == 200
        assert resp_verify.data["valid"] is True

        if api_mod.SPECTACULAR_AVAILABLE:
            from drf_spectacular.generators import SchemaGenerator  # noqa: PLC0415

            generator = SchemaGenerator(patterns=urls_mod.get_urlpatterns())
            schema = generator.get_schema(request=None, public=True)
            assert isinstance(schema, dict)
            assert "paths" in schema
            assert len(schema["paths"]) >= 1
