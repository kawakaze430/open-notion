from __future__ import annotations

import json
from typing import Any

import pytest

from core.usage.api import (
    HAS_DRF,
    HAS_SPECTACULAR,
    ServerSentEventRenderer,
    UsageMeteringBillingPipelineViewSet,
    map_exception_to_http,
)
from core.usage.auth import (
    AuthError,
    ForbiddenError,
    LocalRBACPolicy,
    Permission,
    Principal,
    sign_bearer_token,
    verify_bearer_token,
)
from core.usage.contracts import (
    CANONICAL_OWNER,
    CLOUDEVENT_TYPE,
    CONTRACT_METADATA,
    ENDPOINT_PATH,
    FEATURE_ID,
    ISOLATE_COLD_START_SLA_MS,
    QUOTA_ENFORCEMENT_SLA_MS,
    SQLITE_TABLE_NAME,
    SemVer,
    check_abi_compatibility,
)
from core.usage.tests.conftest import ASGICaller
from core.usage.urls import get_urlpatterns
from core.usage.usage_metering_billing_pipeline_adapter import BillingMeteringAdapter, SQLiteFallbackStateStore
from core.usage.usage_metering_billing_pipeline_schema import (
    ABICompatibilityError,
    IdempotencyConflictError,
    IsolateHookStage,
    PipelineStatus,
    QuotaDecision,
    QuotaExceededError,
    QuotaPolicy,
    RecordNotFoundError,
    UsagePipelineError,
)
from core.usage.usage_metering_billing_pipeline_service import CapabilityIsolate, UsageMeteringBillingPipelineService


def _sample_v2_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "workload_id": "inference-worker-01",
        "abi_version": "2.0.0",
        "metrics": {
            "tokens": 25_000,
            "api_calls": 250,
            "storage_gb_hours": 12.5,
            "compute_ms": 8_500.0,
        },
        "metadata": {"region": "us-east-1"},
    }
    payload.update(overrides)
    return payload


class _FailingPrimaryBackend:
    def __init__(self, *, available: bool = True, raise_on_record: bool = False) -> None:
        self._available = available
        self._raise_on_record = raise_on_record
        self.recorded: list[dict[str, Any]] = []

    def is_available(self) -> bool:
        return self._available

    def record_usage_event(self, tenant_id: str, record_payload: dict[str, Any]) -> dict[str, Any]:
        if self._raise_on_record:
            raise RuntimeError("Primary billing cluster unreachable")
        self.recorded.append({"tenant_id": tenant_id, "record": record_payload})
        return {"accepted": True}


# ---------------------------------------------------------------------------
# 1. Contract metadata & SemVer ABI compatibility
# ---------------------------------------------------------------------------


def test_contract_metadata_and_constants() -> None:
    meta = CONTRACT_METADATA.to_dict()
    assert meta["feature_id"] == FEATURE_ID == "R07-F08"
    assert meta["canonical_owner"] == CANONICAL_OWNER == "OWN-14"
    assert meta["endpoint_path"] == ENDPOINT_PATH == "/api/v2/open_notion/usage-metering-billing-pipeline"
    assert meta["cloudevent_type"] == CLOUDEVENT_TYPE == "com.strataiq.r07.usage_metering_billing_pipeline.v1"
    assert meta["sqlite_table"] == SQLITE_TABLE_NAME == "open_notion_core_f08_state_f08"
    assert meta["sla_isolate_cold_start_ms"] == ISOLATE_COLD_START_SLA_MS == 20.0
    assert meta["sla_quota_enforcement_ms"] == QUOTA_ENFORCEMENT_SLA_MS == 5.0


def test_semver_parsing_and_abi_compatibility() -> None:
    v1 = SemVer.parse("v1.0.0")
    v2 = SemVer.parse("2.0.0")
    assert str(v1) == "1.0.0"
    assert str(v2) == "2.0.0"
    assert v1 < v2

    with pytest.raises(ValueError):
        SemVer.parse("not-a-semver")

    ok_exact, reason_exact = check_abi_compatibility("2.0.0", "2.0.0")
    assert ok_exact and reason_exact == "exact_match"

    ok_minor, reason_minor = check_abi_compatibility("2.0.0", "2.1.0")
    assert ok_minor and reason_minor == "semver_backward_compatible"

    ok_lens, reason_lens = check_abi_compatibility("1.0.0", "2.0.0")
    assert ok_lens and reason_lens == "lens_migration_1_to_2"

    bad_major, reason_bad = check_abi_compatibility("3.0.0", "2.0.0")
    assert not bad_major and "incompatible" in reason_bad

    bad_str, _ = check_abi_compatibility("abc", "2.0.0")
    assert not bad_str


# ---------------------------------------------------------------------------
# 2. Auth, HMAC tokens & RBAC / Multi-tenant IDOR
# ---------------------------------------------------------------------------


def test_hmac_bearer_token_sign_verify_and_errors(signing_secret: str, expired_token: str) -> None:
    token = sign_bearer_token(
        subject="svc-acct",
        tenant_id="tenant-alpha",
        roles=("operator",),
        scopes=("usage:admin",),
        secret=signing_secret,
    )
    principal = verify_bearer_token(f"Bearer {token}", secret=signing_secret)
    assert principal.subject == "svc-acct"
    assert principal.tenant_id == "tenant-alpha"
    assert Permission.USAGE_WRITE in principal.effective_permissions()
    assert Permission.USAGE_ADMIN in principal.effective_permissions()

    with pytest.raises(AuthError):
        verify_bearer_token("", secret=signing_secret)

    with pytest.raises(AuthError):
        verify_bearer_token("not.a.valid.jwt.token", secret=signing_secret)

    with pytest.raises(AuthError):
        verify_bearer_token(token, secret="wrong-secret")

    with pytest.raises(AuthError):
        verify_bearer_token(expired_token, secret=signing_secret)


def test_rbac_viewer_write_denied_and_cross_tenant_idor_403(
    service: UsageMeteringBillingPipelineService,
    signing_secret: str,
    tenant_a_token: str,
    tenant_b_token: str,
    viewer_token: str,
) -> None:
    principal_a = verify_bearer_token(tenant_a_token, secret=signing_secret)
    principal_b = verify_bearer_token(tenant_b_token, secret=signing_secret)
    viewer_a = verify_bearer_token(viewer_token, secret=signing_secret)

    # Viewer cannot write
    with pytest.raises(ForbiddenError) as exc_info:
        service.ingest_usage(viewer_a, _sample_v2_payload())
    assert exc_info.value.status_code == 403

    # Tenant A cannot forge tenant_id for Tenant B
    with pytest.raises(ForbiddenError) as exc_forge:
        service.ingest_usage(principal_a, _sample_v2_payload(tenant_id="tenant-beta"))
    assert exc_forge.value.status_code == 403

    # Tenant A creates record
    record, is_replay = service.ingest_usage(principal_a, _sample_v2_payload())
    assert not is_replay

    # Viewer in Tenant A can read & verify
    assert service.get_record(viewer_a, record.record_id).record_id == record.record_id
    assert service.verify_audit_trail(viewer_a, record.record_id).valid is True

    # Tenant B cross-tenant IDOR on get_record and verify_audit_trail returns 403
    with pytest.raises(ForbiddenError) as exc_get:
        service.get_record(principal_b, record.record_id)
    assert exc_get.value.status_code == 403

    with pytest.raises(ForbiddenError) as exc_verify:
        service.verify_audit_trail(principal_b, record.record_id)
    assert exc_verify.value.status_code == 403

    # Tenant B list_records never leaks Tenant A records
    assert service.list_records(principal_b) == []


# ---------------------------------------------------------------------------
# 3. Isolate cold-start (<20ms) & quota (<5ms) SLAs + deterministic hooks
# ---------------------------------------------------------------------------


def test_isolate_cold_start_and_quota_enforcement_slas(
    service: UsageMeteringBillingPipelineService,
    signing_secret: str,
    tenant_a_token: str,
) -> None:
    principal = verify_bearer_token(tenant_a_token, secret=signing_secret)

    for idx in range(5):
        record, _ = service.ingest_usage(
            principal,
            _sample_v2_payload(workload_id=f"cold-worker-{idx}"),
            force_cold_start=True,
        )
        assert record.isolate_cold_start_ms < ISOLATE_COLD_START_SLA_MS
        assert record.quota_evaluation.evaluation_ms < QUOTA_ENFORCEMENT_SLA_MS
        stages = [trace.stage for trace in record.hook_traces]
        assert stages == [
            IsolateHookStage.INIT,
            IsolateHookStage.METER,
            IsolateHookStage.ENFORCE_QUOTA,
            IsolateHookStage.FLUSH,
        ]

    otel = service.healthz().otel_metrics
    assert otel["histograms"]["isolate_cold_start_ms"]["sla_met"] is True
    assert otel["histograms"]["quota_enforcement_ms"]["sla_met"] is True


def test_isolate_missing_capability_denied() -> None:
    isolate = CapabilityIsolate(
        tenant_id="tenant-alpha",
        workload_id="restricted",
        capabilities=frozenset({"init"}),
    )
    isolate.init("tenant-alpha", "restricted")
    with pytest.raises(UsagePipelineError) as exc_info:
        isolate.meter({"tokens": 10.0})
    assert exc_info.value.status_code == 403


# ---------------------------------------------------------------------------
# 4. Quota decisions & overage billing calculation
# ---------------------------------------------------------------------------


def test_quota_decisions_and_overage_billing(
    service: UsageMeteringBillingPipelineService,
    signing_secret: str,
    tenant_a_token: str,
) -> None:
    principal = verify_bearer_token(tenant_a_token, secret=signing_secret)

    # Soft limit warning + overage billing (tokens > soft_limit 100k, <= hard_limit 200k)
    rec_soft, _ = service.ingest_usage(
        principal,
        _sample_v2_payload(
            metrics={"tokens": 150_000, "api_calls": 100, "storage_gb_hours": 10.0, "compute_ms": 1_000.0},
        ),
    )
    assert rec_soft.quota_evaluation.decision == QuotaDecision.SOFT_LIMIT_WARNING
    assert "tokens" in rec_soft.quota_evaluation.exceeded_dimensions
    assert rec_soft.billing.overage_cost_usd > 0.0
    assert rec_soft.billing.total_cost_usd == round(
        rec_soft.billing.base_cost_usd + rec_soft.billing.overage_cost_usd, 6
    )

    # Burst allowed (tokens between 200k hard limit and 230k burst limit with 15% burst)
    rec_burst, _ = service.ingest_usage(
        principal,
        _sample_v2_payload(
            metrics={"tokens": 220_000, "api_calls": 100, "storage_gb_hours": 10.0, "compute_ms": 1_000.0},
        ),
    )
    assert rec_burst.quota_evaluation.decision == QuotaDecision.BURST_ALLOWED
    assert rec_burst.quota_evaluation.burst_used is True

    # Hard limit denied (tokens > 230k burst ceiling) raises HTTP 429 when enforce_hard_limit=True
    with pytest.raises(QuotaExceededError) as exc_quota:
        service.ingest_usage(
            principal,
            _sample_v2_payload(
                metrics={"tokens": 250_000, "api_calls": 100, "storage_gb_hours": 10.0, "compute_ms": 1_000.0},
            ),
        )
    assert exc_quota.value.status_code == 429

    # Soft-enforcement mode persists THROTTLED record instead of raising
    rec_throttled, _ = service.ingest_usage(
        principal,
        _sample_v2_payload(
            metrics={"tokens": 250_000, "api_calls": 100, "storage_gb_hours": 10.0, "compute_ms": 1_000.0},
            quota_policy={"enforce_hard_limit": False},
        ),
    )
    assert rec_throttled.quota_evaluation.decision == QuotaDecision.HARD_LIMIT_DENIED
    assert rec_throttled.status == PipelineStatus.THROTTLED

    # QuotaPolicy bounds validation
    with pytest.raises(ValueError):
        QuotaPolicy(soft_limit_tokens=500, hard_limit_tokens=100)


# ---------------------------------------------------------------------------
# 5. Versioned ABI lenses (v1 <-> v2)
# ---------------------------------------------------------------------------


def test_abi_lens_v1_upgrade_v2_downgrade_and_rejection(
    service: UsageMeteringBillingPipelineService,
    signing_secret: str,
    tenant_a_token: str,
) -> None:
    principal = verify_bearer_token(tenant_a_token, secret=signing_secret)

    v1_payload = {
        "abi_version": "1.0.0",
        "service_name": "legacy-billing-agent",
        "token_count": 40_000,
        "request_count": 120,
        "gb_hours": 5.0,
        "cpu_ms": 2_500.0,
    }
    record, _ = service.ingest_usage(principal, v1_payload)
    assert record.abi_version == "1.0.0"
    assert record.canonical_abi_version == "2.0.0"
    assert record.workload_id == "legacy-billing-agent"
    assert record.metrics.tokens == 40_000
    assert record.metrics.api_calls == 120
    assert record.metadata["applied_abi_lenses"] == ["1.0.0->2.0.0"]

    # Downgrade projection to v1
    v1_view = service.project_record_abi(principal, record.record_id, "1.0.0")
    assert v1_view["abi_version"] == "1.0.0"
    assert v1_view["token_count"] == 40_000
    assert v1_view["service_name"] == "legacy-billing-agent"

    # Incompatible ABI version rejected
    with pytest.raises(ABICompatibilityError) as exc_abi:
        service.ingest_usage(principal, _sample_v2_payload(abi_version="3.0.0"))
    assert exc_abi.value.status_code == 400

    with pytest.raises(ABICompatibilityError):
        service.project_record_abi(principal, record.record_id, "4.0.0")


# ---------------------------------------------------------------------------
# 6. Idempotency replay & 409 conflict
# ---------------------------------------------------------------------------


def test_idempotency_replay_and_conflict_409(
    service: UsageMeteringBillingPipelineService,
    signing_secret: str,
    tenant_a_token: str,
) -> None:
    principal = verify_bearer_token(tenant_a_token, secret=signing_secret)
    payload = _sample_v2_payload()

    rec1, replay1 = service.ingest_usage(principal, payload, idempotency_key="idem-key-001")
    assert not replay1

    rec2, replay2 = service.ingest_usage(principal, payload, idempotency_key="idem-key-001")
    assert replay2 is True
    assert rec2.record_id == rec1.record_id
    assert rec2.audit_head_hash == rec1.audit_head_hash

    different_payload = _sample_v2_payload(workload_id="other-worker")
    with pytest.raises(IdempotencyConflictError) as exc_conflict:
        service.ingest_usage(principal, different_payload, idempotency_key="idem-key-001")
    assert exc_conflict.value.status_code == 409


# ---------------------------------------------------------------------------
# 7. Tamper-evident SHA-256 hash-chained audit trail
# ---------------------------------------------------------------------------


def test_audit_chain_integrity_and_tamper_detection(
    service: UsageMeteringBillingPipelineService,
    signing_secret: str,
    tenant_a_token: str,
) -> None:
    principal = verify_bearer_token(tenant_a_token, secret=signing_secret)
    record, _ = service.ingest_usage(principal, _sample_v2_payload())

    ok_res = service.verify_audit_trail(principal, record.record_id)
    assert ok_res.valid is True
    assert ok_res.checked_events == 3
    assert ok_res.head_hash == record.audit_head_hash

    # Directly tamper with audit payload in SQLite at seq=2
    audit_table = f"{SQLITE_TABLE_NAME}_audit"
    conn = service.adapter.state_store.connection
    conn.execute(
        f"UPDATE {audit_table} SET payload_json = ? WHERE record_id = ? AND seq = 2",
        (json.dumps({"decision": "tampered"}), record.record_id),
    )
    conn.commit()

    tampered_res = service.verify_audit_trail(principal, record.record_id)
    assert tampered_res.valid is False
    assert tampered_res.broken_at_seq == 2
    assert tampered_res.reason == "event_hash_tampered"


# ---------------------------------------------------------------------------
# 8. Degraded fallback mode (SQLite fallback when primary unavailable)
# ---------------------------------------------------------------------------


def test_degraded_fallback_mode_on_primary_failure(
    sqlite_store: SQLiteFallbackStateStore,
    signing_secret: str,
    tenant_a_token: str,
) -> None:
    principal = verify_bearer_token(tenant_a_token, secret=signing_secret)

    # Primary backend unavailable
    backend_down = _FailingPrimaryBackend(available=False)
    adapter_down = BillingMeteringAdapter(state_store=sqlite_store, primary_backend=backend_down)
    svc_down = UsageMeteringBillingPipelineService(adapter=adapter_down, signing_secret=signing_secret)

    rec, _ = svc_down.ingest_usage(principal, _sample_v2_payload())
    assert rec.degraded_mode is True
    assert rec.status == PipelineStatus.DEGRADED
    assert svc_down.healthz().degraded_mode is True
    assert svc_down.healthz().status == "degraded"
    assert svc_down.healthz().otel_metrics["counters"]["usage_pipeline_degraded_fallbacks_total"] == 1

    # Primary backend raises exception during dispatch
    backend_err = _FailingPrimaryBackend(available=True, raise_on_record=True)
    adapter_err = BillingMeteringAdapter(state_store=sqlite_store, primary_backend=backend_err)
    svc_err = UsageMeteringBillingPipelineService(adapter=adapter_err, signing_secret=signing_secret)

    rec2, _ = svc_err.ingest_usage(principal, _sample_v2_payload(workload_id="err-fallback"))
    assert rec2.degraded_mode is True
    assert svc_err.get_record(principal, rec2.record_id).record_id == rec2.record_id


# ---------------------------------------------------------------------------
# 9. SSE renderer, CloudEvents 1.0 & standalone ASGI app end-to-end
# ---------------------------------------------------------------------------


def test_sse_renderer_and_exception_mapping() -> None:
    renderer = ServerSentEventRenderer()
    assert renderer.render(None) == b""
    assert renderer.render(b"raw") == b"raw"
    assert renderer.render("event: ping\n\n") == b"event: ping\n\n"
    assert renderer.render(["a", "b"]) == b"ab"
    assert renderer.render({"k": "v"}) == b'data: {"k": "v"}\n\n'

    assert map_exception_to_http(AuthError("nope"))[0] == 401
    assert map_exception_to_http(ForbiddenError("denied"))[0] == 403
    assert map_exception_to_http(RecordNotFoundError("missing"))[0] == 404
    assert map_exception_to_http(ValueError("bad"))[0] == 400
    assert map_exception_to_http(RuntimeError("boom"))[0] == 500


def test_standalone_asgi_full_lifecycle(
    asgi_call: ASGICaller,
    tenant_a_token: str,
    tenant_b_token: str,
) -> None:
    auth_a = {"Authorization": f"Bearer {tenant_a_token}"}
    auth_b = {"Authorization": f"Bearer {tenant_b_token}"}

    # Healthz is public
    status, _, body = asgi_call("GET", f"{ENDPOINT_PATH}/healthz")
    assert status == 200
    health = json.loads(body.decode("utf-8"))
    assert health["feature_id"] == FEATURE_ID
    assert health["status"] == "ok"

    # Unauthenticated request -> 401
    status_401, _, _ = asgi_call("GET", ENDPOINT_PATH)
    assert status_401 == 401

    # POST create with Idempotency-Key -> 201
    payload = _sample_v2_payload()
    status_create, _, body_create = asgi_call(
        "POST",
        ENDPOINT_PATH,
        body=payload,
        headers={**auth_a, "Idempotency-Key": "asgi-idem-1"},
    )
    assert status_create == 201
    created = json.loads(body_create.decode("utf-8"))
    record_id = created["record_id"]
    assert created["cloudevent"]["specversion"] == "1.0"
    assert created["cloudevent"]["type"] == CLOUDEVENT_TYPE

    # Replay -> 200 + X-Idempotent-Replay header
    status_replay, hdrs_replay, body_replay = asgi_call(
        "POST",
        ENDPOINT_PATH,
        body=payload,
        headers={**auth_a, "Idempotency-Key": "asgi-idem-1"},
    )
    assert status_replay == 200
    assert hdrs_replay.get("x-idempotent-replay") == "true"
    assert json.loads(body_replay.decode("utf-8"))["record_id"] == record_id

    # Conflict -> 409
    status_409, _, _ = asgi_call(
        "POST",
        ENDPOINT_PATH,
        body=_sample_v2_payload(workload_id="conflict-worker"),
        headers={**auth_a, "Idempotency-Key": "asgi-idem-1"},
    )
    assert status_409 == 409

    # GET list -> 200
    status_list, _, body_list = asgi_call("GET", ENDPOINT_PATH, headers=auth_a)
    assert status_list == 200
    assert json.loads(body_list.decode("utf-8"))["count"] == 1

    # GET SSE stream -> 200 text/event-stream
    status_sse, hdrs_sse, body_sse = asgi_call(
        "GET",
        ENDPOINT_PATH,
        headers={**auth_a, "Accept": "text/event-stream"},
    )
    assert status_sse == 200
    assert "text/event-stream" in hdrs_sse.get("content-type", "")
    sse_text = body_sse.decode("utf-8")
    assert f"event: {CLOUDEVENT_TYPE}" in sse_text
    assert record_id in sse_text

    # GET detail & v1 ABI projection -> 200
    status_det, _, body_det = asgi_call("GET", f"{ENDPOINT_PATH}/{record_id}", headers=auth_a)
    assert status_det == 200
    assert json.loads(body_det.decode("utf-8"))["record_id"] == record_id

    status_v1, _, body_v1 = asgi_call(
        "GET",
        f"{ENDPOINT_PATH}/{record_id}",
        headers=auth_a,
        query_string="abi_version=1.0.0",
    )
    assert status_v1 == 200
    assert json.loads(body_v1.decode("utf-8"))["token_count"] == 25_000

    # GET verify -> 200 valid=True
    status_ver, _, body_ver = asgi_call("GET", f"{ENDPOINT_PATH}/{record_id}/verify", headers=auth_a)
    assert status_ver == 200
    assert json.loads(body_ver.decode("utf-8"))["valid"] is True

    # Cross-tenant IDOR -> 403
    status_idor, _, _ = asgi_call("GET", f"{ENDPOINT_PATH}/{record_id}", headers=auth_b)
    assert status_idor == 403

    # Unknown record -> 404, malformed JSON -> 400
    status_404, _, _ = asgi_call("GET", f"{ENDPOINT_PATH}/umr-does-not-exist", headers=auth_a)
    assert status_404 == 404

    status_400, _, _ = asgi_call("POST", ENDPOINT_PATH, body=b"{bad-json", headers=auth_a)
    assert status_400 == 400


# ---------------------------------------------------------------------------
# 10. DRF ViewSet, URL patterns & drf-spectacular OpenAPI schema
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not HAS_DRF, reason="Django REST Framework not installed")
def test_drf_viewset_and_urls(
    service: UsageMeteringBillingPipelineService,
    tenant_a_token: str,
    tenant_b_token: str,
) -> None:
    from rest_framework.test import APIRequestFactory  # noqa: PLC0415

    factory = APIRequestFactory()
    patterns = get_urlpatterns(service=service)
    assert len(patterns) == 4

    list_create_view = UsageMeteringBillingPipelineViewSet.as_view(
        {"get": "list", "post": "create"},
        service=service,
    )
    detail_view = UsageMeteringBillingPipelineViewSet.as_view({"get": "retrieve"}, service=service)
    verify_view = UsageMeteringBillingPipelineViewSet.as_view({"get": "verify"}, service=service)
    healthz_view = UsageMeteringBillingPipelineViewSet.as_view({"get": "healthz"}, service=service)

    # Healthz
    req_h = factory.get("/healthz/")
    resp_h = healthz_view(req_h)
    assert resp_h.status_code == 200
    assert resp_h.data["feature_id"] == FEATURE_ID

    # Create
    req_post = factory.post(
        "/",
        data=_sample_v2_payload(),
        format="json",
        HTTP_AUTHORIZATION=f"Bearer {tenant_a_token}",
        HTTP_IDEMPOTENCY_KEY="drf-idem-1",
    )
    resp_post = list_create_view(req_post)
    assert resp_post.status_code == 201
    record_id = resp_post.data["record_id"]

    # List & SSE
    req_list = factory.get("/", HTTP_AUTHORIZATION=f"Bearer {tenant_a_token}")
    resp_list = list_create_view(req_list)
    assert resp_list.status_code == 200
    assert resp_list.data["count"] == 1

    req_sse = factory.get("/?stream=1", HTTP_AUTHORIZATION=f"Bearer {tenant_a_token}")
    resp_sse = list_create_view(req_sse)
    assert resp_sse.status_code == 200
    assert CLOUDEVENT_TYPE in str(resp_sse.data)

    # Retrieve & Verify
    req_det = factory.get(f"/{record_id}/", HTTP_AUTHORIZATION=f"Bearer {tenant_a_token}")
    resp_det = detail_view(req_det, record_id=record_id)
    assert resp_det.status_code == 200

    req_ver = factory.get(f"/{record_id}/verify/", HTTP_AUTHORIZATION=f"Bearer {tenant_a_token}")
    resp_ver = verify_view(req_ver, record_id=record_id)
    assert resp_ver.status_code == 200
    assert resp_ver.data["valid"] is True

    # Cross-tenant IDOR via DRF -> 403
    req_idor = factory.get(f"/{record_id}/", HTTP_AUTHORIZATION=f"Bearer {tenant_b_token}")
    resp_idor = detail_view(req_idor, record_id=record_id)
    assert resp_idor.status_code == 403


@pytest.mark.skipif(not (HAS_DRF and HAS_SPECTACULAR), reason="drf-spectacular not installed")
def test_drf_spectacular_schema_generation() -> None:
    from drf_spectacular.generators import SchemaGenerator  # noqa: PLC0415

    generator = SchemaGenerator(patterns=get_urlpatterns())
    schema = generator.get_schema(request=None, public=True)
    assert isinstance(schema, dict)
    assert "paths" in schema
    assert len(schema["paths"]) >= 3


def test_local_rbac_policy_direct_checks() -> None:
    policy = LocalRBACPolicy()
    principal = Principal(subject="u1", tenant_id="t1", roles=("billing_admin",))
    policy.authorize(principal, Permission.USAGE_ADMIN, target_tenant_id="t1")
    with pytest.raises(ForbiddenError):
        policy.assert_tenant_access(principal, "t2")
