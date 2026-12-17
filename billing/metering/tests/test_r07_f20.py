"""Comprehensive test suite for R07-F20 Stripe/Usage Metering & Self-Serve Billing."""

from __future__ import annotations

import json
import time
import importlib
import importlib.util
from datetime import UTC, datetime
from typing import Any

import pytest

from .. import (
    api as api_module,
    urls as urls_module,
)
from ..api import ASGIApp, ServerSentEventRenderer, format_sse_frame, format_sse_stream
from ..auth import AuthenticationError, HMACTokenAuthenticator, TenantIsolationError
from ..contracts import (
    API_ENDPOINT,
    CANONICAL_OWNER,
    CLOUDEVENT_TYPE,
    ENTITLEMENT_CACHE_SLA_MS,
    FEATURE_ID,
    OTEL_CONTRACT,
    SQLITE_AUDIT_TABLE_NAME,
    SQLITE_TABLE_NAME,
    BillingRole,
    BillingWindowGranularity,
    MeterDimension,
    PlanTier,
    StripeSyncStatus,
    SubscriptionStatus,
    build_cloud_event,
)
from ..stripe_usage_metering_self_serve_billing_adapter import InMemoryStripeBillingAdapter, SQLiteFallbackStateStore
from ..stripe_usage_metering_self_serve_billing_schema import (
    EntitlementCheckRequest,
    PlanChangeRequest,
    UsageRecordInput,
)
from ..stripe_usage_metering_self_serve_billing_service import (
    IdempotencyConflictError,
    StripeUsageMeteringSelfServeBillingService,
    compute_billing_window,
)
from .conftest import call_asgi_app


def test_canonical_contracts_and_metadata() -> None:
    """Verify canonical R07-F20 contract constants and CloudEvent envelope."""
    assert FEATURE_ID == "R07-F20"
    assert CANONICAL_OWNER == "OWN-14"
    assert OTEL_CONTRACT == "contracts.telemetry.otel.v1"
    assert API_ENDPOINT == "/api/v2/open_notion/stripe-usage-metering-self-serve-billing"
    assert CLOUDEVENT_TYPE == "com.strataiq.r07.stripe_usage_metering_self_serve_billing.v1"
    assert SQLITE_TABLE_NAME == "open_notion_billing_entitlements_f20"

    event = build_cloud_event(subject="tenant/t1/usage/api_requests", data={"quantity": 42})
    assert event.specversion == "1.0"
    assert event.type == CLOUDEVENT_TYPE
    assert event.feature_id == FEATURE_ID
    assert event.canonical_owner == CANONICAL_OWNER
    assert event.otel_contract == OTEL_CONTRACT


def test_windowed_usage_aggregation_hourly_daily_monthly(
    billing_service: StripeUsageMeteringSelfServeBillingService,
) -> None:
    """Verify hourly, daily, and monthly window computation and bucket accumulation."""
    ts_one = datetime(2026, 12, 18, 10, 15, 0, tzinfo=UTC)
    ts_two = datetime(2026, 12, 18, 10, 45, 0, tzinfo=UTC)
    ts_next_hour = datetime(2026, 12, 18, 11, 5, 0, tzinfo=UTC)

    h_start, h_end = compute_billing_window(ts_one, BillingWindowGranularity.HOURLY)
    assert h_start == datetime(2026, 12, 18, 10, 0, 0, tzinfo=UTC)
    assert h_end == datetime(2026, 12, 18, 11, 0, 0, tzinfo=UTC)

    d_start, d_end = compute_billing_window(ts_one, BillingWindowGranularity.DAILY)
    assert d_start == datetime(2026, 12, 18, 0, 0, 0, tzinfo=UTC)
    assert d_end == datetime(2026, 12, 19, 0, 0, 0, tzinfo=UTC)

    m_start, m_end = compute_billing_window(ts_one, BillingWindowGranularity.MONTHLY)
    assert m_start == datetime(2026, 12, 1, 0, 0, 0, tzinfo=UTC)
    assert m_end == datetime(2027, 1, 1, 0, 0, 0, tzinfo=UTC)

    res1 = billing_service.record_usage(
        UsageRecordInput.model_validate(
            {
                "tenant_id": "tenant-alpha",
                "dimension": MeterDimension.API_REQUESTS.value,
                "quantity": 120.0,
                "window_granularity": BillingWindowGranularity.HOURLY.value,
                "timestamp": ts_one,
            }
        ),
        actor="user-alpha-admin",
    )
    res2 = billing_service.record_usage(
        UsageRecordInput.model_validate(
            {
                "tenant_id": "tenant-alpha",
                "dimension": MeterDimension.API_REQUESTS.value,
                "quantity": 80.0,
                "window_granularity": BillingWindowGranularity.HOURLY.value,
                "timestamp": ts_two,
            }
        ),
        actor="user-alpha-admin",
    )
    res3 = billing_service.record_usage(
        UsageRecordInput.model_validate(
            {
                "tenant_id": "tenant-alpha",
                "dimension": MeterDimension.API_REQUESTS.value,
                "quantity": 50.0,
                "window_granularity": BillingWindowGranularity.HOURLY.value,
                "timestamp": ts_next_hour,
            }
        ),
        actor="user-alpha-admin",
    )

    assert res1.bucket.bucket_id == res2.bucket.bucket_id
    assert res2.bucket.total_quantity == 200.0
    assert res2.bucket.record_count == 2
    assert res2.bucket.stripe_sync_status == StripeSyncStatus.SYNCED
    assert res3.bucket.bucket_id != res2.bucket.bucket_id
    assert res3.bucket.total_quantity == 50.0


def test_self_serve_plan_upgrades_and_entitlements(
    billing_service: StripeUsageMeteringSelfServeBillingService,
) -> None:
    """Verify FREE -> PRO -> ENTERPRISE self-serve upgrades update quotas and feature flags."""
    free_check = billing_service.check_entitlement(
        EntitlementCheckRequest.model_validate({"tenant_id": "tenant-alpha", "feature_flag": "sso"})
    )
    assert free_check.plan_tier == PlanTier.FREE
    assert free_check.allowed is False
    assert free_check.feature_enabled is False

    pro_change = billing_service.change_plan(
        PlanChangeRequest.model_validate({"tenant_id": "tenant-alpha", "target_tier": PlanTier.PRO.value}),
        actor="user-alpha-admin",
    )
    assert pro_change.previous_tier == PlanTier.FREE
    assert pro_change.entitlement.plan_tier == PlanTier.PRO
    assert pro_change.entitlement.monthly_price_cents == 4900
    assert pro_change.stripe_invoice_id is not None

    pro_audit_check = billing_service.check_entitlement(
        EntitlementCheckRequest.model_validate({"tenant_id": "tenant-alpha", "feature_flag": "audit_export"})
    )
    assert pro_audit_check.allowed is True
    assert pro_audit_check.feature_enabled is True

    ent_change = billing_service.change_plan(
        PlanChangeRequest.model_validate({"tenant_id": "tenant-alpha", "target_tier": PlanTier.ENTERPRISE.value}),
        actor="user-alpha-admin",
    )
    assert ent_change.previous_tier == PlanTier.PRO
    assert ent_change.entitlement.plan_tier == PlanTier.ENTERPRISE
    assert ent_change.entitlement.version == 3

    ent_sso_check = billing_service.check_entitlement(
        EntitlementCheckRequest.model_validate(
            {
                "tenant_id": "tenant-alpha",
                "feature_flag": "sso",
                "dimension": MeterDimension.AI_TOKENS.value,
                "requested_quantity": 1_000_000.0,
            }
        )
    )
    assert ent_sso_check.allowed is True
    assert ent_sso_check.quota_limit == 100_000_000.0


def test_cached_entitlement_check_under_10ms_sla(
    billing_service: StripeUsageMeteringSelfServeBillingService,
) -> None:
    """Verify cached entitlement evaluations satisfy the <10ms SLA and enforce quotas."""
    billing_service.record_usage(
        UsageRecordInput.model_validate(
            {
                "tenant_id": "tenant-alpha",
                "dimension": MeterDimension.API_REQUESTS.value,
                "quantity": 9_500.0,
                "window_granularity": BillingWindowGranularity.MONTHLY.value,
            }
        )
    )

    req_ok = EntitlementCheckRequest.model_validate(
        {
            "tenant_id": "tenant-alpha",
            "dimension": MeterDimension.API_REQUESTS.value,
            "requested_quantity": 250.0,
            "window_granularity": BillingWindowGranularity.MONTHLY.value,
        }
    )
    # Warm cache
    first = billing_service.check_entitlement(req_ok)
    assert first.allowed is True
    assert first.remaining_quota == 500.0

    latencies: list[float] = []
    for _ in range(25):
        res = billing_service.check_entitlement(req_ok)
        assert res.cache_hit is True
        assert res.allowed is True
        latencies.append(res.evaluation_ms)

    assert max(latencies) < ENTITLEMENT_CACHE_SLA_MS

    req_exceed = EntitlementCheckRequest.model_validate(
        {
            "tenant_id": "tenant-alpha",
            "dimension": MeterDimension.API_REQUESTS.value,
            "requested_quantity": 600.0,
            "window_granularity": BillingWindowGranularity.MONTHLY.value,
        }
    )
    denied = billing_service.check_entitlement(req_exceed)
    assert denied.allowed is False
    assert "Quota exceeded" in denied.reason


def test_idempotency_replay_and_409_conflict(
    asgi_app: ASGIApp,
    tenant_a_token: str,
) -> None:
    """Verify exact Idempotency-Key replay returns cached result and conflicting payload returns 409."""
    headers = {
        "Authorization": f"Bearer {tenant_a_token}",
        "Idempotency-Key": "idem-usage-001",
    }
    payload = {
        "tenant_id": "tenant-alpha",
        "dimension": MeterDimension.AI_TOKENS.value,
        "quantity": 2500.0,
        "window_granularity": BillingWindowGranularity.DAILY.value,
    }

    status1, _, body1 = call_asgi_app(asgi_app, "POST", API_ENDPOINT, headers=headers, json_body=payload)
    assert status1 == 201
    data1 = json.loads(body1.decode("utf-8"))
    assert data1["replayed"] is False
    assert data1["bucket"]["total_quantity"] == 2500.0

    # Exact replay -> 200 and no double counting
    status2, _, body2 = call_asgi_app(asgi_app, "POST", API_ENDPOINT, headers=headers, json_body=payload)
    assert status2 == 200
    data2 = json.loads(body2.decode("utf-8"))
    assert data2["replayed"] is True
    assert data2["bucket"]["total_quantity"] == 2500.0

    # Conflicting payload with same Idempotency-Key -> 409
    conflict_payload = dict(payload)
    conflict_payload["quantity"] = 9999.0
    status3, _, body3 = call_asgi_app(asgi_app, "POST", API_ENDPOINT, headers=headers, json_body=conflict_payload)
    assert status3 == 409
    data3 = json.loads(body3.decode("utf-8"))
    assert data3["error"] == "idempotency_conflict"


def test_plan_change_idempotency_conflict(
    billing_service: StripeUsageMeteringSelfServeBillingService,
) -> None:
    """Verify plan change idempotency replay and conflict detection at service layer."""
    req = PlanChangeRequest.model_validate({"tenant_id": "tenant-alpha", "target_tier": PlanTier.PRO.value})
    first = billing_service.change_plan(req, idempotency_key="idem-plan-1")
    replay = billing_service.change_plan(req, idempotency_key="idem-plan-1")
    assert first.replayed is False
    assert replay.replayed is True
    assert replay.entitlement.version == first.entitlement.version

    conflict_req = PlanChangeRequest.model_validate(
        {"tenant_id": "tenant-alpha", "target_tier": PlanTier.ENTERPRISE.value}
    )
    with pytest.raises(IdempotencyConflictError):
        billing_service.change_plan(conflict_req, idempotency_key="idem-plan-1")


def test_auth_rbac_and_cross_tenant_idor_403(
    asgi_app: ASGIApp,
    authenticator: HMACTokenAuthenticator,
    tenant_a_token: str,
    tenant_a_viewer_token: str,
) -> None:
    """Verify 401 on missing/expired/invalid tokens and 403 on cross-tenant IDOR & RBAC violations."""
    # Missing auth -> 401
    status_no_auth, _, _ = call_asgi_app(asgi_app, "GET", API_ENDPOINT)
    assert status_no_auth == 401

    # Expired token -> 401
    expired_token = authenticator.issue_token(
        subject="expired-user",
        tenant_id="tenant-alpha",
        roles=[BillingRole.ADMIN],
        ttl_seconds=60,
        issued_at=int(time.time()) - 120,
    )
    with pytest.raises(AuthenticationError):
        authenticator.verify_token(expired_token)

    status_expired, _, _ = call_asgi_app(
        asgi_app, "GET", API_ENDPOINT, headers={"Authorization": f"Bearer {expired_token}"}
    )
    assert status_expired == 401

    # Tampered signature -> 401
    tampered = f"{tenant_a_token[:-4]}AAAA"
    status_tampered, _, _ = call_asgi_app(
        asgi_app, "GET", API_ENDPOINT, headers={"Authorization": f"Bearer {tampered}"}
    )
    assert status_tampered == 401

    # Cross-tenant IDOR on GET summary -> 403
    status_idor_get, _, body_idor = call_asgi_app(
        asgi_app,
        "GET",
        API_ENDPOINT,
        headers={"Authorization": f"Bearer {tenant_a_token}"},
        query_string="tenant_id=tenant-beta",
    )
    assert status_idor_get == 403
    assert json.loads(body_idor.decode("utf-8"))["error"] == "tenant_idor_forbidden"

    # Cross-tenant IDOR on POST usage -> 403
    status_idor_post, _, _ = call_asgi_app(
        asgi_app,
        "POST",
        API_ENDPOINT,
        headers={"Authorization": f"Bearer {tenant_a_token}"},
        json_body={
            "tenant_id": "tenant-beta",
            "dimension": MeterDimension.API_REQUESTS.value,
            "quantity": 10.0,
        },
    )
    assert status_idor_post == 403

    # Viewer cannot mutate usage or change plan -> 403
    status_viewer_post, _, _ = call_asgi_app(
        asgi_app,
        "POST",
        API_ENDPOINT,
        headers={"Authorization": f"Bearer {tenant_a_viewer_token}"},
        json_body={
            "tenant_id": "tenant-alpha",
            "dimension": MeterDimension.API_REQUESTS.value,
            "quantity": 5.0,
        },
    )
    assert status_viewer_post == 403

    # Viewer can read summary -> 200
    status_viewer_get, _, _ = call_asgi_app(
        asgi_app,
        "GET",
        API_ENDPOINT,
        headers={"Authorization": f"Bearer {tenant_a_viewer_token}"},
    )
    assert status_viewer_get == 200

    # Direct TenantIsolationError check
    principal = authenticator.verify_token(tenant_a_token)
    with pytest.raises(TenantIsolationError):
        authenticator.enforce_tenant_isolation(principal, "tenant-beta")


def test_audit_trail_sha256_chain_and_tamper_detection(
    billing_service: StripeUsageMeteringSelfServeBillingService,
    sqlite_store: SQLiteFallbackStateStore,
    asgi_app: ASGIApp,
    tenant_a_token: str,
) -> None:
    """Verify SHA-256 hash-chained audit trail passes when intact and detects SQLite tampering."""
    billing_service.record_usage(
        UsageRecordInput.model_validate(
            {
                "tenant_id": "tenant-alpha",
                "dimension": MeterDimension.EVENTS_INGESTED.value,
                "quantity": 500.0,
            }
        ),
        actor="user-alpha-admin",
    )
    billing_service.change_plan(
        PlanChangeRequest.model_validate({"tenant_id": "tenant-alpha", "target_tier": PlanTier.PRO.value}),
        actor="user-alpha-admin",
    )

    status_ok, _, body_ok = call_asgi_app(
        asgi_app,
        "GET",
        f"{API_ENDPOINT}/audit/verify",
        headers={"Authorization": f"Bearer {tenant_a_token}"},
    )
    assert status_ok == 200
    ok_report = json.loads(body_ok.decode("utf-8"))
    assert ok_report["valid"] is True
    assert ok_report["checked_entries"] == 2

    # Tamper with first audit entry directly in SQLite
    entries = billing_service.list_audit_entries("tenant-alpha")
    target_seq = entries[0].sequence
    sqlite_store.connection.execute(
        f"UPDATE {SQLITE_AUDIT_TABLE_NAME} SET payload_hash = ? WHERE sequence = ?",
        ("f" * 64, target_seq),
    )
    sqlite_store.connection.commit()

    tampered_report = billing_service.verify_audit_integrity(tenant_id="tenant-alpha")
    assert tampered_report.valid is False
    assert tampered_report.broken_at_sequence == target_seq


def test_degraded_fallback_mode_and_stripe_recovery_replay(
    billing_service: StripeUsageMeteringSelfServeBillingService,
    stripe_adapter: InMemoryStripeBillingAdapter,
    asgi_app: ASGIApp,
    tenant_a_token: str,
) -> None:
    """Verify SQLite fallback & local entitlement enforcement during Stripe outage, then sync replay."""
    stripe_adapter.set_available(False)

    # Health reports degraded
    h_status, _, h_body = call_asgi_app(asgi_app, "GET", f"{API_ENDPOINT}/health")
    assert h_status == 200
    assert json.loads(h_body.decode("utf-8"))["status"] == "degraded"

    # Usage ingestion succeeds in degraded fallback mode
    u_status, _, u_body = call_asgi_app(
        asgi_app,
        "POST",
        API_ENDPOINT,
        headers={"Authorization": f"Bearer {tenant_a_token}"},
        json_body={
            "tenant_id": "tenant-alpha",
            "dimension": MeterDimension.STORAGE_GB.value,
            "quantity": 2.0,
            "window_granularity": BillingWindowGranularity.MONTHLY.value,
        },
    )
    assert u_status == 201
    u_data = json.loads(u_body.decode("utf-8"))
    assert u_data["degraded_mode"] is True
    assert u_data["bucket"]["stripe_sync_status"] == StripeSyncStatus.PENDING_FALLBACK.value

    # Self-serve plan change still works locally in degraded mode
    p_status, _, p_body = call_asgi_app(
        asgi_app,
        "POST",
        f"{API_ENDPOINT}/plan",
        headers={"Authorization": f"Bearer {tenant_a_token}"},
        json_body={"tenant_id": "tenant-alpha", "target_tier": PlanTier.PRO.value},
    )
    assert p_status == 200
    p_data = json.loads(p_body.decode("utf-8"))
    assert p_data["degraded_mode"] is True
    assert p_data["entitlement"]["subscription_status"] == SubscriptionStatus.DEGRADED_LOCAL.value

    # Local cached entitlement check still enforces PRO quotas
    c_status, _, c_body = call_asgi_app(
        asgi_app,
        "POST",
        f"{API_ENDPOINT}/entitlements/check",
        headers={"Authorization": f"Bearer {tenant_a_token}"},
        json_body={
            "tenant_id": "tenant-alpha",
            "dimension": MeterDimension.STORAGE_GB.value,
            "requested_quantity": 50.0,
        },
    )
    assert c_status == 200
    c_data = json.loads(c_body.decode("utf-8"))
    assert c_data["allowed"] is True
    assert c_data["degraded_mode"] is True

    # Recover Stripe and replay queued buckets
    stripe_adapter.set_available(True)
    s_status, _, s_body = call_asgi_app(
        asgi_app,
        "POST",
        f"{API_ENDPOINT}/sync",
        headers={"Authorization": f"Bearer {tenant_a_token}"},
        json_body={"tenant_id": "tenant-alpha"},
    )
    assert s_status == 200
    s_data = json.loads(s_body.decode("utf-8"))
    assert s_data["replayed_count"] == 1
    assert s_data["pending_sync_count"] == 0
    assert len(stripe_adapter.list_synced_usage_records()) == 1


def test_sse_streaming_otel_metrics_and_not_found_routes(
    asgi_app: ASGIApp,
    tenant_a_token: str,
) -> None:
    """Verify SSE CloudEvents stream, OTel metrics snapshot, SSE renderer, and 404 handling."""
    auth_headers = {"Authorization": f"Bearer {tenant_a_token}"}

    # Emit one usage event
    status_post, _, _ = call_asgi_app(
        asgi_app,
        "POST",
        API_ENDPOINT,
        headers=auth_headers,
        json_body={
            "tenant_id": "tenant-alpha",
            "dimension": MeterDimension.ACTIVE_SEATS.value,
            "quantity": 2.0,
        },
    )
    assert status_post == 201

    # SSE stream returns text/event-stream with CloudEvents 1.0 payload
    sse_status, sse_headers, sse_body = call_asgi_app(asgi_app, "GET", f"{API_ENDPOINT}/events", headers=auth_headers)
    assert sse_status == 200
    assert "text/event-stream" in sse_headers["content-type"]
    sse_text = sse_body.decode("utf-8")
    assert f"event: {CLOUDEVENT_TYPE}" in sse_text
    assert '"specversion":"1.0"' in sse_text or '"specversion": "1.0"' in sse_text

    # OTel metrics endpoint
    m_status, _, m_body = call_asgi_app(asgi_app, "GET", f"{API_ENDPOINT}/metrics", headers=auth_headers)
    assert m_status == 200
    m_data = json.loads(m_body.decode("utf-8"))
    assert m_data["contract"] == OTEL_CONTRACT
    assert m_data["counters"]["usage_records_ingested"] >= 1

    # Unknown route -> 404
    nf_status, _, _ = call_asgi_app(asgi_app, "GET", "/api/v2/unknown-route")
    assert nf_status == 404
    nf_sub_status, _, _ = call_asgi_app(asgi_app, "GET", f"{API_ENDPOINT}/does-not-exist", headers=auth_headers)
    assert nf_sub_status == 404

    # ServerSentEventRenderer unit check
    renderer = ServerSentEventRenderer()
    assert renderer.media_type == "text/event-stream"
    ev = build_cloud_event(subject="tenant/t1/test", data={"ok": True})
    frame = format_sse_frame(ev)
    assert renderer.render(frame) == frame.encode("utf-8")
    assert renderer.render(b"raw") == b"raw"
    assert renderer.render(None) == b""
    assert "keep-alive" in format_sse_stream([])


def test_drf_viewset_and_spectacular_integration(
    billing_service: StripeUsageMeteringSelfServeBillingService,
    tenant_a_token: str,
) -> None:
    """Verify DRF ViewSet actions, URL router, and drf-spectacular OpenAPI schema when installed."""
    has_django = importlib.util.find_spec("django") is not None
    has_drf = importlib.util.find_spec("rest_framework") is not None
    if not (has_django and has_drf):
        pytest.skip("Django and/or djangorestframework not installed in this environment")

    from django.conf import settings  # noqa: PLC0415

    if not settings.configured:
        installed_apps = [
            "django.contrib.contenttypes",
            "django.contrib.auth",
            "rest_framework",
        ]
        rest_conf: dict[str, Any] = {}
        if importlib.util.find_spec("drf_spectacular") is not None:
            installed_apps.append("drf_spectacular")
            rest_conf["DEFAULT_SCHEMA_CLASS"] = "drf_spectacular.openapi.AutoSchema"
        settings.configure(
            DEBUG=True,
            SECRET_KEY="r07-f20-test-secret",
            ROOT_URLCONF=urls_module.__name__,
            ALLOWED_HOSTS=["*"],
            INSTALLED_APPS=installed_apps,
            REST_FRAMEWORK=rest_conf,
        )
        import django  # noqa: PLC0415

        django.setup()

    reloaded_api = importlib.reload(api_module)
    reloaded_urls = importlib.reload(urls_module)

    assert reloaded_api.DRF_AVAILABLE is True
    assert reloaded_api.StripeUsageMeteringBillingViewSet is not None
    assert len(reloaded_urls.get_urlpatterns()) > 0

    from rest_framework.test import APIRequestFactory  # noqa: PLC0415

    factory = APIRequestFactory()
    viewset_cls = reloaded_api.StripeUsageMeteringBillingViewSet
    original_service = viewset_cls.service
    viewset_cls.service = billing_service
    auth_header = f"Bearer {tenant_a_token}"

    try:
        create_view = viewset_cls.as_view({"post": "create"})
        req_create = factory.post(
            "/",
            {
                "tenant_id": "tenant-alpha",
                "dimension": MeterDimension.API_REQUESTS.value,
                "quantity": 75.0,
            },
            format="json",
            HTTP_AUTHORIZATION=auth_header,
            HTTP_IDEMPOTENCY_KEY="drf-idem-1",
        )
        resp_create = create_view(req_create)
        assert resp_create.status_code == 201

        list_view = viewset_cls.as_view({"get": "list"})
        req_list = factory.get("/", HTTP_AUTHORIZATION=auth_header)
        resp_list = list_view(req_list)
        assert resp_list.status_code == 200
        assert resp_list.data["tenant_id"] == "tenant-alpha"

        plan_view = viewset_cls.as_view({"post": "change_plan"})
        req_plan = factory.post(
            "/plan",
            {"tenant_id": "tenant-alpha", "target_tier": PlanTier.PRO.value},
            format="json",
            HTTP_AUTHORIZATION=auth_header,
        )
        resp_plan = plan_view(req_plan)
        assert resp_plan.status_code == 200
        assert resp_plan.data["entitlement"]["plan_tier"] == PlanTier.PRO.value

        check_view = viewset_cls.as_view({"post": "check_entitlement"})
        req_check = factory.post(
            "/entitlements/check",
            {
                "tenant_id": "tenant-alpha",
                "dimension": MeterDimension.API_REQUESTS.value,
                "requested_quantity": 25.0,
            },
            format="json",
            HTTP_AUTHORIZATION=auth_header,
        )
        resp_check = check_view(req_check)
        assert resp_check.status_code == 200
        assert resp_check.data["allowed"] is True

        audit_view = viewset_cls.as_view({"get": "verify_audit"})
        req_audit = factory.get("/audit/verify", HTTP_AUTHORIZATION=auth_header)
        resp_audit = audit_view(req_audit)
        assert resp_audit.status_code == 200
        assert resp_audit.data["valid"] is True

        metrics_view = viewset_cls.as_view({"get": "metrics"})
        req_metrics = factory.get("/metrics", HTTP_AUTHORIZATION=auth_header)
        resp_metrics = metrics_view(req_metrics)
        assert resp_metrics.status_code == 200
        assert resp_metrics.data["contract"] == OTEL_CONTRACT

        events_view = viewset_cls.as_view({"get": "stream_events"})
        req_events = factory.get("/events", HTTP_AUTHORIZATION=auth_header)
        resp_events = events_view(req_events)
        assert resp_events.status_code == 200

        if reloaded_api.SPECTACULAR_AVAILABLE:
            from drf_spectacular.generators import SchemaGenerator  # noqa: PLC0415

            generator = SchemaGenerator(patterns=reloaded_urls.urlpatterns)
            schema = generator.get_schema(request=None, public=True)
            assert isinstance(schema, dict)
            assert "paths" in schema
            assert len(schema["paths"]) > 0
    finally:
        viewset_cls.service = original_service
