from __future__ import annotations

import hmac
import json
import time
import base64
import hashlib
import importlib
from typing import Any

import pytest

from pydantic import ValidationError as PydanticValidationError

from analytics.bi.api import ServerSentEventRenderer
from analytics.bi.auth import AuthTokenManager, Permission, Role, enforce_permission, enforce_tenant_access
from analytics.bi.contracts import (
    ADAPTER_MODE,
    API_BASE_PATH,
    CLOUDEVENT_TYPE,
    EMBED_JWT_CONTRACT,
    FEATURE_ID,
    MAX_EMBED_JWT_TTL_SECONDS,
    OWNER_ID,
    OWNERSHIP_CONTRACT,
    PRIMARY_TABLE_NAME,
    WIDGET_RENDER_P95_SLA_MS,
    AuthenticationError,
    AuthorizationError,
    EmbedSigningAlgorithm,
    EmbedTokenMintRequest,
    EmbedTokenVerifyRequest,
    EngineHealthStatus,
    ReportScheduleCreateRequest,
    ReportScheduleUpdateRequest,
    ScheduleStatus,
    TenantIsolationError,
    WidgetRenderRequest,
    WidgetType,
)
from analytics.bi.r37_embedded_analytics_executive_dashboards_adapter import (
    EmbedJWTKeyProvider,
    R37BIEngineAdapter,
    SQLiteFallbackStateStore,
)
from analytics.bi.r37_embedded_analytics_executive_dashboards_schema import ALL_SQLITE_DDL, get_contract_schema_bundle
from analytics.bi.r37_embedded_analytics_executive_dashboards_service import R37EmbeddedAnalyticsService
from analytics.bi.tests.conftest import ASGIRequester


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def test_contract_constants_and_schema_bundle() -> None:
    bundle = get_contract_schema_bundle()
    assert bundle["feature_id"] == FEATURE_ID == "R07-F23"
    assert bundle["owner"] == OWNER_ID == "R37"
    assert bundle["ownership_contract"] == OWNERSHIP_CONTRACT == "OWN-15"
    assert bundle["adapter_mode"] == ADAPTER_MODE == "THIN-ADAPTER"
    assert bundle["embed_jwt_contract"] == EMBED_JWT_CONTRACT == "contracts.bi.embed.jwt.v1"
    assert bundle["api_base_path"] == API_BASE_PATH
    assert bundle["cloudevent_type"] == CLOUDEVENT_TYPE
    assert bundle["primary_table"] == PRIMARY_TABLE_NAME == "open_notion_report_schedules_f23"
    assert bundle["max_embed_jwt_ttl_seconds"] == MAX_EMBED_JWT_TTL_SECONDS == 900
    assert bundle["widget_render_p95_sla_ms"] == WIDGET_RENDER_P95_SLA_MS == 250.0
    assert len(ALL_SQLITE_DDL) == 4
    assert "EmbedTokenMintRequest" in bundle["schemas"]
    assert "ReportScheduleRecord" in bundle["schemas"]


def test_auth_token_issue_verify_and_rbac(auth_manager: AuthTokenManager) -> None:
    now = int(time.time())
    token = auth_manager.issue_token(
        subject="analyst-1",
        tenant_id="tenant-alpha",
        roles=[Role.ANALYST],
        ttl_seconds=600,
        now=now,
    )
    principal = auth_manager.authenticate_header(f"Bearer {token}", now=now + 10)
    assert principal.subject == "analyst-1"
    assert principal.tenant_id == "tenant-alpha"
    assert principal.has_permission(Permission.MINT_EMBED_JWT)
    assert not principal.has_permission(Permission.VERIFY_AUDIT)

    with pytest.raises(AuthorizationError):
        enforce_permission(principal, Permission.VERIFY_AUDIT)

    with pytest.raises(TenantIsolationError):
        enforce_tenant_access(principal, "tenant-beta", resource_label="schedule")

    with pytest.raises(AuthenticationError):
        auth_manager.verify_token(token, now=now + 601)

    with pytest.raises(AuthenticationError):
        auth_manager.verify_token(f"{token}tampered", now=now + 10)

    with pytest.raises(AuthenticationError):
        auth_manager.authenticate_header(None)

    with pytest.raises(AuthenticationError):
        auth_manager.authenticate_header("Basic abc123")


def test_embed_jwt_mint_verify_rs256_and_hs256_and_rls_and_expiry(
    jwt_provider: EmbedJWTKeyProvider,
) -> None:
    now = int(time.time())
    req_rs256 = EmbedTokenMintRequest.model_validate(
        {
            "dashboard_id": "exec-board-q4",
            "allowed_widget_ids": ["kpi_arr", "ts_mrr"],
            "ttl_seconds": 600,
            "algorithm": EmbedSigningAlgorithm.RS256.value,
            "rls_workspace_id": "ws-emea",
            "rls_region": "eu-west-1",
            "allowed_department_ids": ["finance", "revops"],
        }
    )
    minted = jwt_provider.mint_token(
        tenant_id="tenant-alpha",
        actor_subject="exec-alice",
        request=req_rs256,
        now=now,
    )
    header_json = json.loads(base64.urlsafe_b64decode(minted.token.split(".")[0] + "===").decode("utf-8"))
    assert "kid" in header_json
    assert header_json["kid"] == minted.kid
    assert header_json["cty"] == EMBED_JWT_CONTRACT
    assert minted.claims.rls.tenant_id == "tenant-alpha"
    assert "workspace_id = 'ws-emea'" in minted.claims.rls.row_filter_expression
    assert "department_id IN ('finance', 'revops')" in minted.claims.rls.row_filter_expression

    verified = jwt_provider.verify_token(
        minted.token,
        expected_tenant_id="tenant-alpha",
        expected_dashboard_id="exec-board-q4",
        required_widget_id="kpi_arr",
        now=now + 60,
    )
    assert verified.valid is True
    assert verified.remaining_ttl_seconds == 540

    # Widget not in allowlist must be rejected
    bad_widget = jwt_provider.verify_token(
        minted.token,
        expected_tenant_id="tenant-alpha",
        expected_dashboard_id="exec-board-q4",
        required_widget_id="secret_hr_widget",
        now=now + 60,
    )
    assert bad_widget.valid is False
    assert bad_widget.reason is not None and "allowlist" in bad_widget.reason

    # Dashboard mismatch must be rejected
    bad_dash = jwt_provider.verify_token(
        minted.token,
        expected_tenant_id="tenant-alpha",
        expected_dashboard_id="other-dashboard",
        now=now + 60,
    )
    assert bad_dash.valid is False

    # Expired token must be rejected
    expired = jwt_provider.verify_token(minted.token, expected_tenant_id="tenant-alpha", now=now + 601)
    assert expired.valid is False
    assert expired.reason is not None and "expired" in expired.reason.lower()

    # HS256 fallback provider and strict >15m TTL enforcement
    hs_provider = EmbedJWTKeyProvider(hmac_secret="test-hs256-fallback-secret-2026", enable_rs256=False)
    assert hs_provider.rs256_available is False
    minted_hs = hs_provider.mint_token(
        tenant_id="tenant-alpha",
        actor_subject="exec-alice",
        request=req_rs256,
        now=now,
    )
    assert minted_hs.algorithm == EmbedSigningAlgorithm.HS256
    assert hs_provider.verify_token(minted_hs.token, expected_tenant_id="tenant-alpha", now=now + 10).valid is True

    # > 900 seconds rejected at request validation
    with pytest.raises(PydanticValidationError):
        EmbedTokenMintRequest.model_validate(
            {
                "dashboard_id": "exec-board-q4",
                "allowed_widget_ids": ["kpi_arr"],
                "ttl_seconds": 901,
            }
        )

    # Crafted HS256 token violating exp - iat > 900 must be rejected during verify
    header = {"alg": "HS256", "typ": "JWT", "kid": "r37-hs256-v1", "cty": EMBED_JWT_CONTRACT}
    claims = minted_hs.claims.model_dump(mode="json")
    claims["exp"] = claims["iat"] + 1800
    h_b64 = _b64url(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    p_b64 = _b64url(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    sig = hmac.new(
        b"test-hs256-fallback-secret-2026",
        f"{h_b64}.{p_b64}".encode("ascii"),
        hashlib.sha256,
    ).digest()
    crafted = f"{h_b64}.{p_b64}.{_b64url(sig)}"
    ttl_check = hs_provider.verify_token(crafted, expected_tenant_id="tenant-alpha", now=now + 10)
    assert ttl_check.valid is False
    assert ttl_check.reason is not None and "900s" in ttl_check.reason


def test_report_schedule_crud_and_sqlite_persistence(
    asgi_request: ASGIRequester,
    tenant_a_token: str,
    state_store: SQLiteFallbackStateStore,
) -> None:
    create_resp = asgi_request(
        "POST",
        API_BASE_PATH,
        token=tenant_a_token,
        body={
            "name": "Executive Weekly ARR Digest",
            "dashboard_id": "exec-board-q4",
            "widget_ids": ["kpi_arr", "exec_summary"],
            "frequency": "weekly",
            "cron_expression": "0 9 * * 1",
            "delivery_channel": "email",
            "recipients": ["cfo@acme.io"],
        },
    )
    assert create_resp.status_code == 201
    created = create_resp.json()
    schedule_id = created["schedule_id"]
    assert created["tenant_id"] == "tenant-alpha"
    assert created["status"] == ScheduleStatus.ACTIVE.value
    assert state_store.count_schedules("tenant-alpha") == 1

    list_resp = asgi_request("GET", API_BASE_PATH, token=tenant_a_token)
    assert list_resp.status_code == 200
    assert len(list_resp.json()["results"]) == 1

    get_resp = asgi_request("GET", f"{API_BASE_PATH}/{schedule_id}", token=tenant_a_token)
    assert get_resp.status_code == 200
    assert get_resp.json()["name"] == "Executive Weekly ARR Digest"

    patch_resp = asgi_request(
        "PATCH",
        f"{API_BASE_PATH}/{schedule_id}",
        token=tenant_a_token,
        body={"status": "paused", "name": "Executive Paused Digest"},
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["status"] == "paused"
    assert patch_resp.json()["name"] == "Executive Paused Digest"

    del_resp = asgi_request("DELETE", f"{API_BASE_PATH}/{schedule_id}", token=tenant_a_token)
    assert del_resp.status_code == 200
    assert del_resp.json()["deleted"] is True

    missing_resp = asgi_request("GET", f"{API_BASE_PATH}/{schedule_id}", token=tenant_a_token)
    assert missing_resp.status_code == 404


def test_widget_render_p95_sla_and_metrics(
    asgi_request: ASGIRequester,
    tenant_a_token: str,
) -> None:
    widget_types = [
        ("w_kpi", WidgetType.KPI_CARD.value),
        ("w_ts", WidgetType.TIME_SERIES.value),
        ("w_funnel", WidgetType.FUNNEL.value),
        ("w_cohort", WidgetType.COHORT_TABLE.value),
        ("w_exec", WidgetType.EXECUTIVE_SUMMARY.value),
    ]
    mint_resp = asgi_request(
        "POST",
        f"{API_BASE_PATH}/embed-tokens",
        token=tenant_a_token,
        body={
            "dashboard_id": "exec-board-q4",
            "allowed_widget_ids": [item[0] for item in widget_types],
            "ttl_seconds": 300,
        },
    )
    assert mint_resp.status_code == 201
    embed_token = mint_resp.json()["token"]

    verify_resp = asgi_request(
        "POST",
        f"{API_BASE_PATH}/embed-tokens/verify",
        token=tenant_a_token,
        body={
            "token": embed_token,
            "expected_dashboard_id": "exec-board-q4",
            "required_widget_id": "w_kpi",
        },
    )
    assert verify_resp.status_code == 200
    assert verify_resp.json()["valid"] is True

    for widget_id, widget_type in widget_types * 4:
        render_resp = asgi_request(
            "POST",
            f"{API_BASE_PATH}/widgets/render",
            token=tenant_a_token,
            body={
                "embed_token": embed_token,
                "dashboard_id": "exec-board-q4",
                "widget_id": widget_id,
                "widget_type": widget_type,
                "filters": {"quarter": "2026-Q4"},
            },
        )
        assert render_resp.status_code == 200
        payload = render_resp.json()
        assert payload["within_sla"] is True
        assert payload["render_ms"] < WIDGET_RENDER_P95_SLA_MS
        assert payload["served_from_fallback"] is False

    metrics_resp = asgi_request("GET", f"{API_BASE_PATH}/metrics", token=tenant_a_token)
    assert metrics_resp.status_code == 200
    metrics = metrics_resp.json()
    assert metrics["total_widgets_rendered"] == 20
    assert metrics["p95_render_ms"] < WIDGET_RENDER_P95_SLA_MS
    assert metrics["sla_compliant"] is True


def test_cross_tenant_idor_returns_403_and_viewer_rbac(
    asgi_request: ASGIRequester,
    tenant_a_token: str,
    tenant_b_token: str,
    viewer_token: str,
) -> None:
    create_resp = asgi_request(
        "POST",
        API_BASE_PATH,
        token=tenant_a_token,
        body={
            "name": "Tenant Alpha Secret Board",
            "dashboard_id": "dash-alpha",
            "widget_ids": ["w1"],
        },
    )
    assert create_resp.status_code == 201
    schedule_id = create_resp.json()["schedule_id"]

    # Cross-tenant GET/PATCH/DELETE must return HTTP 403
    assert asgi_request("GET", f"{API_BASE_PATH}/{schedule_id}", token=tenant_b_token).status_code == 403
    assert (
        asgi_request(
            "PATCH",
            f"{API_BASE_PATH}/{schedule_id}",
            token=tenant_b_token,
            body={"name": "Hijacked"},
        ).status_code
        == 403
    )
    assert asgi_request("DELETE", f"{API_BASE_PATH}/{schedule_id}", token=tenant_b_token).status_code == 403

    # Cross-tenant embed JWT render must return HTTP 403
    mint_a = asgi_request(
        "POST",
        f"{API_BASE_PATH}/embed-tokens",
        token=tenant_a_token,
        body={"dashboard_id": "dash-alpha", "allowed_widget_ids": ["w1"], "ttl_seconds": 300},
    )
    assert mint_a.status_code == 201
    cross_render = asgi_request(
        "POST",
        f"{API_BASE_PATH}/widgets/render",
        token=tenant_b_token,
        body={
            "embed_token": mint_a.json()["token"],
            "dashboard_id": "dash-alpha",
            "widget_id": "w1",
        },
    )
    assert cross_render.status_code == 403

    # Viewer lacks MANAGE_SCHEDULES permission -> 403
    viewer_create = asgi_request(
        "POST",
        API_BASE_PATH,
        token=viewer_token,
        body={"name": "Unauthorized Schedule", "dashboard_id": "dash-alpha", "widget_ids": ["w1"]},
    )
    assert viewer_create.status_code == 403


def test_idempotency_replay_and_409_conflict(
    asgi_request: ASGIRequester,
    tenant_a_token: str,
) -> None:
    body = {
        "name": "Idempotent Schedule",
        "dashboard_id": "dash-idem",
        "widget_ids": ["w_kpi"],
    }
    first = asgi_request(
        "POST",
        API_BASE_PATH,
        token=tenant_a_token,
        headers={"Idempotency-Key": "idem-sched-001"},
        body=body,
    )
    assert first.status_code == 201

    replay = asgi_request(
        "POST",
        API_BASE_PATH,
        token=tenant_a_token,
        headers={"Idempotency-Key": "idem-sched-001"},
        body=body,
    )
    assert replay.status_code == 201
    assert replay.json()["schedule_id"] == first.json()["schedule_id"]

    conflict = asgi_request(
        "POST",
        API_BASE_PATH,
        token=tenant_a_token,
        headers={"Idempotency-Key": "idem-sched-001"},
        body={**body, "name": "Different Payload Name"},
    )
    assert conflict.status_code == 409

    # Also test idempotency on embed-tokens endpoint
    mint_body = {"dashboard_id": "dash-idem", "allowed_widget_ids": ["w_kpi"], "ttl_seconds": 300}
    m1 = asgi_request(
        "POST",
        f"{API_BASE_PATH}/embed-tokens",
        token=tenant_a_token,
        headers={"Idempotency-Key": "idem-tok-001"},
        body=mint_body,
    )
    m2 = asgi_request(
        "POST",
        f"{API_BASE_PATH}/embed-tokens",
        token=tenant_a_token,
        headers={"Idempotency-Key": "idem-tok-001"},
        body=mint_body,
    )
    assert m1.status_code == 201 and m2.status_code == 201
    assert m1.json()["token"] == m2.json()["token"]

    metrics = asgi_request("GET", f"{API_BASE_PATH}/metrics", token=tenant_a_token).json()
    assert metrics["idempotency_hits"] == 2
    assert metrics["idempotency_conflicts"] == 1


def test_audit_hash_chain_verification_and_tamper_detection(
    asgi_request: ASGIRequester,
    tenant_a_token: str,
    state_store: SQLiteFallbackStateStore,
) -> None:
    asgi_request(
        "POST",
        API_BASE_PATH,
        token=tenant_a_token,
        body={"name": "Audit Schedule 1", "dashboard_id": "dash-aud", "widget_ids": ["w1"]},
    )
    asgi_request(
        "POST",
        f"{API_BASE_PATH}/embed-tokens",
        token=tenant_a_token,
        body={"dashboard_id": "dash-aud", "allowed_widget_ids": ["w1"], "ttl_seconds": 300},
    )

    clean_resp = asgi_request("GET", f"{API_BASE_PATH}/audit/verify", token=tenant_a_token)
    assert clean_resp.status_code == 200
    clean = clean_resp.json()
    assert clean["valid"] is True
    assert clean["total_entries"] >= 2
    assert clean["broken_at_seq"] is None

    # Directly tamper with SQLite row 1 to verify SHA-256 hash-chain detects it
    state_store.connection.execute("UPDATE open_notion_audit_chain_f23 SET action = 'tampered.action' WHERE seq = 1")
    state_store.connection.commit()

    tampered_resp = asgi_request("GET", f"{API_BASE_PATH}/audit/verify", token=tenant_a_token)
    assert tampered_resp.status_code == 200
    tampered = tampered_resp.json()
    assert tampered["valid"] is False
    assert tampered["broken_at_seq"] == 1
    assert "tamper" in str(tampered["reason"]).lower()


def test_degraded_fallback_mode_sqlite_and_widget_cache(
    asgi_request: ASGIRequester,
    tenant_a_token: str,
    bi_engine: R37BIEngineAdapter,
) -> None:
    mint_resp = asgi_request(
        "POST",
        f"{API_BASE_PATH}/embed-tokens",
        token=tenant_a_token,
        body={"dashboard_id": "dash-fb", "allowed_widget_ids": ["w_warm", "w_cold"], "ttl_seconds": 300},
    )
    embed_token = mint_resp.json()["token"]

    # Warm the SQLite widget cache while engine is healthy
    warm_render = asgi_request(
        "POST",
        f"{API_BASE_PATH}/widgets/render",
        token=tenant_a_token,
        body={"embed_token": embed_token, "dashboard_id": "dash-fb", "widget_id": "w_warm"},
    )
    assert warm_render.status_code == 200
    assert warm_render.json()["served_from_fallback"] is False

    # Simulate R37 BI engine outage
    bi_engine.set_health_status(EngineHealthStatus.UNAVAILABLE)
    health_resp = asgi_request("GET", f"{API_BASE_PATH}/health")
    assert health_resp.status_code == 200
    assert health_resp.json()["status"] == "degraded"

    # Schedule creation persists to SQLite with degraded_mode=True
    sched_resp = asgi_request(
        "POST",
        API_BASE_PATH,
        token=tenant_a_token,
        body={"name": "Outage Schedule", "dashboard_id": "dash-fb", "widget_ids": ["w_warm"]},
    )
    assert sched_resp.status_code == 201
    assert sched_resp.json()["degraded_mode"] is True
    assert sched_resp.json()["status"] == ScheduleStatus.DEGRADED.value

    # Warm widget served from SQLite widget cache fallback
    fb_warm = asgi_request(
        "POST",
        f"{API_BASE_PATH}/widgets/render",
        token=tenant_a_token,
        body={"embed_token": embed_token, "dashboard_id": "dash-fb", "widget_id": "w_warm"},
    )
    assert fb_warm.status_code == 200
    assert fb_warm.json()["served_from_fallback"] is True
    assert fb_warm.json()["data"]["fallback_source"] == "sqlite_widget_cache"

    # Cold widget served from synthetic degraded fallback
    fb_cold = asgi_request(
        "POST",
        f"{API_BASE_PATH}/widgets/render",
        token=tenant_a_token,
        body={"embed_token": embed_token, "dashboard_id": "dash-fb", "widget_id": "w_cold"},
    )
    assert fb_cold.status_code == 200
    assert fb_cold.json()["served_from_fallback"] is True
    assert fb_cold.json()["data"]["fallback_source"] == "synthetic_empty_snapshot"


def test_sse_renderer_and_cloudevents_stream(
    asgi_request: ASGIRequester,
    tenant_a_token: str,
) -> None:
    renderer = ServerSentEventRenderer()
    assert renderer.media_type == "text/event-stream"
    assert renderer.render(b"raw") == b"raw"
    assert renderer.render("data: ok\n\n") == b"data: ok\n\n"
    assert b'"hello"' in renderer.render({"hello": "world"})
    assert b"data: 1" in renderer.render(["data: 1\n\n"])

    # Empty stream emits heartbeat
    hb_resp = asgi_request("GET", f"{API_BASE_PATH}/events/stream", token=tenant_a_token)
    assert hb_resp.status_code == 200
    assert "text/event-stream" in hb_resp.headers["content-type"]
    assert CLOUDEVENT_TYPE in hb_resp.text

    # Trigger an event and verify CloudEvent 1.0 SSE frame
    asgi_request(
        "POST",
        API_BASE_PATH,
        token=tenant_a_token,
        body={"name": "SSE Trigger Schedule", "dashboard_id": "dash-sse", "widget_ids": ["w1"]},
    )
    stream_resp = asgi_request("GET", f"{API_BASE_PATH}/events/stream", token=tenant_a_token)
    assert stream_resp.status_code == 200
    assert f"event: {CLOUDEVENT_TYPE}" in stream_resp.text
    assert '"specversion":"1.0"' in stream_resp.text
    assert '"tenantid":"tenant-alpha"' in stream_resp.text


def test_asgi_error_handling_routes(asgi_request: ASGIRequester, tenant_a_token: str) -> None:
    assert asgi_request("GET", "/unknown/path").status_code == 404
    assert asgi_request("GET", API_BASE_PATH).status_code == 401
    assert asgi_request("POST", API_BASE_PATH, token=tenant_a_token, body=b"{not-json").status_code == 400
    assert asgi_request("POST", API_BASE_PATH, token=tenant_a_token, body={"name": ""}).status_code == 422


def test_service_direct_methods_coverage(
    service: R37EmbeddedAnalyticsService,
    auth_manager: AuthTokenManager,
) -> None:
    token = auth_manager.issue_token(subject="admin-1", tenant_id="tenant-gamma", roles=[Role.ADMIN])
    principal = auth_manager.verify_token(token)
    sched = service.create_report_schedule(
        principal,
        ReportScheduleCreateRequest.model_validate(
            {"name": "Direct Schedule", "dashboard_id": "d1", "widget_ids": ["w1"]}
        ),
    )
    updated = service.update_report_schedule(
        principal,
        sched.schedule_id,
        ReportScheduleUpdateRequest.model_validate({"timezone": "America/New_York"}),
    )
    assert updated.timezone == "America/New_York"
    entries = service.list_audit_entries(principal)
    assert len(entries) >= 2
    events = service.list_cloud_events(principal)
    assert len(events) >= 2
    minted = service.mint_embed_token(
        principal,
        EmbedTokenMintRequest.model_validate({"dashboard_id": "d1", "allowed_widget_ids": ["w1"]}),
    )
    ver = service.verify_embed_token(
        principal,
        EmbedTokenVerifyRequest.model_validate({"token": minted.token, "expected_dashboard_id": "d1"}),
    )
    assert ver.valid is True
    rendered = service.render_widget(
        principal,
        WidgetRenderRequest.model_validate({"embed_token": minted.token, "dashboard_id": "d1", "widget_id": "w1"}),
    )
    assert rendered.within_sla is True


def test_drf_and_spectacular_integration_when_available() -> None:
    try:
        django_conf = importlib.import_module("django.conf")
        django_mod = importlib.import_module("django")
        importlib.import_module("rest_framework")
    except ImportError:
        pytest.skip("Django or DRF not installed in test environment")

    if not django_conf.settings.configured:
        installed_apps = [
            "django.contrib.contenttypes",
            "django.contrib.auth",
            "rest_framework",
        ]
        try:
            importlib.import_module("drf_spectacular")
            installed_apps.append("drf_spectacular")
        except ImportError:
            pass
        django_conf.settings.configure(
            SECRET_KEY="test-r07-f23-django-secret-key",
            DEBUG=True,
            ALLOWED_HOSTS=["*"],
            ROOT_URLCONF="analytics.bi.urls",
            INSTALLED_APPS=installed_apps,
            REST_FRAMEWORK={
                "DEFAULT_SCHEMA_CLASS": "drf_spectacular.openapi.AutoSchema",
            },
        )
        django_mod.setup()

    schema_mod = importlib.reload(
        importlib.import_module("analytics.bi.r37_embedded_analytics_executive_dashboards_schema")
    )
    api_mod = importlib.reload(importlib.import_module("analytics.bi.api"))
    urls_mod = importlib.reload(importlib.import_module("analytics.bi.urls"))

    assert schema_mod.DRF_SERIALIZERS_AVAILABLE is True
    assert api_mod.DRF_AVAILABLE is True
    assert len(urls_mod.urlpatterns) == 1

    drf_test = importlib.import_module("rest_framework.test")
    factory = drf_test.APIRequestFactory()
    svc = R37EmbeddedAnalyticsService()
    api_mod.set_default_service(svc)
    token = svc.auth_manager.issue_token(subject="drf-exec", tenant_id="tenant-drf", roles=[Role.EXECUTIVE])

    view = api_mod.R37EmbeddedAnalyticsViewSet.as_view({"get": "list", "post": "create"})
    post_req = factory.post(
        API_BASE_PATH,
        {"name": "DRF Schedule", "dashboard_id": "drf-dash", "widget_ids": ["w1"]},
        format="json",
        HTTP_AUTHORIZATION=f"Bearer {token}",
    )
    post_resp = view(post_req)
    assert post_resp.status_code == 201

    get_req = factory.get(API_BASE_PATH, HTTP_AUTHORIZATION=f"Bearer {token}")
    get_resp = view(get_req)
    assert get_resp.status_code == 200
    assert len(get_resp.data["results"]) == 1

    if api_mod.SPECTACULAR_AVAILABLE:
        generators = importlib.import_module("drf_spectacular.generators")
        generator = generators.SchemaGenerator(patterns=urls_mod.urlpatterns)
        openapi_schema: dict[str, Any] = generator.get_schema(request=None, public=True)
        assert "paths" in openapi_schema
        assert any("r37-embedded-analytics-executive-dashboards" in path for path in openapi_schema["paths"])
