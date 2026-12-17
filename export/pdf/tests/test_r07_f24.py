"""Comprehensive tests for R07-F24 (R01 Deterministic PDF & Branded Report Export)."""

from __future__ import annotations

import base64
import asyncio
import importlib
from typing import Any

import pytest

from ..api import AsgiApp, ServerSentEventRenderer
from ..auth import HmacTokenAuthenticator, Permission, Role, enforce_permission, enforce_tenant_access
from ..contracts import (
    ADAPTER_MODE,
    AUDIT_TABLE_NAME,
    CLOUDEVENT_TYPE,
    CONTRACT_ID,
    ENDPOINT_PATH,
    FEATURE_ID,
    OWNER_ID,
    OWNERSHIP_TIER,
    PRIMARY_TABLE_NAME,
    RENDER_SLA_P95_MS,
    AstNode,
    AuthenticationError,
    AuthorizationError,
    ExportJobStatus,
    PageOrientation,
    PageSize,
    PdfConformance,
    PdfExportRequest,
    RendererMode,
    RendererUnavailableError,
    TenantIsolationError,
    ValidationDomainError,
)
from ..r01_deterministic_pdf_branded_report_export_adapter import R01PdfRendererAdapter, SQLiteFallbackStateStore
from ..r01_deterministic_pdf_branded_report_export_schema import (
    DeterministicHtmlSerializer,
    sanitize_color,
    sanitize_font_family,
    sanitize_text,
    sanitize_url,
)
from ..r01_deterministic_pdf_branded_report_export_service import R01PdfExportService
from .conftest import invoke_asgi


def test_contract_constants_and_health_endpoint(asgi_app: AsgiApp) -> None:
    """Verify R07-F24 contract metadata and unauthenticated health endpoint."""
    assert FEATURE_ID == "R07-F24"
    assert CONTRACT_ID == "contracts.pdf.render.http.v1"
    assert OWNER_ID == "R01"
    assert ADAPTER_MODE == "THIN-ADAPTER"
    assert OWNERSHIP_TIER == "OWN-01"
    assert ENDPOINT_PATH == "/api/v2/open_notion/r01-deterministic-pdf-branded-report-export"
    assert CLOUDEVENT_TYPE == "com.strataiq.r07.r01_deterministic_pdf_branded_report_export.v1"
    assert PRIMARY_TABLE_NAME == "open_notion_document_export_jobs_f24"

    resp = invoke_asgi(asgi_app, method="GET", path=f"{ENDPOINT_PATH}/health")
    assert resp.status == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["feature_id"] == FEATURE_ID
    assert body["contract_id"] == CONTRACT_ID
    assert body["primary_table"] == PRIMARY_TABLE_NAME
    assert body["cloudevent_type"] == CLOUDEVENT_TYPE
    assert body["sla_target_p95_ms"] == RENDER_SLA_P95_MS


def test_deterministic_ast_to_html_sanitization_and_identical_pdf_sha256(
    service: R01PdfExportService,
    authenticator: HmacTokenAuthenticator,
    sample_export_payload: dict[str, Any],
) -> None:
    """Identical AST + branding must produce identical HTML and PDF/A SHA-256 digests with XSS stripped."""
    malicious_payload = dict(sample_export_payload)
    malicious_payload["ast"] = [
        {
            "node_type": "heading",
            "level": 1,
            "text": "Overview <script>alert('xss')</script> Summary",
        },
        {
            "node_type": "paragraph",
            "text": "Click <iframe src='evil'></iframe> <img src=x onerror=alert(1)> javascript:alert(2)",
        },
        {
            "node_type": "image",
            "attributes": {"src": "javascript:alert(1)", "alt": "Blocked Image"},
        },
        {
            "node_type": "list",
            "attributes": {"ordered": "true"},
            "children": [{"node_type": "list_item", "text": "Ordered item"}],
        },
        {"node_type": "custom_span", "text": "Fallback inline text"},
    ]
    malicious_payload["branding"] = {
        "brand_name": "Acme <script>bad()</script>",
        "logo_url": "javascript:alert(9)",
        "primary_color": "red;url(javascript:alert(1))",
        "accent_color": "#00FFAA",
        "font_family": "Arial; } body { display:none; }",
        "header_text": "Safe Header",
        "footer_text": "Safe Footer",
        "show_page_numbers": True,
    }

    req = PdfExportRequest.model_validate(malicious_payload)
    principal = authenticator.verify_token(
        authenticator.issue_token(actor_id="alice", tenant_id="tenant-alpha", roles=(Role.EXPORTER,))
    )

    job_1, ce_1, replay_1 = service.create_export(principal, req)
    job_2, ce_2, replay_2 = service.create_export(principal, req)

    assert replay_1 is False
    assert replay_2 is False
    assert job_1.job_id != job_2.job_id
    assert job_1.ast_canonical_sha256 == job_2.ast_canonical_sha256
    assert job_1.html_sha256 == job_2.html_sha256
    assert job_1.pdf_sha256 == job_2.pdf_sha256
    assert job_1.pdf_base64 == job_2.pdf_base64
    assert ce_1.type == CLOUDEVENT_TYPE
    assert ce_2.data["pdf_sha256"] == job_1.pdf_sha256

    html_out = job_1.sanitized_html.lower()
    assert "<script" not in html_out
    assert "<iframe" not in html_out
    assert "onerror=" not in html_out
    assert "javascript:" not in html_out
    assert "#1e293b" in html_out
    assert "#00ffaa" in html_out
    assert "inter, helvetica, arial, sans-serif" in html_out

    altered = dict(malicious_payload)
    altered["branding"] = dict(malicious_payload["branding"], accent_color="#112233")
    req_altered = PdfExportRequest.model_validate(altered)
    job_3, _, _ = service.create_export(principal, req_altered)
    assert job_3.pdf_sha256 != job_1.pdf_sha256


def test_sanitizer_helpers_and_ast_node_limit() -> None:
    """Verify sanitizer edge cases and MAX_AST_NODES protection."""
    assert "<script" not in sanitize_text("<script>evil()</script>hello").lower()
    assert sanitize_color("#abc", "#000000") == "#ABC"
    assert sanitize_color("not-a-color", "#1E293B") == "#1E293B"
    assert sanitize_url("https://example.com/logo.png") == "https://example.com/logo.png"
    assert sanitize_url("javascript:alert(1)") is None
    assert sanitize_url(None) is None
    assert sanitize_font_family("Roboto, sans-serif") == "Roboto, sans-serif"
    assert sanitize_font_family("Roboto; color:red") == "Inter, Helvetica, Arial, sans-serif"

    serializer = DeterministicHtmlSerializer()
    too_many_nodes = [AstNode(node_type="paragraph", text="x") for _ in range(5001)]
    oversized = PdfExportRequest(document_id="doc-big", title="Too Big", ast=too_many_nodes)
    with pytest.raises(ValidationDomainError):
        serializer.serialize(oversized)


def test_p95_render_sla_under_900ms(
    service: R01PdfExportService,
    authenticator: HmacTokenAuthenticator,
    sample_export_payload: dict[str, Any],
) -> None:
    """Run 25 deterministic PDF/A renders and assert P95 latency stays strictly below 900ms."""
    principal = authenticator.verify_token(
        authenticator.issue_token(actor_id="perf-user", tenant_id="tenant-perf", roles=(Role.ADMIN,))
    )
    req = PdfExportRequest.model_validate(sample_export_payload)
    digests: set[str] = set()

    for _ in range(25):
        job, _, _ = service.create_export(principal, req)
        assert job.sla_met is True
        assert job.render_duration_ms < RENDER_SLA_P95_MS
        digests.add(job.pdf_sha256)

    assert len(digests) == 1
    metrics = service.get_metrics_snapshot(principal)
    assert metrics.total_exports == 25
    assert metrics.render_p95_ms < RENDER_SLA_P95_MS
    assert metrics.sla_compliance_ratio == 1.0


def test_degraded_fallback_and_remote_r01_modes(
    authenticator: HmacTokenAuthenticator,
    sample_export_payload: dict[str, Any],
) -> None:
    """Verify remote R01 success, remote failure -> local deterministic %PDF- fallback, and strict 503."""
    principal = authenticator.verify_token(
        authenticator.issue_token(actor_id="ops", tenant_id="tenant-r01", roles=(Role.ADMIN,))
    )
    req = PdfExportRequest.model_validate(sample_export_payload)

    def _failing_transport(_payload: dict[str, Any]) -> bytes:
        raise ConnectionError("R01 Chromium pool unreachable")

    fallback_service = R01PdfExportService(
        renderer=R01PdfRendererAdapter(http_transport=_failing_transport, allow_fallback=True),
        authenticator=authenticator,
    )
    degraded_job, _, _ = fallback_service.create_export(principal, req)
    assert degraded_job.renderer_mode == RendererMode.LOCAL_FALLBACK
    assert degraded_job.status == ExportJobStatus.DEGRADED_COMPLETED
    pdf_bytes = base64.b64decode(degraded_job.pdf_base64)
    assert pdf_bytes.startswith(b"%PDF-1.4")
    assert b"pdfaid:part" in pdf_bytes
    assert pdf_bytes.rstrip().endswith(b"%%EOF")

    strict_service = R01PdfExportService(
        renderer=R01PdfRendererAdapter(http_transport=_failing_transport, allow_fallback=False),
        authenticator=authenticator,
    )
    with pytest.raises(RendererUnavailableError) as exc_info:
        strict_service.create_export(principal, req)
    assert exc_info.value.status_code == 503

    remote_pdf = b"%PDF-1.7\n%R01-REMOTE\n%%EOF\n"
    remote_service = R01PdfExportService(
        renderer=R01PdfRendererAdapter(http_transport=lambda _p: remote_pdf, allow_fallback=True),
        authenticator=authenticator,
    )
    remote_job, _, _ = remote_service.create_export(principal, req)
    assert remote_job.renderer_mode == RendererMode.REMOTE_R01
    assert remote_job.status == ExportJobStatus.COMPLETED
    assert base64.b64decode(remote_job.pdf_base64) == remote_pdf

    long_payload = dict(sample_export_payload)
    long_payload["ast"] = [{"node_type": "paragraph", "text": f"Line {i}"} for i in range(60)]
    long_payload["options"] = {
        "conformance": PdfConformance.PDFA_3B.value,
        "page_size": PageSize.LETTER.value,
        "orientation": PageOrientation.LANDSCAPE.value,
        "margin_mm": 12,
        "include_toc": False,
        "deterministic_timestamp": "2026-06-15T12:30:00Z",
    }
    long_job, _, _ = fallback_service.create_export(principal, PdfExportRequest.model_validate(long_payload))
    assert long_job.page_count >= 2
    assert b"<pdfaid:part>3</pdfaid:part>" in base64.b64decode(long_job.pdf_base64)


def test_idempotency_replay_and_409_conflict_via_asgi(
    asgi_app: AsgiApp,
    tenant_a_token: str,
    sample_export_payload: dict[str, Any],
) -> None:
    """Exact idempotent replay returns HTTP 200 cached job; conflicting payload returns HTTP 409."""
    headers = {"Authorization": f"Bearer {tenant_a_token}", "Idempotency-Key": "idem-q4-001"}

    first = invoke_asgi(asgi_app, method="POST", path=ENDPOINT_PATH, headers=headers, body=sample_export_payload)
    assert first.status == 201
    assert first.headers["x-idempotent-replay"] == "false"
    first_data = first.json()

    replay = invoke_asgi(asgi_app, method="POST", path=ENDPOINT_PATH, headers=headers, body=sample_export_payload)
    assert replay.status == 200
    assert replay.headers["x-idempotent-replay"] == "true"
    replay_data = replay.json()
    assert replay_data["job_id"] == first_data["job_id"]
    assert replay_data["pdf_sha256"] == first_data["pdf_sha256"]
    assert replay_data["idempotent_replay"] is True

    conflicting_payload = dict(sample_export_payload, title="Tampered Conflicting Title")
    conflict = invoke_asgi(asgi_app, method="POST", path=ENDPOINT_PATH, headers=headers, body=conflicting_payload)
    assert conflict.status == 409
    assert conflict.json()["error"] == "idempotency_conflict"

    metrics_resp = invoke_asgi(
        asgi_app,
        method="GET",
        path=f"{ENDPOINT_PATH}/metrics",
        headers={"Authorization": f"Bearer {tenant_a_token}"},
    )
    assert metrics_resp.status == 200
    metrics = metrics_resp.json()
    assert metrics["idempotent_replays"] == 1
    assert metrics["idempotency_conflicts"] == 1


def test_auth_rbac_and_cross_tenant_idor_403(
    asgi_app: AsgiApp,
    authenticator: HmacTokenAuthenticator,
    tenant_a_token: str,
    tenant_b_token: str,
    viewer_token: str,
    sample_export_payload: dict[str, Any],
) -> None:
    """Verify HMAC auth failures (401), RBAC denial (403), and cross-tenant IDOR blocking (403)."""
    unauth = invoke_asgi(asgi_app, method="GET", path=ENDPOINT_PATH)
    assert unauth.status == 401

    expired = authenticator.issue_token(actor_id="old", tenant_id="t1", roles=(Role.ADMIN,), ttl_seconds=-100, now=1000)
    with pytest.raises(AuthenticationError):
        authenticator.verify_token(expired, now=2000)
    with pytest.raises(AuthenticationError):
        authenticator.verify_token(f"{tenant_a_token}tampered")
    with pytest.raises(AuthenticationError):
        authenticator.authenticate_authorization_header("Basic abc")

    viewer_create = invoke_asgi(
        asgi_app,
        method="POST",
        path=ENDPOINT_PATH,
        headers={"Authorization": f"Bearer {viewer_token}"},
        body=sample_export_payload,
    )
    assert viewer_create.status == 403
    assert viewer_create.json()["error"] == "authorization_denied"

    created = invoke_asgi(
        asgi_app,
        method="POST",
        path=ENDPOINT_PATH,
        headers={"Authorization": f"Bearer {tenant_a_token}"},
        body=sample_export_payload,
    )
    assert created.status == 201
    job_id = created.json()["job_id"]

    for target in (
        f"{ENDPOINT_PATH}/{job_id}",
        f"{ENDPOINT_PATH}/{job_id}/download",
        f"{ENDPOINT_PATH}/{job_id}/stream",
    ):
        idor = invoke_asgi(
            asgi_app,
            method="GET",
            path=target,
            headers={"Authorization": f"Bearer {tenant_b_token}"},
        )
        assert idor.status == 403
        assert idor.json()["error"] == "tenant_isolation_violation"

    principal_viewer = authenticator.verify_token(viewer_token)
    with pytest.raises(AuthorizationError):
        enforce_permission(principal_viewer, Permission.EXPORT_CREATE)
    with pytest.raises(TenantIsolationError):
        enforce_tenant_access(principal_viewer, "tenant-beta")


def test_hash_chained_audit_trail_and_tamper_detection(
    asgi_app: AsgiApp,
    store: SQLiteFallbackStateStore,
    tenant_a_token: str,
    auditor_token: str,
    sample_export_payload: dict[str, Any],
) -> None:
    """Verify hash-chained audit trail passes integrity check and detects SQLite tampering."""
    create_resp = invoke_asgi(
        asgi_app,
        method="POST",
        path=ENDPOINT_PATH,
        headers={"Authorization": f"Bearer {tenant_a_token}"},
        body=sample_export_payload,
    )
    assert create_resp.status == 201

    verify_ok = invoke_asgi(
        asgi_app,
        method="GET",
        path=f"{ENDPOINT_PATH}/audit/verify",
        headers={"Authorization": f"Bearer {auditor_token}"},
    )
    assert verify_ok.status == 200
    assert verify_ok.json()["valid"] is True
    assert verify_ok.json()["total_entries"] >= 1

    entries_resp = invoke_asgi(
        asgi_app,
        method="GET",
        path=f"{ENDPOINT_PATH}/audit/entries",
        headers={"Authorization": f"Bearer {auditor_token}"},
    )
    assert entries_resp.status == 200
    assert entries_resp.json()["count"] >= 1
    first_seq = entries_resp.json()["results"][0]["seq"]

    store.execute_raw_sql(
        f"UPDATE {AUDIT_TABLE_NAME} SET details_json = ? WHERE seq = ?",
        ('{"tampered":true}', first_seq),
    )

    verify_broken = invoke_asgi(
        asgi_app,
        method="GET",
        path=f"{ENDPOINT_PATH}/audit/verify",
        headers={"Authorization": f"Bearer {auditor_token}"},
    )
    assert verify_broken.status == 200
    broken_body = verify_broken.json()
    assert broken_body["valid"] is False
    assert broken_body["broken_at_seq"] == first_seq


def test_asgi_download_sse_list_lifespan_and_error_paths(
    asgi_app: AsgiApp,
    tenant_a_token: str,
    sample_export_payload: dict[str, Any],
) -> None:
    """Exercise ASGI download, SSE streaming, list, 400/404/405/422 errors, and lifespan."""
    auth_hdr = {"Authorization": f"Bearer {tenant_a_token}"}

    created = invoke_asgi(asgi_app, method="POST", path=ENDPOINT_PATH, headers=auth_hdr, body=sample_export_payload)
    assert created.status == 201
    job_id = created.json()["job_id"]
    pdf_sha256 = created.json()["pdf_sha256"]

    listed = invoke_asgi(asgi_app, method="GET", path=ENDPOINT_PATH, headers=auth_hdr, query_string="limit=10&offset=0")
    assert listed.status == 200
    assert listed.json()["count"] == 1

    fetched = invoke_asgi(asgi_app, method="GET", path=f"{ENDPOINT_PATH}/{job_id}", headers=auth_hdr)
    assert fetched.status == 200
    assert fetched.json()["pdf_sha256"] == pdf_sha256

    download = invoke_asgi(asgi_app, method="GET", path=f"{ENDPOINT_PATH}/{job_id}/download", headers=auth_hdr)
    assert download.status == 200
    assert download.headers["content-type"] == "application/pdf"
    assert download.headers["x-pdf-sha256"] == pdf_sha256
    assert download.body.startswith(b"%PDF-1.4")

    stream = invoke_asgi(asgi_app, method="GET", path=f"{ENDPOINT_PATH}/{job_id}/stream", headers=auth_hdr)
    assert stream.status == 200
    assert "text/event-stream" in stream.headers["content-type"]
    sse_text = stream.body.decode("utf-8")
    assert "event: export.status" in sse_text
    assert "event: export.artifact" in sse_text
    assert CLOUDEVENT_TYPE in sse_text
    assert "event: export.complete" in sse_text

    assert invoke_asgi(asgi_app, method="GET", path="/api/v2/unknown", headers=auth_hdr).status == 404
    assert invoke_asgi(asgi_app, method="GET", path=f"{ENDPOINT_PATH}/missing-id", headers=auth_hdr).status == 404
    assert invoke_asgi(asgi_app, method="DELETE", path=ENDPOINT_PATH, headers=auth_hdr).status == 405
    assert invoke_asgi(asgi_app, method="POST", path=ENDPOINT_PATH, headers=auth_hdr, body=b"{bad json").status == 400
    assert invoke_asgi(asgi_app, method="POST", path=ENDPOINT_PATH, headers=auth_hdr, body={"title": "x"}).status == 422

    events_in = iter([{"type": "lifespan.startup"}, {"type": "lifespan.shutdown"}])
    events_out: list[str] = []

    async def _receive() -> dict[str, Any]:
        return next(events_in)

    async def _send(msg: dict[str, Any]) -> None:
        events_out.append(str(msg["type"]))

    async def _invoke_lifespan() -> None:
        await asgi_app({"type": "lifespan"}, _receive, _send)

    asyncio.run(_invoke_lifespan())
    assert events_out == ["lifespan.startup.complete", "lifespan.shutdown.complete"]


def test_sse_renderer_and_drf_spectacular_integration(
    service: R01PdfExportService,
    tenant_a_token: str,
    sample_export_payload: dict[str, Any],
) -> None:
    """Test ServerSentEventRenderer directly and DRF + drf-spectacular ViewSet when installed."""
    renderer = ServerSentEventRenderer()
    assert renderer.media_type == "text/event-stream"
    assert renderer.render(None) == b""
    assert renderer.render(b"raw") == b"raw"
    assert renderer.render("event: ping\n\n") == b"event: ping\n\n"
    assert renderer.render(["a", "b"]) == b"ab"
    assert b"data:" in renderer.render({"ok": True})

    try:
        django = importlib.import_module("django")
        django_conf = importlib.import_module("django.conf")
        importlib.import_module("rest_framework")
    except ImportError:
        pytest.skip("Django/DRF not installed in current environment")

    if not django_conf.settings.configured:
        django_conf.settings.configure(
            SECRET_KEY="test-r07-f24-secret",
            DEBUG=True,
            ALLOWED_HOSTS=["*"],
            INSTALLED_APPS=[
                "django.contrib.contenttypes",
                "django.contrib.auth",
                "rest_framework",
            ],
            REST_FRAMEWORK={
                "DEFAULT_SCHEMA_CLASS": "drf_spectacular.openapi.AutoSchema",
                "UNAUTHENTICATED_USER": None,
            },
            ROOT_URLCONF=__name__,
        )
        django.setup()

    api_mod = importlib.reload(importlib.import_module("..api", package=__package__))
    urls_mod = importlib.reload(importlib.import_module("..urls", package=__package__))
    drf_test = importlib.import_module("rest_framework.test")

    assert api_mod.DRF_AVAILABLE is True
    patterns = urls_mod.get_urlpatterns(service=service)
    assert len(patterns) == 1

    factory = drf_test.APIRequestFactory()
    view_create = api_mod.R01PdfExportViewSet.as_view({"post": "create"}, service=service)
    req = factory.post(
        ENDPOINT_PATH,
        data=sample_export_payload,
        format="json",
        HTTP_AUTHORIZATION=f"Bearer {tenant_a_token}",
        HTTP_IDEMPOTENCY_KEY="drf-idem-1",
    )
    resp = view_create(req)
    assert resp.status_code == 201
    job_id = resp.data["job_id"]

    view_stream = api_mod.R01PdfExportViewSet.as_view({"get": "stream"}, service=service)
    stream_req = factory.get(
        f"{ENDPOINT_PATH}/{job_id}/stream",
        HTTP_AUTHORIZATION=f"Bearer {tenant_a_token}",
        HTTP_ACCEPT="text/event-stream",
    )
    stream_resp = view_stream(stream_req, pk=job_id)
    assert stream_resp.status_code == 200

    if api_mod.SPECTACULAR_AVAILABLE:
        spec_generators = importlib.import_module("drf_spectacular.generators")
        generator = spec_generators.SchemaGenerator(patterns=patterns)
        schema = generator.get_schema(request=None, public=True)
        assert isinstance(schema, dict)
        assert "paths" in schema
        assert any("r01-deterministic-pdf-branded-report-export" in p for p in schema["paths"])
