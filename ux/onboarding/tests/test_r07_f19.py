from __future__ import annotations

import json
import importlib

import pytest

from .. import (
    api as onboarding_api,
    urls as onboarding_urls,
)
from ..api import ASGIApp, ServerSentEventRenderer
from ..auth import AuthPrincipal, HMACTokenAuthority, enforce_tenant_isolation, require_role
from ..contracts import (
    API_ENDPOINT,
    CANONICAL_OWNER,
    CLOUDEVENT_TYPE,
    CONTRACT_NAMESPACE,
    FEATURE_ID,
    LCP_SLA_BUDGET_MS,
    PRIMARY_TABLE,
    AuthenticationError,
    AuthorizationError,
    IdempotencyConflictError,
    ImportSourceFormat,
    InvalidStageTransitionError,
    LcpSlaBreachError,
    OnboardingStage,
    OperationErrorCode,
    PayloadValidationError,
    ResourceNotFoundError,
    Role,
    TemplateCategory,
    TenantIsolationError,
    is_valid_transition,
)
from ..zero_friction_importer_interactive_templates_adapter import (
    DeterministicContentImporter,
    ExternalImporterGateway,
    LocalFallbackTemplateCatalog,
    SQLiteFallbackStateStore,
)
from ..zero_friction_importer_interactive_templates_schema import (
    ActivateWorkspaceRequest,
    ConnectSourceRequest,
    ExecuteImportRequest,
    InteractiveTemplateSpec,
    NormalizedDocumentAST,
    SelectTemplateRequest,
    StartOnboardingRequest,
    TransitionRequest,
)
from ..zero_friction_importer_interactive_templates_service import ZeroFrictionOnboardingService
from .conftest import invoke_asgi


class _FailingExternalBackend:
    def parse_source(
        self,
        *,
        source_format: ImportSourceFormat,
        source_name: str,
        raw_content: str,
    ) -> NormalizedDocumentAST:
        raise ConnectionError("remote importer cluster unreachable")

    def list_templates(
        self,
        *,
        category: TemplateCategory | None = None,
    ) -> list[InteractiveTemplateSpec]:
        raise TimeoutError("remote template catalog timed out")


def test_contract_constants_and_stage_transitions() -> None:
    assert FEATURE_ID == "R07-F19"
    assert CANONICAL_OWNER == "R07"
    assert CONTRACT_NAMESPACE == "internal.core.v1"
    assert API_ENDPOINT == "/api/v2/open_notion/zero-friction-importer-interactive-templates"
    assert CLOUDEVENT_TYPE == "com.strataiq.r07.zero_friction_importer_interactive_templates.v1"
    assert PRIMARY_TABLE == "open_notion_onboarding_progress_f19"
    assert LCP_SLA_BUDGET_MS == 1200.0

    assert is_valid_transition(OnboardingStage.STARTED, OnboardingStage.SOURCE_CONNECTED)
    assert is_valid_transition(OnboardingStage.SOURCE_CONNECTED, OnboardingStage.TEMPLATE_SELECTED)
    assert is_valid_transition(OnboardingStage.TEMPLATE_SELECTED, OnboardingStage.IMPORTED)
    assert is_valid_transition(OnboardingStage.IMPORTED, OnboardingStage.ACTIVATED)
    assert not is_valid_transition(OnboardingStage.STARTED, OnboardingStage.IMPORTED)
    assert not is_valid_transition(OnboardingStage.ACTIVATED, OnboardingStage.STARTED)


def test_hmac_auth_validation_and_rbac(token_authority: HMACTokenAuthority) -> None:
    token = token_authority.mint_token(
        subject="editor@t1",
        tenant_id="tenant-1",
        role=Role.EDITOR,
        now=1_700_000_000,
        ttl_seconds=600,
    )
    principal = token_authority.authenticate_header(f"Bearer {token}", now=1_700_000_100)
    assert principal.subject == "editor@t1"
    assert principal.tenant_id == "tenant-1"
    assert principal.role == Role.EDITOR

    require_role(principal, Role.VIEWER)
    require_role(principal, Role.EDITOR)
    with pytest.raises(AuthorizationError):
        require_role(principal, Role.ADMIN)

    enforce_tenant_isolation(principal, "tenant-1")
    with pytest.raises(TenantIsolationError):
        enforce_tenant_isolation(principal, "tenant-2")

    with pytest.raises(AuthenticationError):
        token_authority.authenticate_header(None)
    with pytest.raises(AuthenticationError):
        token_authority.authenticate_header("Basic abc123")
    with pytest.raises(AuthenticationError):
        token_authority.verify_token("not.a.valid.jwt.token")
    with pytest.raises(AuthenticationError):
        token_authority.verify_token(token + "tampered", now=1_700_000_100)
    with pytest.raises(AuthenticationError):
        token_authority.verify_token(token, now=1_700_001_000)


def test_importer_normalizes_markdown_with_xss_sanitization() -> None:
    importer = DeterministicContentImporter()
    raw_md = (
        "# Product Launch Plan\n"
        "## Objectives\n"
        "- [x] Finalize onboarding flow\n"
        "- [ ] Ship <script>alert(1)</script>interactive templates\n"
        "- Follow up on javascript:alert(2) link\n"
        "1. First milestone\n"
        "> Quoted executive note\n"
        "---\n"
        "```python\n"
        "print('hello')\n"
        "```\n"
        "### Appendix\n"
        "Closing paragraph.\n"
    )
    ast = importer.parse(
        source_format=ImportSourceFormat.MARKDOWN,
        source_name="launch.md",
        raw_content=raw_md,
    )
    assert ast.title == "Product Launch Plan"
    assert ast.sanitized is True
    assert ast.stripped_unsafe_tokens >= 2
    block_types = [blk.block_type for blk in ast.blocks]
    assert "heading_1" in block_types
    assert "heading_2" in block_types
    assert "heading_3" in block_types
    assert "todo" in block_types
    assert "bullet_list_item" in block_types
    assert "numbered_list_item" in block_types
    assert "quote" in block_types
    assert "divider" in block_types
    assert "code" in block_types
    assert "paragraph" in block_types
    assert all("<script>" not in blk.text.lower() for blk in ast.blocks)


def test_importer_normalizes_notion_confluence_and_csv() -> None:
    importer = DeterministicContentImporter()

    notion_json = json.dumps(
        {
            "title": "Q4 Roadmap",
            "blocks": [
                {"type": "heading_1", "text": "Goals"},
                {"type": "to_do", "text": "Migrate workspace", "checked": True},
                {"type": "callout", "text": "Zero friction!", "icon": "rocket"},
                {
                    "type": "paragraph",
                    "paragraph": {"rich_text": [{"plain_text": "Rich text content"}]},
                },
            ],
        }
    )
    notion_ast = importer.parse(
        source_format=ImportSourceFormat.NOTION,
        source_name="roadmap.json",
        raw_content=notion_json,
    )
    assert notion_ast.title == "Q4 Roadmap"
    assert len(notion_ast.blocks) == 4
    assert notion_ast.blocks[1].checked is True
    assert notion_ast.blocks[3].text == "Rich text content"

    notion_md_ast = importer.parse(
        source_format=ImportSourceFormat.NOTION,
        source_name="fallback.md",
        raw_content="# Notion Export\n- Item A\n",
    )
    assert notion_md_ast.source_format == ImportSourceFormat.NOTION
    assert any("Markdown fallback" in w for w in notion_md_ast.warnings)

    confluence_xml = (
        "<h1>Architecture</h1>"
        "<p>Service overview <script>evil()</script></p>"
        "<ul><li>Low latency</li></ul>"
        '<ac:structured-macro ac:name="code"><ac:plain-text-body>SELECT 1;</ac:plain-text-body></ac:structured-macro>'
    )
    conf_ast = importer.parse(
        source_format=ImportSourceFormat.CONFLUENCE,
        source_name="arch.xml",
        raw_content=confluence_xml,
    )
    assert conf_ast.title == "Architecture"
    assert conf_ast.stripped_unsafe_tokens >= 1
    assert any(blk.block_type == "code" for blk in conf_ast.blocks)

    csv_raw = "Account,Stage,ARR\nAcme Corp,Qualified,120000\nBeta LLC,Closed Won\n"
    csv_ast = importer.parse(
        source_format=ImportSourceFormat.CSV,
        source_name="accounts.csv",
        raw_content=csv_raw,
    )
    assert len(csv_ast.blocks) == 3
    assert csv_ast.blocks[0].metadata["is_header"] is True
    assert csv_ast.blocks[1].metadata["cells"]["Account"] == "Acme Corp"
    assert len(csv_ast.warnings) == 1

    with pytest.raises(PayloadValidationError):
        importer.parse(source_format=ImportSourceFormat.CSV, source_name="empty.csv", raw_content="   ")


def test_template_catalog_filtering_and_instantiation() -> None:
    catalog = LocalFallbackTemplateCatalog()
    all_templates = catalog.list_templates()
    assert len(all_templates) >= 5

    wiki_templates = catalog.list_templates(category=TemplateCategory.PRODUCT_WIKI)
    assert len(wiki_templates) == 1
    assert wiki_templates[0].template_id == "tpl-product-wiki"

    blocks = catalog.instantiate_template(
        template_id="tpl-product-wiki",
        variables={"team_lead": "Ada <script>x()</script>Lovelace"},
        workspace_name="StrataIQ",
    )
    assert blocks[0].text == "StrataIQ Product Wiki"
    assert "Ada Lovelace" in blocks[1].text
    assert "<script>" not in blocks[1].text


def test_full_progressive_disclosure_lifecycle_and_invalid_transitions(
    service: ZeroFrictionOnboardingService,
    tenant_a_principal: AuthPrincipal,
) -> None:
    started = service.start_onboarding(
        tenant_a_principal,
        StartOnboardingRequest(workspace_name="Acme HQ", lcp_ms=320.0),
    )
    assert started.stage == OnboardingStage.STARTED
    assert started.lcp_sla_compliant is True

    with pytest.raises(InvalidStageTransitionError) as exc_info:
        service.execute_import(tenant_a_principal, started.progress_id, ExecuteImportRequest())
    assert exc_info.value.status_code == 409
    assert exc_info.value.error_code == OperationErrorCode.INVALID_TRANSITION

    connected = service.connect_source(
        tenant_a_principal,
        started.progress_id,
        ConnectSourceRequest(
            source_format=ImportSourceFormat.MARKDOWN,
            source_name="handbook.md",
            raw_content="# Handbook\n- Welcome team\n",
            lcp_ms=410.0,
        ),
    )
    assert connected.stage == OnboardingStage.SOURCE_CONNECTED
    assert connected.imported_ast is not None
    assert len(connected.imported_ast.blocks) == 2

    selected = service.select_template(
        tenant_a_principal,
        started.progress_id,
        SelectTemplateRequest(
            template_id="tpl-product-wiki",
            template_variables={"team_lead": "Alice"},
            lcp_ms=290.0,
        ),
    )
    assert selected.stage == OnboardingStage.TEMPLATE_SELECTED
    assert len(selected.instantiated_template_blocks) == 3

    imported = service.execute_import(
        tenant_a_principal,
        started.progress_id,
        ExecuteImportRequest(target_space="Engineering", merge_with_template=True, lcp_ms=520.0),
    )
    assert imported.stage == OnboardingStage.IMPORTED
    assert len(imported.merged_blocks) == 5

    activated = service.activate_workspace(
        tenant_a_principal,
        started.progress_id,
        ActivateWorkspaceRequest(lcp_ms=275.0, enable_guided_tour=True),
    )
    assert activated.stage == OnboardingStage.ACTIVATED
    assert activated.max_lcp_ms == 520.0
    assert activated.lcp_sla_compliant is True
    assert activated.version == 5

    with pytest.raises(InvalidStageTransitionError):
        service.transition_stage(
            tenant_a_principal,
            started.progress_id,
            TransitionRequest(target_stage=OnboardingStage.STARTED),
        )


def test_lcp_sla_budget_guard(
    service: ZeroFrictionOnboardingService,
    tenant_a_principal: AuthPrincipal,
) -> None:
    with pytest.raises(LcpSlaBreachError) as breach_exc:
        service.start_onboarding(
            tenant_a_principal,
            StartOnboardingRequest(workspace_name="Slow Workspace", lcp_ms=1250.0, enforce_lcp_sla=True),
        )
    assert breach_exc.value.status_code == 422
    assert breach_exc.value.error_code == OperationErrorCode.LCP_SLA_BREACH

    recorded = service.start_onboarding(
        tenant_a_principal,
        StartOnboardingRequest(workspace_name="Tracked Slow Workspace", lcp_ms=1350.0, enforce_lcp_sla=False),
    )
    assert recorded.lcp_sla_compliant is False
    assert recorded.max_lcp_ms == 1350.0


def test_idempotency_replay_and_conflict(
    service: ZeroFrictionOnboardingService,
    tenant_a_principal: AuthPrincipal,
) -> None:
    req = StartOnboardingRequest(workspace_name="Idempotent Space", lcp_ms=300.0)
    first = service.start_onboarding(tenant_a_principal, req, idempotency_key="idem-key-1")
    replay = service.start_onboarding(tenant_a_principal, req, idempotency_key="idem-key-1")
    assert replay.progress_id == first.progress_id
    assert len(service.list_audit_entries(tenant_a_principal, first.progress_id)) == 1

    with pytest.raises(IdempotencyConflictError) as conflict:
        service.start_onboarding(
            tenant_a_principal,
            StartOnboardingRequest(workspace_name="Different Space", lcp_ms=300.0),
            idempotency_key="idem-key-1",
        )
    assert conflict.value.status_code == 409
    assert conflict.value.error_code == OperationErrorCode.IDEMPOTENCY_CONFLICT


def test_tenant_isolation_blocks_cross_tenant_idor(
    service: ZeroFrictionOnboardingService,
    tenant_a_principal: AuthPrincipal,
    tenant_b_principal: AuthPrincipal,
) -> None:
    record = service.start_onboarding(
        tenant_a_principal,
        StartOnboardingRequest(workspace_name="Private Tenant A Space", lcp_ms=310.0),
    )

    with pytest.raises(TenantIsolationError) as exc_info:
        service.get_progress(tenant_b_principal, record.progress_id)
    assert exc_info.value.status_code == 403
    assert exc_info.value.error_code == OperationErrorCode.TENANT_MISMATCH

    with pytest.raises(TenantIsolationError):
        service.verify_audit_trail(tenant_b_principal, record.progress_id)

    with pytest.raises(ResourceNotFoundError):
        service.get_progress(tenant_a_principal, "onb-does-not-exist")


def test_tamper_evident_audit_chain_verification(
    service: ZeroFrictionOnboardingService,
    tenant_a_principal: AuthPrincipal,
) -> None:
    rec = service.start_onboarding(
        tenant_a_principal,
        StartOnboardingRequest(workspace_name="Audited Space", lcp_ms=250.0),
    )
    service.connect_source(
        tenant_a_principal,
        rec.progress_id,
        ConnectSourceRequest(
            source_format=ImportSourceFormat.MARKDOWN,
            source_name="notes.md",
            raw_content="# Notes\nHello world\n",
            lcp_ms=260.0,
        ),
    )

    clean_report = service.verify_audit_trail(tenant_a_principal, rec.progress_id)
    assert clean_report.valid is True
    assert clean_report.checked_entries == 2

    # Simulate direct DB tampering on sequence 1 payload_json
    row = service.store.connection.execute(
        "SELECT entry_id, payload_json FROM open_notion_onboarding_audit_f19 WHERE progress_id = ? AND sequence = 1",
        (rec.progress_id,),
    ).fetchone()
    tampered_data = json.loads(str(row["payload_json"]))
    tampered_data["actor"] = "attacker@evil"
    service.store.connection.execute(
        "UPDATE open_notion_onboarding_audit_f19 SET payload_json = ? WHERE entry_id = ?",
        (json.dumps(tampered_data), str(row["entry_id"])),
    )
    service.store.connection.commit()

    broken_report = service.verify_audit_trail(tenant_a_principal, rec.progress_id)
    assert broken_report.valid is False
    assert broken_report.broken_at_sequence == 1
    assert broken_report.reason is not None


def test_degraded_fallback_mode_on_external_backend_failure(
    token_authority: HMACTokenAuthority,
    tenant_a_principal: AuthPrincipal,
) -> None:
    sqlite_store = SQLiteFallbackStateStore(":memory:")
    try:
        gateway = ExternalImporterGateway(external_client=_FailingExternalBackend())
        svc = ZeroFrictionOnboardingService(
            store=sqlite_store,
            gateway=gateway,
            token_authority=token_authority,
        )
        tpl_resp = svc.list_templates(tenant_a_principal)
        assert tpl_resp["degraded_mode"] is True
        assert "external_catalog_unavailable" in str(tpl_resp["fallback_reason"])
        assert len(tpl_resp["templates"]) >= 5

        started = svc.start_onboarding(
            tenant_a_principal,
            StartOnboardingRequest(workspace_name="Fallback Space", lcp_ms=300.0),
        )
        connected = svc.connect_source(
            tenant_a_principal,
            started.progress_id,
            ConnectSourceRequest(
                source_format=ImportSourceFormat.CSV,
                source_name="leads.csv",
                raw_content="Name,Status\nGlobex,Active\n",
                lcp_ms=340.0,
            ),
        )
        assert connected.degraded_mode is True
        assert "external_importer_unavailable" in str(connected.fallback_reason)
        metrics = svc.get_metrics_snapshot(tenant_a_principal)
        assert metrics.counters["degraded_fallbacks_total"] >= 2
        assert metrics.gauges["degraded_mode_active"] == 1.0
    finally:
        sqlite_store.close()


def test_standalone_asgi_end_to_end_sse_metrics_and_errors(
    asgi_app: ASGIApp,
    tenant_a_token: str,
    tenant_a_viewer_token: str,
    tenant_b_token: str,
) -> None:
    headers_a = {"Authorization": f"Bearer {tenant_a_token}"}
    headers_viewer = {"Authorization": f"Bearer {tenant_a_viewer_token}"}
    headers_b = {"Authorization": f"Bearer {tenant_b_token}"}

    # Missing auth -> 401
    unauth = invoke_asgi(asgi_app, method="GET", path=API_ENDPOINT)
    assert unauth.status_code == 401

    # Viewer cannot mutate -> 403
    viewer_post = invoke_asgi(
        asgi_app,
        method="POST",
        path=API_ENDPOINT,
        headers=headers_viewer,
        json_body={"workspace_name": "Denied"},
    )
    assert viewer_post.status_code == 403

    # Start onboarding with idempotency key -> 201
    start_resp = invoke_asgi(
        asgi_app,
        method="POST",
        path=API_ENDPOINT,
        headers={**headers_a, "Idempotency-Key": "asgi-start-1"},
        json_body={"workspace_name": "ASGI Workspace", "lcp_ms": 330.0},
    )
    assert start_resp.status_code == 201
    assert start_resp.headers["x-feature-id"] == FEATURE_ID
    progress_id = start_resp.json()["progress_id"]

    # Replay -> 201 same progress_id
    replay_resp = invoke_asgi(
        asgi_app,
        method="POST",
        path=API_ENDPOINT,
        headers={**headers_a, "Idempotency-Key": "asgi-start-1"},
        json_body={"workspace_name": "ASGI Workspace", "lcp_ms": 330.0},
    )
    assert replay_resp.status_code == 201
    assert replay_resp.json()["progress_id"] == progress_id

    # Cross-tenant IDOR -> 403
    idor_resp = invoke_asgi(
        asgi_app,
        method="GET",
        path=f"{API_ENDPOINT}/{progress_id}",
        headers=headers_b,
    )
    assert idor_resp.status_code == 403

    # List templates filtered by category
    tpl_resp = invoke_asgi(
        asgi_app,
        method="GET",
        path=f"{API_ENDPOINT}/templates",
        query_string="category=project_tracker",
        headers=headers_a,
    )
    assert tpl_resp.status_code == 200
    assert len(tpl_resp.json()["templates"]) == 1

    # Connect source -> Select template -> Import -> Activate via ASGI
    connect_resp = invoke_asgi(
        asgi_app,
        method="POST",
        path=f"{API_ENDPOINT}/{progress_id}/connect-source",
        headers=headers_a,
        json_body={
            "source_format": "markdown",
            "source_name": "plan.md",
            "raw_content": "# Sprint Plan\n- [ ] Ship R07-F19\n",
            "lcp_ms": 350.0,
        },
    )
    assert connect_resp.status_code == 200
    assert connect_resp.json()["stage"] == "SOURCE_CONNECTED"

    select_resp = invoke_asgi(
        asgi_app,
        method="POST",
        path=f"{API_ENDPOINT}/{progress_id}/select-template",
        headers=headers_a,
        json_body={
            "template_id": "tpl-project-tracker",
            "template_variables": {"sprint_name": "Sprint 42"},
            "lcp_ms": 280.0,
        },
    )
    assert select_resp.status_code == 200
    assert select_resp.json()["stage"] == "TEMPLATE_SELECTED"

    import_resp = invoke_asgi(
        asgi_app,
        method="POST",
        path=f"{API_ENDPOINT}/{progress_id}/import",
        headers=headers_a,
        json_body={"target_space": "Product", "merge_with_template": True, "lcp_ms": 440.0},
    )
    assert import_resp.status_code == 200
    assert import_resp.json()["stage"] == "IMPORTED"

    activate_resp = invoke_asgi(
        asgi_app,
        method="POST",
        path=f"{API_ENDPOINT}/{progress_id}/activate",
        headers=headers_a,
        json_body={"lcp_ms": 290.0, "enable_guided_tour": True},
    )
    assert activate_resp.status_code == 200
    assert activate_resp.json()["stage"] == "ACTIVATED"

    # Audit & verify endpoints
    audit_resp = invoke_asgi(
        asgi_app,
        method="GET",
        path=f"{API_ENDPOINT}/{progress_id}/audit",
        headers=headers_a,
    )
    assert audit_resp.status_code == 200
    assert len(audit_resp.json()["entries"]) == 5

    verify_resp = invoke_asgi(
        asgi_app,
        method="GET",
        path=f"{API_ENDPOINT}/{progress_id}/audit/verify",
        headers=headers_a,
    )
    assert verify_resp.status_code == 200
    assert verify_resp.json()["valid"] is True

    # SSE stream & renderer
    sse_resp = invoke_asgi(
        asgi_app,
        method="GET",
        path=f"{API_ENDPOINT}/events",
        query_string=f"progress_id={progress_id}",
        headers=headers_a,
    )
    assert sse_resp.status_code == 200
    assert "text/event-stream" in sse_resp.headers["content-type"]
    assert f"event: {CLOUDEVENT_TYPE}" in sse_resp.text

    renderer = ServerSentEventRenderer()
    assert renderer.render("event: test\n\n") == b"event: test\n\n"
    assert renderer.render(b"raw") == b"raw"
    assert renderer.render({"ok": True}).startswith(b"data: ")

    # Metrics snapshot
    metrics_resp = invoke_asgi(
        asgi_app,
        method="GET",
        path=f"{API_ENDPOINT}/metrics",
        headers=headers_a,
    )
    assert metrics_resp.status_code == 200
    metrics_json = metrics_resp.json()
    assert metrics_json["counters"]["workspaces_activated_total"] == 1
    assert metrics_json["histograms"]["lcp_ms"]["max"] < LCP_SLA_BUDGET_MS

    # Invalid JSON -> 400 and unknown route -> 404
    bad_json = invoke_asgi(
        asgi_app,
        method="POST",
        path=API_ENDPOINT,
        headers=headers_a,
        raw_body=b"{not-json",
    )
    assert bad_json.status_code == 400

    unknown_route = invoke_asgi(asgi_app, method="GET", path="/api/v2/does-not-exist", headers=headers_a)
    assert unknown_route.status_code == 404


def test_drf_viewset_and_spectacular_schema(
    service: ZeroFrictionOnboardingService,
    tenant_a_token: str,
) -> None:
    django = pytest.importorskip("django")
    pytest.importorskip("rest_framework")

    from django.conf import settings  # noqa: PLC0415

    if not settings.configured:
        settings.configure(
            SECRET_KEY="test-r07-f19-django-secret",
            DEBUG=True,
            ALLOWED_HOSTS=["*"],
            ROOT_URLCONF=__name__,
            INSTALLED_APPS=[
                "django.contrib.contenttypes",
                "django.contrib.auth",
                "rest_framework",
            ],
            REST_FRAMEWORK={
                "DEFAULT_AUTHENTICATION_CLASSES": [],
                "DEFAULT_PERMISSION_CLASSES": [],
                "DEFAULT_SCHEMA_CLASS": "drf_spectacular.openapi.AutoSchema",
            },
            SPECTACULAR_SETTINGS={"TITLE": "R07-F19 API", "VERSION": "1.0.0"},
        )
        django.setup()

    reloaded_api = importlib.reload(onboarding_api)
    reloaded_urls = importlib.reload(onboarding_urls)
    assert reloaded_api.DRF_AVAILABLE is True

    from rest_framework.test import APIRequestFactory  # noqa: PLC0415

    factory = APIRequestFactory()
    viewset_cls = type(
        "TestBoundViewSet",
        (reloaded_api.ZeroFrictionImporterViewSet,),
        {"service": service},
    )

    create_view = viewset_cls.as_view({"post": "create"})  # type: ignore[attr-defined]
    req = factory.post(
        API_ENDPOINT,
        data={"workspace_name": "DRF Space", "lcp_ms": 280.0},
        format="json",
        HTTP_AUTHORIZATION=f"Bearer {tenant_a_token}",
    )
    resp = create_view(req)
    assert resp.status_code == 201
    assert resp.data["workspace_name"] == "DRF Space"

    list_view = viewset_cls.as_view({"get": "list"})  # type: ignore[attr-defined]
    list_req = factory.get(API_ENDPOINT, HTTP_AUTHORIZATION=f"Bearer {tenant_a_token}")
    list_resp = list_view(list_req)
    assert list_resp.status_code == 200
    assert len(list_resp.data["items"]) == 1

    patterns = reloaded_urls.get_urlpatterns(service=service)
    assert len(patterns) > 0

    spectacular = pytest.importorskip("drf_spectacular")
    assert spectacular is not None
    assert reloaded_api.SPECTACULAR_AVAILABLE is True
    from drf_spectacular.generators import SchemaGenerator  # noqa: PLC0415

    generator = SchemaGenerator(patterns=patterns)
    schema = generator.get_schema(request=None, public=True)
    assert schema is not None
    assert "paths" in schema
    assert any("zero-friction-importer-interactive-templates" in path for path in schema["paths"])
