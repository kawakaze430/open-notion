"""Shared pytest fixtures and ASGI test harness for R07-F24."""

from __future__ import annotations

import json
import asyncio
from dataclasses import dataclass
from typing import Any

import pytest

from ..api import AsgiApp, create_standalone_asgi_app
from ..auth import HmacTokenAuthenticator, Role
from ..r01_deterministic_pdf_branded_report_export_adapter import R01PdfRendererAdapter, SQLiteFallbackStateStore
from ..r01_deterministic_pdf_branded_report_export_service import R01PdfExportService


@dataclass(frozen=True)
class AsgiResponse:
    """Captured HTTP response from invoking the standalone ASGI application."""

    status: int
    headers: dict[str, str]
    body: bytes

    def json(self) -> Any:
        """Decode response body as JSON."""
        return json.loads(self.body.decode("utf-8"))


def invoke_asgi(
    app: AsgiApp,
    *,
    method: str,
    path: str,
    headers: dict[str, str] | None = None,
    body: bytes | dict[str, Any] | None = None,
    query_string: str = "",
) -> AsgiResponse:
    """Synchronously invoke an ASGI 3.0 HTTP app and return the captured response."""
    if isinstance(body, dict):
        body_bytes = json.dumps(body).encode("utf-8")
    elif body is None:
        body_bytes = b""
    else:
        body_bytes = body

    raw_headers: list[tuple[bytes, bytes]] = []
    for key, val in (headers or {}).items():
        raw_headers.append((key.lower().encode("latin-1"), val.encode("latin-1")))

    scope: dict[str, Any] = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "path": path,
        "query_string": query_string.encode("latin-1"),
        "headers": raw_headers,
    }

    sent_status = 500
    sent_headers: dict[str, str] = {}
    sent_body_chunks: list[bytes] = []
    body_sent = False

    async def receive() -> dict[str, Any]:
        nonlocal body_sent
        if not body_sent:
            body_sent = True
            return {"type": "http.request", "body": body_bytes, "more_body": False}
        return {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        nonlocal sent_status
        msg_type = message.get("type")
        if msg_type == "http.response.start":
            sent_status = int(message["status"])
            for hk, hv in message.get("headers", []):
                sent_headers[bytes(hk).decode("latin-1").lower()] = bytes(hv).decode("latin-1")
        elif msg_type == "http.response.body":
            chunk = message.get("body", b"")
            if isinstance(chunk, (bytes, bytearray)):
                sent_body_chunks.append(bytes(chunk))

    async def _invoke() -> None:
        await app(scope, receive, send)

    asyncio.run(_invoke())
    return AsgiResponse(status=sent_status, headers=sent_headers, body=b"".join(sent_body_chunks))


@pytest.fixture
def authenticator() -> HmacTokenAuthenticator:
    """Return a deterministic HMAC authenticator for tests."""
    return HmacTokenAuthenticator(secret="test-secret-r07-f24-hmac-key")


@pytest.fixture
def store() -> SQLiteFallbackStateStore:
    """Return an isolated in-memory SQLiteFallbackStateStore."""
    state_store = SQLiteFallbackStateStore(":memory:")
    return state_store


@pytest.fixture
def service(store: SQLiteFallbackStateStore, authenticator: HmacTokenAuthenticator) -> R01PdfExportService:
    """Return an R01PdfExportService backed by in-memory SQLite and local deterministic fallback."""
    return R01PdfExportService(
        store=store,
        renderer=R01PdfRendererAdapter(allow_fallback=True),
        authenticator=authenticator,
    )


@pytest.fixture
def asgi_app(service: R01PdfExportService) -> AsgiApp:
    """Return a standalone ASGI app wired to the test service."""
    return create_standalone_asgi_app(service)


@pytest.fixture
def tenant_a_token(authenticator: HmacTokenAuthenticator) -> str:
    """Return an admin token for tenant-alpha."""
    return authenticator.issue_token(actor_id="alice", tenant_id="tenant-alpha", roles=(Role.ADMIN,))


@pytest.fixture
def tenant_b_token(authenticator: HmacTokenAuthenticator) -> str:
    """Return an admin token for tenant-beta."""
    return authenticator.issue_token(actor_id="bob", tenant_id="tenant-beta", roles=(Role.ADMIN,))


@pytest.fixture
def viewer_token(authenticator: HmacTokenAuthenticator) -> str:
    """Return a read-only viewer token for tenant-alpha."""
    return authenticator.issue_token(actor_id="viewer-1", tenant_id="tenant-alpha", roles=(Role.VIEWER,))


@pytest.fixture
def auditor_token(authenticator: HmacTokenAuthenticator) -> str:
    """Return an auditor token for tenant-alpha."""
    return authenticator.issue_token(actor_id="auditor-1", tenant_id="tenant-alpha", roles=(Role.AUDITOR,))


@pytest.fixture
def sample_export_payload() -> dict[str, Any]:
    """Return a rich valid PDF export request payload covering multiple AST nodes."""
    return {
        "document_id": "doc-q4-board-001",
        "title": "Q4 Executive Revenue & Retention Report",
        "template_id": "executive-report-v1",
        "ast": [
            {"node_type": "heading", "level": 1, "text": "Executive Summary"},
            {"node_type": "paragraph", "text": "Net revenue retention reached 124% in Q4."},
            {
                "node_type": "list",
                "attributes": {"ordered": "false"},
                "children": [
                    {"node_type": "list_item", "text": "Enterprise ARR grew 38% YoY"},
                    {"node_type": "list_item", "text": "P95 export latency remained under 900ms"},
                ],
            },
            {
                "node_type": "table",
                "children": [
                    {
                        "node_type": "table_row",
                        "children": [
                            {"node_type": "table_cell", "attributes": {"header": "true"}, "text": "Metric"},
                            {"node_type": "table_cell", "attributes": {"header": "true"}, "text": "Q4 Value"},
                        ],
                    },
                    {
                        "node_type": "table_row",
                        "children": [
                            {"node_type": "table_cell", "text": "NRR"},
                            {"node_type": "table_cell", "text": "124%"},
                        ],
                    },
                ],
            },
            {"node_type": "callout", "text": "All PDF/A-2b hashes are verified against R01 canonical AST."},
            {"node_type": "code", "text": "sha256sum report.pdf"},
            {"node_type": "blockquote", "text": "Determinism is a prerequisite for auditable reports."},
            {"node_type": "divider"},
            {
                "node_type": "image",
                "attributes": {"src": "https://cdn.strataiq.example/charts/q4.png", "alt": "Q4 Revenue Chart"},
            },
        ],
        "branding": {
            "brand_name": "Acme Corp",
            "logo_url": "https://cdn.strataiq.example/acme-logo.png",
            "primary_color": "#0F172A",
            "accent_color": "#2563EB",
            "font_family": "Inter, Helvetica, sans-serif",
            "header_text": "Acme Quarterly Board Packet",
            "footer_text": "Confidential - Acme Corp",
            "show_page_numbers": True,
            "watermark_text": "BOARD DRAFT",
        },
        "options": {
            "conformance": "PDF/A-2b",
            "page_size": "A4",
            "orientation": "portrait",
            "margin_mm": 18,
            "include_toc": True,
            "deterministic_timestamp": "2026-01-01T00:00:00Z",
        },
        "metadata": {"quarter": "2026-Q4", "department": "Finance"},
    }
