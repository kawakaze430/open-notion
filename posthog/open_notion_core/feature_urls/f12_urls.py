"""Isolated DRF & roadmap slug routes for R07-F12."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f12_mcp_tool_contract import TypedMcpServerToolSchemaContractView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f12/mcp-tools/?$",
        TypedMcpServerToolSchemaContractView.as_view(),
        name="r07-f12-list",
    ),
    re_path(
        r"^api/v2/open_notion/f12/mcp-tools/(?P<record_id>[^/]+)/?$",
        TypedMcpServerToolSchemaContractView.as_view(),
        name="r07-f12-detail",
    ),
    re_path(
        r"^api/v2/open_notion/typed-mcp-server-tool-schema-contract/?$",
        TypedMcpServerToolSchemaContractView.as_view(),
        name="r07-f12-slug-list",
    ),
    re_path(
        r"^api/v2/open_notion/typed-mcp-server-tool-schema-contract/(?P<record_id>[^/]+)/?$",
        TypedMcpServerToolSchemaContractView.as_view(),
        name="r07-f12-slug-detail",
    ),
]
