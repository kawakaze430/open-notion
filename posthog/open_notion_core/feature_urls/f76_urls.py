"""Isolated DRF & roadmap slug routes for R07-F76."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f76_mcp_tool_call_telemetry import McpToolCallTelemetryView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f76/mcp-tool-call-telemetry/?$", McpToolCallTelemetryView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/f76/mcp-tool-call-telemetry/(?P<record_id>[^/]+)/?$", McpToolCallTelemetryView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/ai-agent-tool-call-success-schema-telemetry/?$", McpToolCallTelemetryView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/ai-agent-tool-call-success-schema-telemetry/(?P<record_id>[^/]+)/?$",
        McpToolCallTelemetryView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
]
