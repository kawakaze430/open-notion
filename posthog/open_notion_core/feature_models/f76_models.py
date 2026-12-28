"""Isolated Layer 1 Django ORM model for R07-F76."""

from __future__ import annotations

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF76McpToolCallTelemetry(OpenNotionFeatureStateBase):
    """R07-F76: AI-Agent Tool-Call Success & Schema Telemetry records."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_mcp_tool_call_telemetry_f76"
