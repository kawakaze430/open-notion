"""Isolated Layer 1 Django ORM model for R07-F43."""

from __future__ import annotations

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF43AgentHandoffFlamegraph(OpenNotionFeatureStateBase):
    """R07-F43: Multi-Agent Handoff & Context-Bloat Flamegraph records."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_agent_handoff_flamegraphs_f43"
