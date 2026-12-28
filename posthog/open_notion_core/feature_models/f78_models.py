"""Isolated Layer 1 Django ORM model for R07-F78."""

from __future__ import annotations

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF78TelemetryCostCardinalityGuard(OpenNotionFeatureStateBase):
    """R07-F78: Autonomous Telemetry Cost & Cardinality Guard records."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_telemetry_cost_guard_f78"
