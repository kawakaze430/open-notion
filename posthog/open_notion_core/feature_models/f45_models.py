"""Isolated Layer 1 Django ORM model for R07-F45."""

from __future__ import annotations

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF45MaterializedFunnel(OpenNotionFeatureStateBase):
    """R07-F45: Sub-Second ClickHouse Materialized Funnels records."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_materialized_funnels_f45"
