"""Isolated Layer 1 Django ORM model for R07-F55."""

from __future__ import annotations

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF55HogqlCostGovernor(OpenNotionFeatureStateBase):
    """R07-F55: HogQL Cost Governor & Partition Advisor records."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_hogql_cost_governors_f55"
