"""Isolated Layer 1 Django ORM model for R07-F50."""

from __future__ import annotations

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF50NetworkWaterfallProfile(OpenNotionFeatureStateBase):
    """R07-F50: Network-Waterfall & GraphQL/tRPC Profiler records."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_network_waterfall_profiles_f50"
