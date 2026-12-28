"""Isolated Layer 1 Django ORM model for R07-F46."""

from __future__ import annotations

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF46JourneySankeyPath(OpenNotionFeatureStateBase):
    """R07-F46: Live Journey Sankey & Dead-End Path Finder records."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_journey_sankey_paths_f46"
