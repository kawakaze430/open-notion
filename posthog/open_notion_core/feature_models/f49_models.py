"""Isolated Layer 1 Django ORM model for R07-F49."""

from __future__ import annotations

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF49RevenueErrorPriority(OpenNotionFeatureStateBase):
    """R07-F49: Revenue-Impact Error Prioritizer records."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_revenue_error_priorities_f49"
