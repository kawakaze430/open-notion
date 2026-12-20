"""Isolated Layer 1 Django ORM model for R07-F77."""

from __future__ import annotations

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF77FunnelLtvRevenueAttribution(OpenNotionFeatureStateBase):
    """R07-F77: Funnel-to-LTV Cohort Revenue Attribution records."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_funnel_ltv_attribution_f77"
