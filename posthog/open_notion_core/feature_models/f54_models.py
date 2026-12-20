"""Isolated Layer 1 Django ORM model for R07-F54."""

from __future__ import annotations

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF54CrossDomainMerge(OpenNotionFeatureStateBase):
    """R07-F54: Cross-Domain & Mobile-to-Web Identity Merge records."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_cross_domain_merges_f54"
