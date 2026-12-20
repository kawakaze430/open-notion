"""Isolated Layer 1 Django ORM model for R07-F53."""

from __future__ import annotations

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF53CookielessIdentityGraph(OpenNotionFeatureStateBase):
    """R07-F53: Cookieless First-Party Identity Graph records."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_cookieless_identity_graphs_f53"
