"""Isolated Layer 1 Django ORM model for R07-F66."""

from __future__ import annotations

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF66PlgActivationDiscovery(OpenNotionFeatureStateBase):
    """R07-F66: PLG Activation-Milestone Auto-Discovery records."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_plg_activation_discoveries_f66"
