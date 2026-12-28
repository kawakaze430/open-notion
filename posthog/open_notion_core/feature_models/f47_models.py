"""Isolated Layer 1 Django ORM model for R07-F47."""

from __future__ import annotations

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF47SelectorResolution(OpenNotionFeatureStateBase):
    """R07-F47: Self-Healing Autocapture Selector Resolver records."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_selector_resolutions_f47"
