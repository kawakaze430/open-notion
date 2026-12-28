"""Isolated Layer 1 Django ORM model for R07-F79."""

from __future__ import annotations

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF79OpenWeightAiRegistry(OpenNotionFeatureStateBase):
    """R07-F79: Open-Weight AI Model Research & Unit Economics records."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_open_weight_ai_registry_f79"
