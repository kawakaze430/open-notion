"""Isolated Layer 1 Django ORM model for R07-F59."""

from __future__ import annotations

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF59HealthGatedFlagRollout(OpenNotionFeatureStateBase):
    """R07-F59: Health-Gated Progressive Flag Rollouts records."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_health_gated_flag_rollouts_f59"
