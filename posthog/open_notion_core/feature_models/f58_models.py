"""Isolated Layer 1 Django ORM model for R07-F58."""

from __future__ import annotations

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF58FlagBlastRadiusKillswitch(OpenNotionFeatureStateBase):
    """R07-F58: Flag Blast-Radius Auto-Rollback Kill-Switch records."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_flag_blast_radius_killswitches_f58"
