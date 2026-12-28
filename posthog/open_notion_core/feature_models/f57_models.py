"""Isolated Layer 1 Django ORM model for R07-F57."""

from __future__ import annotations

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF57SchemaEvolutionRadar(OpenNotionFeatureStateBase):
    """R07-F57: Schema Evolution & Breaking-Property Radar records."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_schema_evolution_radars_f57"
