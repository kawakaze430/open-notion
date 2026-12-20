"""Isolated Layer 1 Django ORM model for R07-F75."""

from __future__ import annotations

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF75HighCardinalityJsonIndexing(OpenNotionFeatureStateBase):
    """R07-F75: High-Cardinality JSON Dynamic Indexing records."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_high_cardinality_json_indexes_f75"
