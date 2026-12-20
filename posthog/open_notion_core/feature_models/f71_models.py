"""Isolated Layer 1 Django ORM model for R07-F71."""

from __future__ import annotations

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF71VectorSemanticCluster(OpenNotionFeatureStateBase):
    """R07-F71: ClickHouse Vector Semantic Error/Session Cluster records."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_vector_semantic_clusters_f71"
