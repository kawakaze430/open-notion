"""Isolated Layer 1 Django ORM model for R07-F62."""

from __future__ import annotations

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF62ShadowModelParetoFrontier(OpenNotionFeatureStateBase):
    """R07-F62: Shadow-Model Quality-vs-Cost Frontier records."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_shadow_model_pareto_frontiers_f62"
