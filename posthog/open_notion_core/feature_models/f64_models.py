"""Isolated Layer 1 Django ORM model for R07-F64."""

from __future__ import annotations

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF64MultimodalTokenEfficiency(OpenNotionFeatureStateBase):
    """R07-F64: Multimodal Vision/Audio Token Efficiency records."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_multimodal_token_efficiencies_f64"
