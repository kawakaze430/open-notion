"""Isolated Layer 1 Django ORM model for R07-F65."""

from __future__ import annotations

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF65SaasShelfwareDetector(OpenNotionFeatureStateBase):
    """R07-F65: SaaS Feature-Adoption & Shelfware Detector records."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_saas_shelfware_detectors_f65"
