"""Isolated Layer 1 Django ORM model for R07-F37."""

from __future__ import annotations

from django.db import models

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF37EcosystemFederationLink(OpenNotionFeatureStateBase):
    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_ecosystem_federation_links_f37"
        indexes = [
            models.Index(fields=["tenant_id", "is_deleted", "-created_at"]),
            models.Index(fields=["tenant_id", "idempotency_key"]),
        ]
