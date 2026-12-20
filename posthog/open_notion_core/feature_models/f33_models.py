"""Isolated Layer 1 Django ORM model for R07-F33."""

from __future__ import annotations

from django.db import models

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF33I18nOverrideBundle(OpenNotionFeatureStateBase):
    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_i18n_override_bundles_f33"
        indexes = [
            models.Index(fields=["tenant_id", "is_deleted", "-created_at"]),
            models.Index(fields=["tenant_id", "idempotency_key"]),
        ]
