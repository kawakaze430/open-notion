"""Isolated Layer 1 Django ORM model for R07-F19."""

from __future__ import annotations

from django.db import models

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF19OnboardingProgressState(OpenNotionFeatureStateBase):
    """R07-F19: Zero-Friction Importer & Interactive Templates persistent state."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_onboarding_progress_f19"
        indexes = [
            models.Index(fields=["tenant_id", "is_deleted", "created_at"], name="idx_on_f19_tenant_del_ts"),
            models.Index(fields=["tenant_id", "idempotency_key"], name="idx_on_f19_tenant_idem"),
        ]
