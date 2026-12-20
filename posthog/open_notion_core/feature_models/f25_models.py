"""Isolated Layer 1 Django ORM model for R07-F25."""

from __future__ import annotations

from django.db import models

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF25ExperimentAssignmentState(OpenNotionFeatureStateBase):
    """R07-F25: R16 Feature Flags & Controlled Rollout SDK persistent state."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_experiment_assignments_f25"
        indexes = [
            models.Index(fields=["tenant_id", "is_deleted", "created_at"], name="idx_on_f25_tenant_del_ts"),
            models.Index(fields=["tenant_id", "idempotency_key"], name="idx_on_f25_tenant_idem"),
        ]
