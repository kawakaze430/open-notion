"""Isolated Layer 1 Django ORM model for R07-F15."""

from __future__ import annotations

from django.db import models

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF15CiQualitySnapshotState(OpenNotionFeatureStateBase):
    """R07-F15: Automated Contract, Load & Regression CI Suite persistent state."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_ci_quality_snapshots_f15"
        indexes = [
            models.Index(fields=["tenant_id", "is_deleted", "created_at"], name="idx_on_f15_tenant_del_ts"),
            models.Index(fields=["tenant_id", "idempotency_key"], name="idx_on_f15_tenant_idem"),
        ]
