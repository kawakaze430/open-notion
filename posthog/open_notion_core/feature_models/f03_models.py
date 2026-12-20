"""Isolated Layer 1 Django ORM model for R07-F03."""

from __future__ import annotations

from django.db import models

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF03FinOpsState(OpenNotionFeatureStateBase):
    """R07-F03: Per-Tenant AI Cost & Margin FinOps persistent state."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_core_f03_state_f03"
        indexes = [
            models.Index(fields=["tenant_id", "is_deleted", "created_at"], name="idx_on_f03_tenant_del_ts"),
            models.Index(fields=["tenant_id", "idempotency_key"], name="idx_on_f03_tenant_idem"),
        ]
