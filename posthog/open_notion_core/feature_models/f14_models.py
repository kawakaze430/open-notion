"""Isolated Layer 1 Django ORM model for R07-F14."""

from __future__ import annotations

from django.db import models

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF14SearchCheckpointState(OpenNotionFeatureStateBase):
    """R07-F14: R24 Hybrid Lexical-Vector Search Adapter persistent state."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_search_sync_checkpoints_f14"
        indexes = [
            models.Index(fields=["tenant_id", "is_deleted", "created_at"], name="idx_on_f14_tenant_del_ts"),
            models.Index(fields=["tenant_id", "idempotency_key"], name="idx_on_f14_tenant_idem"),
        ]
