"""Isolated Layer 1 Django ORM model for R07-F28."""

from __future__ import annotations

from django.db import models

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF28GraphSyncEntityState(OpenNotionFeatureStateBase):
    """R07-F28: R42 LightRAG Multi-Hop Context Enrichment persistent state."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_graph_sync_entities_f28"
        indexes = [
            models.Index(fields=["tenant_id", "is_deleted", "created_at"], name="idx_on_f28_tenant_del_ts"),
            models.Index(fields=["tenant_id", "idempotency_key"], name="idx_on_f28_tenant_idem"),
        ]
