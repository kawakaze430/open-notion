"""Isolated Layer 1 Django ORM model for R07-F22."""

from __future__ import annotations

from django.db import models

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF22CollabCrdtSnapshotState(OpenNotionFeatureStateBase):
    """R07-F22: R11 CRDT Multiplayer Co-Editing & Presence persistent state."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_collab_crdt_snapshots_f22"
        indexes = [
            models.Index(fields=["tenant_id", "is_deleted", "created_at"], name="idx_on_f22_tenant_del_ts"),
            models.Index(fields=["tenant_id", "idempotency_key"], name="idx_on_f22_tenant_idem"),
        ]
