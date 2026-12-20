"""Isolated Layer 1 Django ORM model for R07-F05."""

from __future__ import annotations

from django.db import models

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF05FrustrationState(OpenNotionFeatureStateBase):
    """R07-F05: AI Session Replay Frustration Summary persistent state."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_core_f05_state_f05"
        indexes = [
            models.Index(fields=["tenant_id", "is_deleted", "created_at"], name="idx_on_f05_tenant_del_ts"),
            models.Index(fields=["tenant_id", "idempotency_key"], name="idx_on_f05_tenant_idem"),
        ]
