"""Isolated Layer 1 Django ORM model for R07-F26."""

from __future__ import annotations

from django.db import models

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF26CommsDeliveryLogState(OpenNotionFeatureStateBase):
    """R07-F26: R25 Branded Email Edge & Inbound Reply Pipe persistent state."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_comms_delivery_log_f26"
        indexes = [
            models.Index(fields=["tenant_id", "is_deleted", "created_at"], name="idx_on_f26_tenant_del_ts"),
            models.Index(fields=["tenant_id", "idempotency_key"], name="idx_on_f26_tenant_idem"),
        ]
