"""Isolated Layer 1 Django ORM model for R07-F10."""

from __future__ import annotations

from django.db import models

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF10AiRoutingTraceState(OpenNotionFeatureStateBase):
    """R07-F10: R38 Unified AI Router & DLP Guardrails persistent state."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_ai_routing_traces_f10"
        indexes = [
            models.Index(fields=["tenant_id", "is_deleted", "created_at"], name="idx_on_f10_tenant_del_ts"),
            models.Index(fields=["tenant_id", "idempotency_key"], name="idx_on_f10_tenant_idem"),
        ]
