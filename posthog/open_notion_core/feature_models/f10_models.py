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
            models.Index(fields=["tenant_id", "is_deleted", "-created_at"], name="idx_on_f10_tenant_del_ts"),
            models.Index(
                fields=["tenant_id", "actor_id", "idempotency_key"],
                condition=models.Q(idempotency_key__isnull=False),
                name="idx_on_f10_tenant_idem",
            ),
            models.Index(fields=["tenant_id", "domain_ref"], name="idx_on_f10_tenant_domain_ref"),
            models.Index(fields=["tenant_id", "-risk_score", "-cost_usd_micros"], name="idx_on_f10_tenant_risk_cost"),
        ]
