"""Isolated Layer 1 Django ORM model for R07-F12."""

from __future__ import annotations

from django.db import models

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF12McpInvocationState(OpenNotionFeatureStateBase):
    """R07-F12: Typed MCP Server & Tool-Schema Contract persistent state."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_mcp_tool_invocations_f12"
        indexes = [
            models.Index(fields=["tenant_id", "is_deleted", "-created_at"], name="idx_on_f12_tenant_del_ts"),
            models.Index(
                fields=["tenant_id", "actor_id", "idempotency_key"],
                condition=models.Q(idempotency_key__isnull=False),
                name="idx_on_f12_tenant_idem",
            ),
            models.Index(fields=["tenant_id", "domain_ref"], name="idx_on_f12_tenant_domain_ref"),
            models.Index(fields=["tenant_id", "-risk_score", "-cost_usd_micros"], name="idx_on_f12_tenant_risk_cost"),
        ]
