"""Isolated Layer 1 Django ORM model for R07-F07."""

from __future__ import annotations

from django.db import models

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF07PiiScrubState(OpenNotionFeatureStateBase):
    """R07-F07: Zero-PII Edge Ingress Scrubbing persistent state."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_core_f07_state_f07"
        indexes = [
            models.Index(fields=["tenant_id", "is_deleted", "-created_at"], name="idx_on_f07_tenant_del_ts"),
            models.Index(
                fields=["tenant_id", "actor_id", "idempotency_key"],
                condition=models.Q(idempotency_key__isnull=False),
                name="idx_on_f07_tenant_idem",
            ),
            models.Index(
                fields=["tenant_id", "created_at", "id"],
                condition=models.Q(is_deleted=False, payload_json__delivery__state__in=["pending", "retry"]),
                name="idx_on_f07_pending",
            ),
            models.Index(fields=["tenant_id", "domain_ref"], name="idx_on_f07_tenant_domain_ref"),
            models.Index(fields=["tenant_id", "-risk_score", "-cost_usd_micros"], name="idx_on_f07_tenant_risk_cost"),
        ]
