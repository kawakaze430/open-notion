"""Isolated Layer 1 Django ORM model for R07-F20."""

from __future__ import annotations

from django.db import models

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF20BillingEntitlementState(OpenNotionFeatureStateBase):
    """R07-F20: Stripe/Usage Metering & Self-Serve Billing persistent state."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_billing_entitlements_f20"
        indexes = [
            models.Index(fields=["tenant_id", "is_deleted", "created_at"], name="idx_on_f20_tenant_del_ts"),
            models.Index(fields=["tenant_id", "idempotency_key"], name="idx_on_f20_tenant_idem"),
        ]
