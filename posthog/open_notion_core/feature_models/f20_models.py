"""Isolated Layer 1 Django ORM model for R07-F20."""

from __future__ import annotations

from django.db import models

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF20BillingEntitlementState(OpenNotionFeatureStateBase):
    """R07-F20: Stripe billing persistent state."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_billing_entitlements_f20"
        indexes = [
            models.Index(fields=["tenant_id", "is_deleted", "-created_at"], name="idx_on_f20_tenant_del_ts"),
            models.Index(
                fields=["tenant_id", "actor_id", "idempotency_key"],
                condition=models.Q(idempotency_key__isnull=False),
                name="idx_on_f20_tenant_idem",
            ),
            models.Index(fields=["tenant_id", "domain_ref"], name="idx_on_f20_tenant_domain_ref"),
            models.Index(fields=["tenant_id", "-risk_score", "-cost_usd_micros"], name="idx_on_f20_tenant_risk_cost"),
        ]


class StripeReceipt(models.Model):
    """A normalized test-mode invoice or cancellation, independent of editable usage reports."""

    tenant_id = models.CharField(max_length=128)
    source_id = models.CharField(max_length=128)
    subscription_id = models.CharField(max_length=128)
    event_id = models.CharField(max_length=128, unique=True)
    created = models.PositiveBigIntegerField()
    starts_at = models.PositiveBigIntegerField()
    ends_at = models.PositiveBigIntegerField(null=True)
    tier = models.CharField(max_length=16)
    amount_paid = models.PositiveBigIntegerField()
    prorated = models.BooleanField()

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_stripe_receipts_f20"
        constraints = [
            models.UniqueConstraint(fields=["tenant_id", "source_id"], name="on_f20_unique_receipt"),
            models.CheckConstraint(
                condition=models.Q(ends_at__gt=models.F("starts_at")) | models.Q(ends_at__isnull=True, tier="free"),
                name="on_f20_valid_period",
            ),
        ]
        indexes = [
            models.Index(fields=["tenant_id", "subscription_id", "starts_at"], name="on_f20_subscription"),
            models.Index(fields=["tenant_id", "-id"], name="on_f20_latest_receipt"),
        ]
