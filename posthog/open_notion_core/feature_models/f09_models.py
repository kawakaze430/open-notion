"""Isolated Layer 1 Django ORM model for R07-F09."""

from __future__ import annotations

import uuid

from django.db import models

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF09OutboxEvent(models.Model):
    """R07-F09 transactional outbox event table for deterministic audit/event replay."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant_id = models.CharField(max_length=128, db_index=True)
    incident_id = models.CharField(max_length=64, db_index=True)
    event_type = models.CharField(max_length=160)
    payload_json = models.JSONField(default=dict)
    status = models.CharField(max_length=32, default="pending")
    attempts = models.PositiveIntegerField(default=0)
    audit_checksum = models.CharField(max_length=64)
    created_at = models.DateTimeField(auto_now_add=True)
    replayed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_reliability_outbox_f09"
        indexes = [
            models.Index(fields=["tenant_id", "status", "created_at"], name="idx_on_f09_outbox_t_st_ts"),
        ]


class OpenNotionF09RebacIncidentState(OpenNotionFeatureStateBase):
    """R07-F09: R22 Authzed ReBAC & Tenant Isolation persistent state."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_reliability_incidents_f09"
        indexes = [
            models.Index(fields=["tenant_id", "is_deleted", "-created_at"], name="idx_on_f09_tenant_del_ts"),
            models.Index(
                fields=["tenant_id", "actor_id", "idempotency_key"],
                condition=models.Q(idempotency_key__isnull=False),
                name="idx_on_f09_tenant_idem",
            ),
            models.Index(fields=["tenant_id", "domain_ref"], name="idx_on_f09_tenant_domain_ref"),
            models.Index(fields=["tenant_id", "-risk_score", "-cost_usd_micros"], name="idx_on_f09_tenant_risk_cost"),
        ]
