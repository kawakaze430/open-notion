"""Shared abstract base model for tenant-isolated Open-Notion feature state tables."""

from __future__ import annotations

from django.db import models
from django.utils import timezone

from posthog.uuidt import uuid7


class OpenNotionFeatureStateBase(models.Model):
    """Abstract base for tenant-isolated, checksummed, versioned feature state rows."""

    id = models.UUIDField(primary_key=True, default=uuid7, editable=False)
    tenant_id = models.CharField(max_length=128, db_index=True)
    idempotency_key = models.CharField(max_length=255, null=True, blank=True)
    status = models.CharField(max_length=32, default="completed")
    domain_ref = models.CharField(max_length=128, blank=True, default="", db_index=True)
    actor_id = models.CharField(max_length=128, blank=True, default="", db_index=True)
    risk_score = models.FloatField(default=0.0, db_index=True)
    cost_usd_micros = models.BigIntegerField(default=0, db_index=True)
    payload_json = models.JSONField(default=dict)
    audit_checksum = models.CharField(max_length=64)
    latency_ms = models.FloatField(default=0.0)
    version = models.PositiveIntegerField(default=1)
    is_deleted = models.BooleanField(default=False)
    created_at = models.DateTimeField(default=timezone.now)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        abstract = True
