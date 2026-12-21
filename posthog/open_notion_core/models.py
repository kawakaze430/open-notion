"""Normalized Django ORM persistence models for open_notion_core.

Layer 1 foundation: zero volatile in-memory runtime adapters in production routes.
Every table is tenant-scoped with composite indexes and optimistic locking (`version`)
where mutable state is updated.
"""

from __future__ import annotations

import uuid

from django.db import models
from django.utils import timezone

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionApiKey(models.Model):
    """Hashed API key registry for server-side fail-closed authentication."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant_id = models.CharField(max_length=128, db_index=True)
    actor_id = models.CharField(max_length=128)
    name = models.CharField(max_length=255)
    key_prefix = models.CharField(max_length=16)
    lookup_hash = models.CharField(max_length=64, unique=True, db_index=True)
    roles = models.JSONField(default=list)
    permissions = models.JSONField(default=list)
    is_active = models.BooleanField(default=True)
    expires_at = models.DateTimeField(null=True, blank=True)
    last_used_at = models.DateTimeField(null=True, blank=True)
    version = models.PositiveIntegerField(default=1)
    created_at = models.DateTimeField(default=timezone.now)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_api_keys"
        indexes = [
            models.Index(fields=["tenant_id", "is_active"], name="idx_on_apikey_tenant_active"),
            models.Index(fields=["tenant_id", "actor_id"], name="idx_on_apikey_tenant_actor"),
        ]


class OpenNotionTenantMembership(models.Model):
    """Authoritative server-side tenant membership and RBAC role assignment."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant_id = models.CharField(max_length=128, db_index=True)
    actor_id = models.CharField(max_length=128)
    roles = models.JSONField(default=list)
    permissions = models.JSONField(default=list)
    is_active = models.BooleanField(default=True)
    version = models.PositiveIntegerField(default=1)
    created_at = models.DateTimeField(default=timezone.now)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_tenant_memberships"
        constraints = [
            models.UniqueConstraint(fields=["tenant_id", "actor_id"], name="uq_on_membership_tenant_actor"),
        ]
        indexes = [
            models.Index(fields=["actor_id", "is_active"], name="idx_on_member_actor_active"),
        ]


class OpenNotionIdempotencyRecord(models.Model):
    """Persistent Idempotency-Key deduplication store scoped by tenant, actor and operation."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant_id = models.CharField(max_length=128)
    actor_id = models.CharField(max_length=128)
    route_key = models.CharField(max_length=255)
    idempotency_key = models.CharField(max_length=255)
    request_sha256 = models.CharField(max_length=64)
    status_code = models.PositiveSmallIntegerField()
    response_body = models.JSONField(default=dict)
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_idempotency_records"
        constraints = [
            models.UniqueConstraint(
                fields=["tenant_id", "actor_id", "route_key", "idempotency_key"],
                name="uq_on_idem_tenant_route_key",
            ),
        ]
        indexes = [
            models.Index(fields=["tenant_id", "created_at"], name="idx_on_idem_tenant_created"),
        ]


class OpenNotionRateLimitBucket(models.Model):
    """Persistent per-tenant adaptive token-bucket rate limiter state."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant_id = models.CharField(max_length=128)
    bucket_key = models.CharField(max_length=128)
    tokens = models.FloatField(default=60.0)
    capacity = models.FloatField(default=60.0)
    refill_per_sec = models.FloatField(default=1.0)
    last_refill_epoch = models.FloatField()
    version = models.PositiveIntegerField(default=1)

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_rate_limit_buckets"
        constraints = [
            models.UniqueConstraint(fields=["tenant_id", "bucket_key"], name="uq_on_rl_tenant_bucket"),
        ]


class OpenNotionCircuitBreakerState(models.Model):
    """Persistent per-tenant sliding-window circuit breaker (5 fails / 30s)."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant_id = models.CharField(max_length=128)
    service_key = models.CharField(max_length=128)
    failure_timestamps = models.JSONField(default=list)
    state = models.CharField(max_length=16, default="closed")
    opened_until_epoch = models.FloatField(null=True, blank=True)
    version = models.PositiveIntegerField(default=1)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_circuit_breakers"
        constraints = [
            models.UniqueConstraint(fields=["tenant_id", "service_key"], name="uq_on_cb_tenant_service"),
        ]


class OpenNotionUsageLedger(models.Model):
    """Immutable append-only usage and token-budget ledger.

    DELETE operations on domain traces soft-delete traces only and NEVER refund or delete
    rows in this ledger.
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant_id = models.CharField(max_length=128, db_index=True)
    feature_id = models.CharField(max_length=32)
    actor_id = models.CharField(max_length=128)
    resource_id = models.CharField(max_length=128)
    units_consumed = models.BigIntegerField(default=0)
    cost_usd_micros = models.BigIntegerField(default=0)
    sequence = models.PositiveBigIntegerField()
    previous_hash = models.CharField(max_length=64, blank=True)
    entry_hash = models.CharField(max_length=64)
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_usage_ledger"
        constraints = [
            models.UniqueConstraint(fields=["tenant_id", "sequence"], name="uq_on_ledger_sequence"),
            models.CheckConstraint(
                condition=models.Q(units_consumed__gte=0, cost_usd_micros__gte=0), name="on_ledger_nonnegative"
            ),
        ]
        indexes = [
            models.Index(fields=["tenant_id", "feature_id", "created_at"], name="idx_on_ledger_tenant_feat_ts"),
        ]


class OpenNotionUsageView(OpenNotionFeatureStateBase):
    """A tenant's saved feature filter over the immutable usage ledger."""

    class Meta:
        db_table = "open_notion_usage_views"
        indexes = [
            models.Index(
                fields=["tenant_id", "-created_at", "-id"],
                condition=models.Q(is_deleted=False),
                name="on_usage_views_page",
            ),
        ]
