"""Pydantic v2 domain schemas for R07-F20 Stripe/Usage Metering & Self-Serve Billing."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from .contracts import (
    CANONICAL_OWNER,
    FEATURE_ID,
    BillingWindowGranularity,
    CloudEventEnvelope,
    MeterDimension,
    OTelMetricsSnapshot,
    PlanTier,
    StripeSyncStatus,
    SubscriptionStatus,
)


class UsageRecordInput(BaseModel):
    """Request payload for ingesting a billable usage event."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(min_length=1, max_length=128)
    dimension: MeterDimension
    quantity: float = Field(ge=0.0)
    window_granularity: BillingWindowGranularity = Field(default=BillingWindowGranularity.HOURLY)
    timestamp: datetime | None = Field(default=None)
    subscription_item_id: str | None = Field(default=None, max_length=128)
    metadata: dict[str, Any] = Field(default_factory=dict)


class WindowedUsageBucket(BaseModel):
    """Aggregated usage bucket for a tenant, dimension, and billing window."""

    model_config = ConfigDict(frozen=True)

    bucket_id: str
    tenant_id: str
    dimension: MeterDimension
    window_granularity: BillingWindowGranularity
    window_start: str
    window_end: str
    total_quantity: float
    record_count: int
    stripe_sync_status: StripeSyncStatus
    stripe_usage_record_id: str | None = None
    updated_at: str


class PlanChangeRequest(BaseModel):
    """Request payload for self-serve subscription plan tier changes."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(min_length=1, max_length=128)
    target_tier: PlanTier
    stripe_customer_id: str | None = Field(default=None, max_length=128)
    payment_method_id: str | None = Field(default=None, max_length=128)
    prorate: bool = Field(default=True)
    reason: str = Field(default="self_serve_upgrade", max_length=256)


class EntitlementRecord(BaseModel):
    """Persisted tenant subscription and plan-tier entitlement record."""

    model_config = ConfigDict(frozen=True)

    entitlement_id: str
    tenant_id: str
    plan_tier: PlanTier
    subscription_status: SubscriptionStatus
    stripe_customer_id: str
    stripe_subscription_id: str
    stripe_price_id: str
    monthly_price_cents: int
    quotas: dict[str, float]
    features: dict[str, bool]
    degraded_mode: bool = False
    updated_at: str
    version: int = 1


class EntitlementCheckRequest(BaseModel):
    """Request payload for fast cached entitlement and quota evaluation."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(min_length=1, max_length=128)
    dimension: MeterDimension | None = Field(default=None)
    requested_quantity: float = Field(default=0.0, ge=0.0)
    feature_flag: str | None = Field(default=None, max_length=64)
    window_granularity: BillingWindowGranularity = Field(default=BillingWindowGranularity.MONTHLY)


class EntitlementCheckResult(BaseModel):
    """Result of a cached entitlement check including SLA latency measurement."""

    model_config = ConfigDict(frozen=True)

    tenant_id: str
    plan_tier: PlanTier
    allowed: bool
    reason: str
    dimension: MeterDimension | None = None
    current_usage: float = 0.0
    quota_limit: float | None = None
    remaining_quota: float | None = None
    feature_flag: str | None = None
    feature_enabled: bool | None = None
    cache_hit: bool = False
    degraded_mode: bool = False
    evaluation_ms: float
    checked_at: str


class UsageIngestionResult(BaseModel):
    """Response payload for usage ingestion and Stripe usage-record sync."""

    model_config = ConfigDict(frozen=True)

    bucket: WindowedUsageBucket
    entitlement: EntitlementRecord
    idempotency_key: str | None = None
    replayed: bool = False
    degraded_mode: bool = False
    cloud_event: CloudEventEnvelope


class PlanChangeResult(BaseModel):
    """Response payload for self-serve subscription plan tier updates."""

    model_config = ConfigDict(frozen=True)

    entitlement: EntitlementRecord
    previous_tier: PlanTier
    stripe_invoice_id: str | None = None
    idempotency_key: str | None = None
    replayed: bool = False
    degraded_mode: bool = False
    cloud_event: CloudEventEnvelope


class AuditTrailEntry(BaseModel):
    """Tamper-evident SHA-256 hash-chained billing audit log record."""

    model_config = ConfigDict(frozen=True)

    sequence: int
    event_id: str
    tenant_id: str
    actor: str
    action: str
    payload_hash: str
    previous_hash: str
    entry_hash: str
    created_at: str


class AuditIntegrityReport(BaseModel):
    """Verification report for the SHA-256 hash-chained audit trail."""

    model_config = ConfigDict(frozen=True)

    tenant_id: str | None = None
    valid: bool
    checked_entries: int
    broken_at_sequence: int | None = None
    error_detail: str | None = None
    head_hash: str
    verified_at: str


class BillingSummaryResponse(BaseModel):
    """Comprehensive tenant billing, entitlement, usage, and telemetry summary."""

    model_config = ConfigDict(frozen=True)

    feature_id: str = Field(default=FEATURE_ID)
    canonical_owner: str = Field(default=CANONICAL_OWNER)
    tenant_id: str
    entitlement: EntitlementRecord
    usage_buckets: list[WindowedUsageBucket]
    degraded_mode: bool
    pending_sync_count: int
    otel_metrics: OTelMetricsSnapshot
