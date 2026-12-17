"""Canonical contracts, constants, and CloudEvents/OTel schemas for R07-F20."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

FEATURE_ID: str = "R07-F20"
CANONICAL_OWNER: str = "OWN-14"
OTEL_CONTRACT: str = "contracts.telemetry.otel.v1"
API_ENDPOINT: str = "/api/v2/open_notion/stripe-usage-metering-self-serve-billing"
CLOUDEVENT_TYPE: str = "com.strataiq.r07.stripe_usage_metering_self_serve_billing.v1"
CLOUDEVENT_SOURCE: str = "/open_notion/billing/metering/r07-f20"
CLOUDEVENT_SPECVERSION: str = "1.0"

SQLITE_TABLE_NAME: str = "open_notion_billing_entitlements_f20"
SQLITE_USAGE_TABLE_NAME: str = "open_notion_billing_usage_windows_f20"
SQLITE_AUDIT_TABLE_NAME: str = "open_notion_billing_audit_f20"
SQLITE_IDEMPOTENCY_TABLE_NAME: str = "open_notion_billing_idempotency_f20"

ENTITLEMENT_CACHE_SLA_MS: float = 10.0
AUDIT_GENESIS_HASH: str = "0" * 64


class PlanTier(StrEnum):
    """Self-serve subscription plan tiers."""

    FREE = "FREE"
    PRO = "PRO"
    ENTERPRISE = "ENTERPRISE"


class BillingWindowGranularity(StrEnum):
    """Supported windowed usage aggregation granularities."""

    HOURLY = "hourly"
    DAILY = "daily"
    MONTHLY = "monthly"


class MeterDimension(StrEnum):
    """Billable usage metering dimensions."""

    API_REQUESTS = "api_requests"
    AI_TOKENS = "ai_tokens"
    STORAGE_GB = "storage_gb"
    ACTIVE_SEATS = "active_seats"
    EVENTS_INGESTED = "events_ingested"


class SubscriptionStatus(StrEnum):
    """Lifecycle status of a tenant billing subscription."""

    ACTIVE = "active"
    TRIALING = "trialing"
    PAST_DUE = "past_due"
    CANCELED = "canceled"
    DEGRADED_LOCAL = "degraded_local"


class StripeSyncStatus(StrEnum):
    """Synchronization status for Stripe metered usage records."""

    SYNCED = "synced"
    PENDING_FALLBACK = "pending_fallback"
    FAILED = "failed"


class BillingRole(StrEnum):
    """RBAC roles for billing and metering endpoints."""

    VIEWER = "billing:viewer"
    OPERATOR = "billing:operator"
    ADMIN = "billing:admin"


class PlanTierSpec(BaseModel):
    """Immutable specification of quotas, pricing, and feature flags per plan tier."""

    model_config = ConfigDict(frozen=True)

    tier: PlanTier
    monthly_price_cents: int
    stripe_price_id: str
    quotas: dict[str, float]
    features: dict[str, bool]


DEFAULT_PLAN_SPECS: dict[PlanTier, PlanTierSpec] = {
    PlanTier.FREE: PlanTierSpec(
        tier=PlanTier.FREE,
        monthly_price_cents=0,
        stripe_price_id="price_free_v1",
        quotas={
            MeterDimension.API_REQUESTS.value: 10_000.0,
            MeterDimension.AI_TOKENS.value: 100_000.0,
            MeterDimension.STORAGE_GB.value: 5.0,
            MeterDimension.ACTIVE_SEATS.value: 3.0,
            MeterDimension.EVENTS_INGESTED.value: 50_000.0,
        },
        features={
            "sso": False,
            "audit_export": False,
            "custom_sla": False,
            "priority_support": False,
            "self_serve_upgrade": True,
        },
    ),
    PlanTier.PRO: PlanTierSpec(
        tier=PlanTier.PRO,
        monthly_price_cents=4900,
        stripe_price_id="price_pro_v1",
        quotas={
            MeterDimension.API_REQUESTS.value: 500_000.0,
            MeterDimension.AI_TOKENS.value: 5_000_000.0,
            MeterDimension.STORAGE_GB.value: 100.0,
            MeterDimension.ACTIVE_SEATS.value: 25.0,
            MeterDimension.EVENTS_INGESTED.value: 2_500_000.0,
        },
        features={
            "sso": False,
            "audit_export": True,
            "custom_sla": False,
            "priority_support": True,
            "self_serve_upgrade": True,
        },
    ),
    PlanTier.ENTERPRISE: PlanTierSpec(
        tier=PlanTier.ENTERPRISE,
        monthly_price_cents=29_900,
        stripe_price_id="price_enterprise_v1",
        quotas={
            MeterDimension.API_REQUESTS.value: 10_000_000.0,
            MeterDimension.AI_TOKENS.value: 100_000_000.0,
            MeterDimension.STORAGE_GB.value: 2_000.0,
            MeterDimension.ACTIVE_SEATS.value: 500.0,
            MeterDimension.EVENTS_INGESTED.value: 50_000_000.0,
        },
        features={
            "sso": True,
            "audit_export": True,
            "custom_sla": True,
            "priority_support": True,
            "self_serve_upgrade": True,
        },
    ),
}


class CloudEventEnvelope(BaseModel):
    """CloudEvents 1.0 envelope for R07-F20 billing and metering events."""

    model_config = ConfigDict(frozen=True)

    specversion: str = Field(default=CLOUDEVENT_SPECVERSION)
    id: str = Field(default_factory=lambda: str(uuid4()))
    source: str = Field(default=CLOUDEVENT_SOURCE)
    type: str = Field(default=CLOUDEVENT_TYPE)
    subject: str
    time: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())
    datacontenttype: str = Field(default="application/json")
    data: dict[str, Any]
    feature_id: str = Field(default=FEATURE_ID)
    canonical_owner: str = Field(default=CANONICAL_OWNER)
    otel_contract: str = Field(default=OTEL_CONTRACT)


class OTelMetricsSnapshot(BaseModel):
    """OpenTelemetry-compatible metrics snapshot for R07-F20."""

    model_config = ConfigDict(frozen=True)

    contract: str = Field(default=OTEL_CONTRACT)
    feature_id: str = Field(default=FEATURE_ID)
    canonical_owner: str = Field(default=CANONICAL_OWNER)
    collected_at: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())
    counters: dict[str, int] = Field(default_factory=dict)
    gauges: dict[str, float] = Field(default_factory=dict)
    histograms: dict[str, dict[str, float]] = Field(default_factory=dict)


def build_cloud_event(
    *,
    subject: str,
    data: dict[str, Any],
    event_id: str | None = None,
) -> CloudEventEnvelope:
    """Construct a CloudEvents 1.0 envelope for R07-F20."""
    return CloudEventEnvelope(
        id=event_id or str(uuid4()),
        subject=subject,
        time=datetime.now(UTC).isoformat(),
        data=data,
    )
