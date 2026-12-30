"""Usage accounting against effective-dated Stripe test entitlements."""

from __future__ import annotations

import re
import json
import time
from collections.abc import Iterator
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

from django.db import connection
from django.db.models import BigIntegerField, Sum
from django.db.models.fields.json import KeyTextTransform
from django.db.models.functions import Cast

from posthog.open_notion_core.auth_guard import AuthenticatedPrincipal, AuthGuardError, _lock_scope, sha256_hex
from posthog.open_notion_core.batch1_repository import Batch1Repository
from posthog.open_notion_core.feature_api import FeatureView, Result, Row, frame
from posthog.open_notion_core.feature_models.f20_models import OpenNotionF20BillingEntitlementState
from posthog.open_notion_core.features.f20_stripe_events import active_receipt

EVENT_TYPE = "com.strataiq.r07.stripe_usage_metering_self_serve_billing.v1"
CONTRACT_ID = "OWN-14"
SCHEMA_VERSION = "contracts.telemetry.otel.v1"

PLAN_ENTITLEMENTS: dict[str, dict[str, Any]] = {
    "free": {"max_seats": 5, "included_units": 10_000, "overage_micros_per_unit": 0, "allow_overage": False},
    "pro": {"max_seats": 50, "included_units": 500_000, "overage_micros_per_unit": 25, "allow_overage": True},
    "enterprise": {
        "max_seats": 10_000,
        "included_units": 5_000_000,
        "overage_micros_per_unit": 10,
        "allow_overage": True,
    },
}
VALID_WINDOWS: frozenset[str] = frozenset({"tumbling", "sliding"})


@dataclass(frozen=True, slots=True, kw_only=True)
class BillingPlan:
    tier: str
    period: str


@lru_cache(maxsize=1024)
def _plan_at_revision(tenant: str, now: int, _revision: tuple[int, str]) -> BillingPlan | None:
    receipt = active_receipt(tenant, now)
    return BillingPlan(tier=receipt.tier, period=receipt.source_id) if receipt else None


def billing_plan(tenant: str, now: int) -> BillingPlan:
    """Read under the same project lock as webhook writes. Usage totals are always read fresh."""
    # Receipts are append-only. A new invoice or cancellation changes the key on every worker,
    # even if it arrives in the same second. The timestamp covers scheduled starts and expiry.
    with connection.cursor() as cursor:
        cursor.execute(
            "SELECT id, event_id FROM open_notion_stripe_receipts_f20 WHERE tenant_id = %s ORDER BY id DESC LIMIT 1",
            [tenant],
        )
        latest = cursor.fetchone()
    if latest:
        plan = _plan_at_revision(tenant, now, latest)
        if plan:
            return plan
    return BillingPlan(tier="free", period=time.strftime("free-%Y-%m", time.gmtime(now)))


def _windows(value: object) -> list[Row]:
    if not isinstance(value, list) or not 1 <= len(value) <= 100:
        raise ValueError("Provide 1 to 100 usage windows.")
    seen: set[str] = set()
    for window in value:
        if not isinstance(window, dict) or set(window) != {"window_id", "units"}:
            raise ValueError("Invalid window.")
        key, units = window["window_id"], window["units"]
        if not isinstance(key, str) or not re.fullmatch(r"[a-zA-Z0-9_.:-]{1,96}", key) or key in seen:
            raise ValueError("Invalid or repeated window ID.")
        if type(units) is not int or not 0 <= units <= 10**12:
            raise ValueError("Invalid unit count.")
        seen.add(key)
    return value


def evaluate_billing_entitlements(
    *,
    tenant_id: str,
    plan_tier: str,
    seats_requested: int,
    window_type: str,
    usage_windows: list[Row],
    period: str,
    prior_units: int = 0,
    fallback_used: bool = False,
) -> Result:
    if not isinstance(plan_tier, str) or plan_tier not in PLAN_ENTITLEMENTS:
        raise ValueError("Unsupported plan.")
    if type(seats_requested) is not int or not 1 <= seats_requested <= 10**6:
        raise ValueError("Invalid seat count.")
    if not isinstance(window_type, str) or window_type not in VALID_WINDOWS:
        raise ValueError("Invalid window type.")
    windows = _windows(usage_windows)
    plan = PLAN_ENTITLEMENTS[plan_tier]
    units = sum(w["units"] for w in windows)
    remaining = max(0, plan["included_units"] - prior_units)
    overage = max(0, units - remaining)
    entitled = seats_requested <= plan["max_seats"] and (units <= remaining or plan["allow_overage"])
    cost = overage * plan["overage_micros_per_unit"] if entitled else 0
    payload = {
        "feature_id": "R07-F20",
        "contract_id": CONTRACT_ID,
        "schema_version": SCHEMA_VERSION,
        "plan_tier": plan_tier,
        "period": period,
        "window_type": window_type,
        "window_summaries": windows,
        "window_ids": [w["window_id"] for w in windows],
        "seats_requested": seats_requested,
        "max_seats": plan["max_seats"],
        "included_units": plan["included_units"],
        "total_units": units,
        "overage_units": overage,
        "overage_amount_usd_micros": cost,
        "cost_usd_micros": cost,
        "entitled": entitled,
        "fallback_used": fallback_used,
    }
    checksum = sha256_hex(json.dumps([tenant_id, payload], sort_keys=True, separators=(",", ":")))
    payload["cloudevent"] = {
        "specversion": "1.0",
        "id": checksum,
        "type": EVENT_TYPE,
        "source": f"/open-notion/{tenant_id}/r07-f20",
        "subject": plan_tier,
        "datacontenttype": "application/json",
        "data": {
            "contract_id": CONTRACT_ID,
            "plan_tier": plan_tier,
            "entitled": entitled,
            "total_units": units,
            "overage_amount_usd_micros": cost,
            "audit_checksum": checksum,
        },
    }
    return Result(payload, checksum, units if entitled else 0, cost)


class StripeUsageSelfServeBillingView(FeatureView):
    feature = "R07-F20"
    repo = Batch1Repository(OpenNotionF20BillingEntitlementState)
    fields = frozenset({"plan_tier", "seats_requested", "usage_windows", "window_type"})
    service = "r07-f20-billing"

    def compute(self, who: AuthenticatedPrincipal, key: str, data: Row, degraded: bool) -> Result:
        tenant = who.tenant_id
        windows = _windows(data.get("usage_windows"))
        _lock_scope(self.feature, tenant)
        now = int(time.time())
        plan = billing_plan(tenant, now)
        if data.get("plan_tier", plan.tier) != plan.tier:
            raise AuthGuardError(403, "plan_unavailable", "The requested plan is not active for this project.")
        # Soft deletes hide reports without refunding usage or freeing window IDs.
        accepted = OpenNotionF20BillingEntitlementState.objects.filter(tenant_id=tenant, payload_json__entitled=True)
        if accepted.filter(payload_json__window_ids__has_any_keys=[w["window_id"] for w in windows]).exists():
            raise AuthGuardError(409, "duplicate_usage", "This project has already recorded a usage window.")
        previous = accepted.filter(domain_ref=plan.period).aggregate(
            units=Sum(Cast(KeyTextTransform("total_units", "payload_json"), BigIntegerField()))
        )["units"]
        result = evaluate_billing_entitlements(
            tenant_id=tenant,
            plan_tier=plan.tier,
            seats_requested=data.get("seats_requested", 1),
            usage_windows=windows,
            window_type=data.get("window_type", "tumbling"),
            period=plan.period,
            prior_units=int(previous or 0),
            fallback_used=degraded,
        )
        if not result.payload["entitled"]:
            raise AuthGuardError(403, "entitlement_denied", "Seat or usage limit exceeded.")
        return result

    def progress(self, row: Row, cursor: str) -> Iterator[str]:
        if cursor:
            raise AuthGuardError(400, "invalid_cursor", "Unknown billing cursor.")
        yield frame(
            "progress", {"record_id": row["id"], "status": "metering_stripe_billing", "version": row["version"]}
        )
        yield frame(
            "completed",
            {
                "record_id": row["id"],
                "status": row["status"],
                "audit_checksum": row["audit_checksum"],
                "latency_ms": row["latency_ms"],
            },
        )
