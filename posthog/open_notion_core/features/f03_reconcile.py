"""Reconcile a locked tenant-period snapshot using integer provider rates."""

from __future__ import annotations

import json
import hashlib
from typing import Any

from posthog.open_notion_core.feature_results import Result

EVENT_TYPE = "com.strataiq.r07.per_tenant_ai_cost_margin_finops.v1"
MAX_AMOUNT = 2**63 - 1


def _amount(value: Any) -> int:
    if type(value) is not int or not 0 <= value <= MAX_AMOUNT:
        raise ValueError("Expected a nonnegative 64-bit integer.")
    return value


def _name(value: Any) -> str:
    if not isinstance(value, str) or not 0 < len(value) <= 128 or value.strip() != value:
        raise ValueError("Missing or invalid provider, period, event or node identifier.")
    return value


def _digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def reconcile_finops_deltas(
    *,
    tenant_id: str,
    period: str,
    deltas: list[dict[str, Any]],
    revenue_usd_micros: int,
    rates: dict[str, int],
    previous: dict[str, Any] | None = None,
    fallback_used: bool = False,
) -> Result:
    """Return the cumulative snapshot and only the newly billable amounts."""
    _amount(revenue_usd_micros)
    _name(period)
    if not isinstance(deltas, list) or not 1 <= len(deltas) <= 1024 or not all(isinstance(d, dict) for d in deltas):
        raise ValueError("Supply 1 to 1024 deltas.")
    old = previous or {}
    scope = _digest([tenant_id, period])
    if old and old.get("scope") != scope:
        raise ValueError("Snapshot scope mismatch.")
    clock = dict(old.get("vector_clock", {}))
    receipts = dict(old.get("receipts", {}))
    cost = tokens = 0
    ordered = sorted(deltas, key=lambda d: (_amount(d.get("lamport_clock")), _name(d.get("node_id"))))
    for delta in ordered:
        node = _name(delta["node_id"])
        tick = _amount(delta["lamport_clock"])
        provider = _name(delta.get("provider"))
        event = _name(delta.get("event_id"))
        units = _amount(delta.get("tokens"))
        identity = _digest([provider, event])
        fingerprint = _digest([provider, event, units])
        if identity in receipts:
            if receipts[identity] != fingerprint:
                raise ValueError("Conflicting provider event.")
            continue
        if tick <= clock.get(node, -1):
            raise ValueError("Stale or reused Lamport clock.")
        if provider not in rates:
            raise ValueError("Missing provider rate.")
        price = _amount(units * _amount(rates[provider]))
        if _amount(delta.get("cost_usd_micros", price)) != price:
            raise ValueError("Provider cost does not match the tenant rate card.")
        clock[node] = tick
        receipts[identity] = fingerprint
        cost += price
        tokens += units

    total_cost = _amount(old.get("total_cost_usd_micros", 0) + cost)
    margin = revenue_usd_micros - total_cost
    core: dict[str, Any] = {
        "feature_id": "R07-F03",
        "schema_version": 1,
        "period": period,
        "scope": scope,
        "delta_count": len(receipts),
        "vector_clock": clock,
        "receipts": receipts,
        "revenue_usd_micros": revenue_usd_micros,
        "total_cost_usd_micros": total_cost,
        "total_tokens": _amount(old.get("total_tokens", 0) + tokens),
        "gross_margin_usd_micros": margin,
        "gross_margin_bps": margin * 10_000 // revenue_usd_micros if revenue_usd_micros else 0,
        "fallback_used": fallback_used,
    }
    checksum = _digest([tenant_id, core])
    core["cloudevent"] = {
        "specversion": "1.0",
        "id": checksum,
        "type": EVENT_TYPE,
        "source": f"/open-notion/{tenant_id}/r07-f03",
        "subject": period,
        "datacontenttype": "application/json",
        "data": {
            "total_cost_usd_micros": total_cost,
            "gross_margin_bps": core["gross_margin_bps"],
            "audit_checksum": checksum,
        },
    }
    return Result(core, checksum, tokens, cost)
