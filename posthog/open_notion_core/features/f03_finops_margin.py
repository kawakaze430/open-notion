"""Authenticated R07-F03 API and roadmap alias."""

from __future__ import annotations

import os
import json

from posthog.open_notion_core.auth_guard import AuthenticatedPrincipal, AuthGuardError, _lock_scope
from posthog.open_notion_core.batch1_repository import Batch1Repository
from posthog.open_notion_core.feature_api import FeatureView, Result, Row
from posthog.open_notion_core.feature_models.f03_models import OpenNotionF03FinOpsState
from posthog.open_notion_core.features.f03_reconcile import reconcile_finops_deltas


class PerTenantAiCostMarginFinOpsView(FeatureView):
    feature = "R07-F03"
    repo = Batch1Repository(OpenNotionF03FinOpsState)
    fields = frozenset({"period", "deltas", "revenue_usd_micros"})
    service = "r07-f03-finops"

    def compute(self, who: AuthenticatedPrincipal, key: str, data: Row, degraded: bool) -> Result:
        period = data.get("period", "")
        if not isinstance(period, str) or not 0 < len(period) <= 128:
            raise ValueError("Invalid billing period.")
        try:
            cards = json.loads(os.environ.get("OPEN_NOTION_FINOPS_RATES", "{}"))
            rates = cards[who.tenant_id]
            if not isinstance(rates, dict):
                raise ValueError
        except (KeyError, TypeError, ValueError) as exc:
            raise AuthGuardError(503, "rates_unavailable", "Tenant rates are unavailable.") from exc
        # Serialize the first snapshot as well as concurrent updates, even across actors.
        _lock_scope(self.feature, who.tenant_id, period)
        previous = (
            OpenNotionF03FinOpsState.objects.filter(tenant_id=who.tenant_id, domain_ref=period)
            .order_by("-created_at", "-id")
            .values_list("payload_json", flat=True)
            .first()
        )
        return reconcile_finops_deltas(
            tenant_id=who.tenant_id,
            period=period,
            deltas=data.get("deltas", []),
            revenue_usd_micros=data.get("revenue_usd_micros", -1),
            rates=rates,
            previous=previous,
            fallback_used=degraded,
        )
