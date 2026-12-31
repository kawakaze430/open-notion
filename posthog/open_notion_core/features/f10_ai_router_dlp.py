"""Route sanitized prompts through the tenant's R38 catalog."""

from __future__ import annotations

import os
import json

from django.db.models import Sum

from posthog.open_notion_core.auth_guard import AuthenticatedPrincipal, AuthGuardError, _lock_scope, sha256_hex
from posthog.open_notion_core.batch1_repository import Batch1Repository
from posthog.open_notion_core.feature_api import FeatureView, Result, Row
from posthog.open_notion_core.feature_models.f10_models import OpenNotionF10AiRoutingTraceState
from posthog.open_notion_core.features.f10_policy import compute_pareto_frontier, routes, sanitize
from posthog.open_notion_core.models import OpenNotionUsageLedger
from posthog.open_notion_core.partner import partner_post

__all__ = ["R38UnifiedAiRouterDlpGuardrailsView", "compute_pareto_frontier"]

EVENT = "com.strataiq.r07.r38_unified_ai_router_dlp_guardrails.v1"


def _catalog(tenant: str) -> Row:
    try:
        policy = json.loads(os.environ["OPEN_NOTION_R38_CATALOG"])[tenant]
        if not isinstance(policy, dict) or type(policy.get("budget_micros")) is not int or policy["budget_micros"] < 0:
            raise ValueError
        return policy
    except (ValueError, KeyError, TypeError) as exc:
        raise AuthGuardError(503, "catalog_unavailable", "Configure the tenant routing policy.") from exc


class R38UnifiedAiRouterDlpGuardrailsView(FeatureView):
    feature = "R07-F10"
    service = "r07-f10-router"
    repo = Batch1Repository(OpenNotionF10AiRoutingTraceState)
    fields = frozenset({"prompt", "max_tokens"})

    def compute(self, who: AuthenticatedPrincipal, key: str, data: Row, degraded: bool) -> Result:
        tenant = who.tenant_id
        prompt = sanitize(data.get("prompt", ""))
        limit = data.get("max_tokens", 512)
        policy = _catalog(tenant)
        # Keep the reservation until the corresponding immutable ledger entry has committed.
        _lock_scope("r38-budget", tenant)
        spent = OpenNotionUsageLedger.objects.filter(tenant_id=tenant, feature_id=self.feature).aggregate(
            total=Sum("cost_usd_micros")
        )["total"]
        choices = routes(policy, prompt, limit, policy["budget_micros"] - (spent or 0))
        if not choices:
            raise AuthGuardError(429, "budget_exhausted", "Tenant routing budget exhausted.")
        identity = sha256_hex(json.dumps([self.feature, tenant, who.actor_id, key]))
        if degraded:
            raise AuthGuardError(503, "provider_offline", "Routing is unavailable.")
        for index, route in enumerate(choices):
            try:
                response = partner_post(
                    "R38",
                    "/v1/chat/completions",
                    {
                        "model": route.model,
                        "provider": route.provider,
                        "messages": [{"role": "user", "content": prompt}],
                        "max_tokens": limit,
                        "budget_micros": route.maximum,
                        "tenant_id": tenant,
                    },
                    identity,
                )
            except AuthGuardError as exc:
                if exc.status_code != 429 or index == len(choices) - 1:
                    raise
                continue
            try:
                output = sanitize(response["choices"][0]["message"]["content"])
                units = response["usage"]["total_tokens"]
                if type(units) is not int or units < 0:
                    raise ValueError
                cost = (units * route.price + 999) // 1000
                if cost > route.maximum:
                    raise ValueError
            except (IndexError, KeyError, TypeError, ValueError) as exc:
                raise AuthGuardError(503, "invalid_provider_response", "Provider contract failed.") from exc
            result = {
                "contract_id": "OWN-04",
                "schema_version": "contracts.ai.router.openai.v1",
                "selected_model": route.model,
                "selected_provider": route.provider,
                "fallback_used": index > 0,
                "choices": [{"message": {"role": "assistant", "content": output}}],
                "usage": {"total_tokens": units},
            }
            checksum = sha256_hex(json.dumps([identity, result], sort_keys=True))
            result["cloudevent"] = {
                "id": identity,
                "source": f"/open-notion/{tenant}/r07-f10",
                "specversion": "1.0",
                "type": EVENT,
                "data": {"audit_checksum": checksum, "cost_usd_micros": cost},
            }
            return Result(result, checksum, units, cost)
        raise AuthGuardError(503, "provider_unavailable", "No provider accepted the request.")

    def edit(self, row: Row, data: Row) -> tuple[str, Row]:
        if "annotations" in data:
            raise ValueError("Routing metadata must not contain unscreened text.")
        return super().edit(row, data)
