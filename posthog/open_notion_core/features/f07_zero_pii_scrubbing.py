"""Authenticated R07-F07 API and roadmap alias."""

from __future__ import annotations

import os

from posthog.open_notion_core.auth_guard import SIGNING_SECRET_ENV, AuthenticatedPrincipal, AuthGuardError
from posthog.open_notion_core.batch1_repository import Batch1Repository
from posthog.open_notion_core.feature_api import FeatureView, Result, Row
from posthog.open_notion_core.feature_models.f07_models import OpenNotionF07PiiScrubState
from posthog.open_notion_core.features.f07_delivery import COST_PER_RECORD_USD_MICROS, scrub_ingress_payload


class ZeroPiiEdgeIngressScrubbingView(FeatureView):
    feature = "R07-F07"
    repo = Batch1Repository(OpenNotionF07PiiScrubState)
    fields = frozenset({"source_stream", "records", "mode", "downstream_target"})
    service = "r07-f07-pii"

    def compute(self, who: AuthenticatedPrincipal, key: str, data: Row, degraded: bool) -> Result:
        key_material = os.environ.get("OPEN_NOTION_PII_KEY", "").strip()
        if len(key_material) < 32 or key_material == os.environ.get(SIGNING_SECRET_ENV, "").strip():
            raise AuthGuardError(503, "pii_key_unavailable", "Configure a dedicated redaction key.")
        payload, checksum, _ = scrub_ingress_payload(
            tenant_id=who.tenant_id,
            actor_id=who.actor_id,
            idempotency_key=key,
            signing_secret=key_material.encode(),
            source_stream=data.get("source_stream", ""),
            downstream_target=data.get("downstream_target", "default"),
            records=data.get("records", []),
            mode=data.get("mode", "pseudonymize"),
            fallback_used=degraded,
        )
        count = payload["record_count"]
        return Result(payload, checksum, count, count * COST_PER_RECORD_USD_MICROS)

    def edit(self, row: Row, data: Row) -> tuple[str, Row]:
        if "annotations" in data:
            raise ValueError("Unredacted annotations cannot be persisted.")
        return super().edit(row, data)

    def service_key(self, data: Row) -> str:
        name = data.get("downstream_target", "default")
        if not isinstance(name, str) or not 0 < len(name) <= 64:
            raise ValueError("Invalid target.")
        return f"{self.service}:{name}"
