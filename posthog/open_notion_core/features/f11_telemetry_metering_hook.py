"""Durable OTLP staging for sampled spans with unsampled usage accounting."""

from __future__ import annotations

import json

from django.db import transaction
from django.db.models import BigIntegerField, Sum
from django.db.models.fields.json import KeyTextTransform
from django.db.models.functions import Cast

from posthog.open_notion_core.auth_guard import AuthenticatedPrincipal, AuthGuardError, _lock_scope, sha256_hex
from posthog.open_notion_core.batch1_repository import Batch1Repository
from posthog.open_notion_core.feature_api import FeatureView, Result, Row
from posthog.open_notion_core.feature_models.f11_models import OpenNotionF11TelemetrySloState
from posthog.open_notion_core.features.f11_buffer import MAX_PENDING, otlp_window, sample_telemetry_window
from posthog.open_notion_core.partner import partner_post

__all__ = ["R07TelemetryErrorUsageMeteringHookView", "export_pending", "sample_telemetry_window"]


def export_pending(tenant: str, limit: int = 10) -> int:
    if not 1 <= limit <= 100:
        raise ValueError("Invalid batch size.")
    delivered = 0
    for _ in range(limit):
        with transaction.atomic():
            row = (
                OpenNotionF11TelemetrySloState.objects.select_for_update(skip_locked=True)
                .filter(tenant_id=tenant, is_deleted=False, payload_json__export_state="pending")
                .order_by("created_at", "id")
                .first()
            )
            if row is None:
                break
            payload = row.payload_json
            document = otlp_window(tenant, payload, int(row.created_at.timestamp() * 1000000000))
            try:
                reply = partner_post("OTLP", "/v1/traces", document, payload["cloudevent"]["id"])
            except AuthGuardError:
                break
            if reply.get("partialSuccess", {}).get("rejectedSpans", 0) not in (0, "0"):
                break
            row.payload_json = {**payload, "export_state": "delivered"}
            row.version += 1
            row.audit_checksum = sha256_hex(json.dumps([row.version, row.payload_json], sort_keys=True))
            row.save(update_fields=["payload_json", "version", "audit_checksum", "updated_at"])
            delivered += 1
    return delivered


class R07TelemetryErrorUsageMeteringHookView(FeatureView):
    feature = "R07-F11"
    repo = Batch1Repository(OpenNotionF11TelemetrySloState)
    fields = frozenset({"service_name", "traces", "baseline_sample_bps", "high_latency_ms", "cost_anomaly_micros"})
    service = "r07-f11-telemetry"

    def compute(self, who: AuthenticatedPrincipal, key: str, data: Row, degraded: bool) -> Result:
        _lock_scope(self.feature, who.tenant_id)
        pending = OpenNotionF11TelemetrySloState.objects.filter(
            tenant_id=who.tenant_id, is_deleted=False, payload_json__export_state="pending"
        )
        retained = Cast(KeyTextTransform("kept_count", "payload_json"), BigIntegerField())
        used = pending.aggregate(total=Sum(retained))["total"] or 0
        try:
            return sample_telemetry_window(
                tenant_id=who.tenant_id,
                service_name=data.get("service_name", ""),
                traces=data.get("traces", []),
                baseline_sample_bps=data.get("baseline_sample_bps", 1000),
                high_latency_ms=data.get("high_latency_ms", 500),
                cost_anomaly_micros=data.get("cost_anomaly_micros", 50000),
                fallback_used=degraded,
                capacity=max(0, MAX_PENDING - used),
                identity=sha256_hex(json.dumps([who.actor_id, key])),
            )
        except BufferError as exc:
            raise AuthGuardError(429, "buffer_full", "Retry when the collector recovers.") from exc
