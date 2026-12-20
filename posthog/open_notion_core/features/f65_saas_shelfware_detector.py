"""R07-F65: SaaS Feature-Adoption & Shelfware Detector (Issue #3).

Org-level seat-to-feature adoption matrix with 90-day seasonal baseline normalization,
60-day pre-renewal churn risk flagging, and R38 renewal-risk executive brief generation.
"""

from __future__ import annotations

import json
import time
import uuid
from datetime import UTC, datetime
from typing import Any

from django.http import HttpResponse

from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from posthog.open_notion_core.auth_guard import (
    AuthGuardError,
    append_usage_ledger,
    authenticate_request,
    check_circuit_breaker,
    check_idempotency,
    enforce_rate_limit,
    error_response,
    no_store_response,
    save_idempotency,
    sha256_hex,
    sse_event_response,
)
from posthog.open_notion_core.batch1_repository import Batch1Repository, VersionConflictError
from posthog.open_notion_core.feature_models.f65_models import OpenNotionF65SaasShelfwareDetector

FEATURE_ID = "R07-F65"
FEATURE_KEY = "f65_saas_shelfware_detector"
EVENT_TYPE = "com.strataiq.r07.saas_feature_adoption_shelfware_detector.v1"


def detect_saas_shelfware(
    account_org_id: str,
    *,
    paid_seats: int,
    active_seats_30d: int,
    active_seats_90d_baseline: int,
    seat_price_usd_monthly: float = 49.0,
    days_to_renewal: int = 45,
    feature_adoption_map: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Compute org-level shelfware waste normalized by 90d seasonal baseline and 60d renewal window."""
    clean_org = account_org_id.strip()
    if not clean_org:
        raise ValueError("account_org_id must be non-empty.")
    if paid_seats < 1 or active_seats_30d < 0 or active_seats_90d_baseline < 0:
        raise ValueError("paid_seats must be >= 1 and active seat counts must be >= 0.")
    if active_seats_30d > paid_seats or active_seats_90d_baseline > paid_seats:
        raise ValueError("active seats cannot exceed paid_seats.")
    if seat_price_usd_monthly < 0 or days_to_renewal < 0:
        raise ValueError("seat_price_usd_monthly and days_to_renewal must be >= 0.")

    util_30d = active_seats_30d / paid_seats
    util_90d = active_seats_90d_baseline / paid_seats
    # 90-day seasonal baseline normalization avoids false positives on short seasonal dips
    effective_util = max(util_30d, util_90d * 0.9)
    unused_seats = max(0, paid_seats - max(active_seats_30d, active_seats_90d_baseline))
    shelfware_ratio = round(1.0 - effective_util, 4)
    monthly_waste_usd = round(unused_seats * seat_price_usd_monthly, 2)
    annual_waste_usd_micros = int(round(monthly_waste_usd * 12.0 * 1_000_000))

    pre_renewal_window = days_to_renewal <= 60
    high_shelfware = shelfware_ratio >= 0.35
    flagged_60d_pre_renewal = pre_renewal_window and high_shelfware

    heatmap = {
        str(k): round(min(1.0, max(0.0, int(v) / paid_seats)), 4) for k, v in (feature_adoption_map or {}).items()
    }
    underadopted_features = sorted(k for k, ratio in heatmap.items() if ratio < 0.25)

    risk_score = round(min(1.0, shelfware_ratio + (0.2 if pre_renewal_window else 0.0)), 4)
    renewal_brief = (
        f"URGENT ({days_to_renewal}d to renewal): {unused_seats}/{paid_seats} paid seats unused "
        f"(${monthly_waste_usd}/mo shelfware); schedule CS enablement for {', '.join(underadopted_features) or 'core workflows'}."
        if flagged_60d_pre_renewal
        else f"Monitor ({days_to_renewal}d to renewal): {round(effective_util * 100, 1)}% 90d-normalized seat utilization."
    )

    return {
        "feature_id": FEATURE_ID,
        "org_level_aggregation": True,
        "account_org_id": clean_org,
        "paid_seats": paid_seats,
        "active_seats_30d": active_seats_30d,
        "active_seats_90d_baseline": active_seats_90d_baseline,
        "utilization_30d_pct": round(util_30d * 100.0, 2),
        "utilization_90d_baseline_pct": round(util_90d * 100.0, 2),
        "unused_seats": unused_seats,
        "shelfware_ratio": shelfware_ratio,
        "days_to_renewal": days_to_renewal,
        "flagged_60d_pre_renewal": flagged_60d_pre_renewal,
        "seat_to_feature_heatmap": heatmap,
        "underadopted_features": underadopted_features,
        "monthly_waste_usd": monthly_waste_usd,
        "annual_waste_usd_micros": annual_waste_usd_micros,
        "cost_usd_micros": annual_waste_usd_micros,
        "r38_renewal_risk_brief": renewal_brief,
        "risk_score": risk_score,
    }


def _cloud_event(tenant_id: str, actor_id: str, resource_id: str, action: str, checksum: str) -> dict[str, Any]:
    return {
        "specversion": "1.0",
        "id": str(uuid.uuid4()),
        "source": f"open-notion://tenant/{tenant_id}/{FEATURE_KEY}",
        "type": EVENT_TYPE,
        "subject": resource_id,
        "time": datetime.now(UTC).isoformat(),
        "datacontenttype": "application/json",
        "data": {"action": action, "actor_id": actor_id, "checksum_sha256": checksum},
    }


class SaasShelfwareDetectorView(APIView):
    """DRF endpoint for R07-F65 SaaS Feature-Adoption & Shelfware Detector."""

    authentication_classes: list[Any] = []
    permission_classes: list[Any] = []

    def get(self, request: Request, record_id: str | None = None) -> Response | HttpResponse:
        try:
            auth = authenticate_request(request, required_permission="open_notion:read")
            enforce_rate_limit(auth.tenant_id, FEATURE_KEY)
            cb_state = check_circuit_breaker(auth.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)
        if cb_state == "open":
            return no_store_response({"error": "circuit_breaker_open", "feature_id": FEATURE_ID}, status=503)

        repo = Batch1Repository(OpenNotionF65SaasShelfwareDetector)
        if record_id:
            rec = repo.get_for_tenant(auth.tenant_id, record_id)
            if rec is None:
                return no_store_response({"error": "not_found", "feature_id": FEATURE_ID}, status=404)
            return no_store_response({"item": rec}, status=200)

        items, next_cursor = repo.list_for_tenant_cursor(auth.tenant_id)
        if request.query_params.get("stream") == "true" or "text/event-stream" in request.headers.get("Accept", ""):
            return sse_event_response(
                FEATURE_KEY, {"feature_id": FEATURE_ID, "items": items, "next_cursor": next_cursor}
            )
        return no_store_response({"items": items, "next_cursor": next_cursor}, status=200)

    def post(self, request: Request) -> Response:
        try:
            auth = authenticate_request(request, required_permission="open_notion:write")
            enforce_rate_limit(auth.tenant_id, FEATURE_KEY)
            cb_state = check_circuit_breaker(auth.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)
        if cb_state == "open":
            return no_store_response({"error": "circuit_breaker_open", "feature_id": FEATURE_ID}, status=503)

        payload = request.data if isinstance(request.data, dict) else None
        if payload is None:
            return no_store_response({"error": "invalid_payload", "detail": "JSON object required."}, status=400)

        idem_key = request.headers.get("Idempotency-Key") or request.META.get("HTTP_IDEMPOTENCY_KEY")
        try:
            cached = check_idempotency(auth.tenant_id, FEATURE_KEY, idem_key, payload)
        except AuthGuardError as exc:
            return error_response(exc)
        if cached is not None:
            return no_store_response(cached[1], status=cached[0])

        started_ns = time.perf_counter_ns()
        try:
            raw_map = payload.get("feature_adoption_map")
            fmap = dict(raw_map) if isinstance(raw_map, dict) else None
            result = detect_saas_shelfware(
                account_org_id=str(payload.get("account_org_id") or ""),
                paid_seats=int(payload.get("paid_seats", 10)),
                active_seats_30d=int(payload.get("active_seats_30d", 5)),
                active_seats_90d_baseline=int(payload.get("active_seats_90d_baseline", 5)),
                seat_price_usd_monthly=float(payload.get("seat_price_usd_monthly", 49.0)),
                days_to_renewal=int(payload.get("days_to_renewal", 45)),
                feature_adoption_map=fmap,
            )
            checksum = sha256_hex(json.dumps(result, sort_keys=True, separators=(",", ":")))
        except (TypeError, ValueError) as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 3)
        repo = Batch1Repository(OpenNotionF65SaasShelfwareDetector)
        rec = repo.create_record(
            tenant_id=auth.tenant_id,
            idempotency_key=idem_key or "",
            status="renewal_risk" if result["flagged_60d_pre_renewal"] else "healthy",
            payload_json=result,
            audit_checksum=checksum,
            latency_ms=latency_ms,
            extra_fields={
                "actor_id": auth.actor_id,
                "domain_ref": result["account_org_id"][:128],
                "risk_score": result["risk_score"],
                "cost_usd_micros": result["annual_waste_usd_micros"],
            },
        )
        append_usage_ledger(
            tenant_id=auth.tenant_id,
            feature_id=FEATURE_ID,
            actor_id=auth.actor_id,
            resource_id=rec["id"],
            units_consumed=1,
            cost_usd_micros=60,
        )
        body = {
            "item": rec,
            "event": _cloud_event(auth.tenant_id, auth.actor_id, rec["id"], "created", checksum),
        }
        save_idempotency(auth.tenant_id, FEATURE_KEY, idem_key, payload, 201, body)
        return no_store_response(body, status=201)

    def patch(self, request: Request, record_id: str | None = None) -> Response:
        try:
            auth = authenticate_request(request, required_permission="open_notion:write")
            enforce_rate_limit(auth.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)
        payload = request.data if isinstance(request.data, dict) else None
        if payload is None:
            return no_store_response({"error": "invalid_payload"}, status=400)
        target_id = record_id or str(payload.get("id") or "")
        expected_version = payload.get("expected_version")
        if not target_id or not isinstance(expected_version, int):
            return no_store_response({"error": "validation_error"}, status=400)
        repo = Batch1Repository(OpenNotionF65SaasShelfwareDetector)
        existing = repo.get_for_tenant(auth.tenant_id, target_id)
        if existing is None:
            return no_store_response({"error": "not_found"}, status=404)
        merged = dict(existing["payload_json"])
        merged.update({k: v for k, v in payload.items() if k not in ("id", "expected_version", "status")})
        checksum = sha256_hex(json.dumps(merged, sort_keys=True, separators=(",", ":")))
        try:
            updated = repo.update_record(
                tenant_id=auth.tenant_id,
                record_id=target_id,
                expected_version=expected_version,
                status=str(payload.get("status") or existing["status"]),
                payload_json=merged,
                audit_checksum=checksum,
                latency_ms=existing["latency_ms"],
                extra_fields={"actor_id": auth.actor_id},
            )
        except VersionConflictError as exc:
            return no_store_response(
                {
                    "error": "version_conflict",
                    "expected_version": exc.expected_version,
                    "actual_version": exc.actual_version,
                },
                status=409,
            )
        except KeyError:
            return no_store_response({"error": "not_found"}, status=404)
        return no_store_response(
            {"item": updated, "event": _cloud_event(auth.tenant_id, auth.actor_id, target_id, "updated", checksum)},
            status=200,
        )

    def delete(self, request: Request, record_id: str | None = None) -> Response:
        try:
            auth = authenticate_request(request, required_permission="open_notion:write")
            enforce_rate_limit(auth.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)
        target_id = record_id or str(request.query_params.get("id") or "")
        if not target_id:
            return no_store_response({"error": "validation_error"}, status=400)
        repo = Batch1Repository(OpenNotionF65SaasShelfwareDetector)
        if not repo.soft_delete(auth.tenant_id, target_id):
            return no_store_response({"error": "not_found"}, status=404)
        return no_store_response({"deleted": True, "id": target_id, "ledger_refunded": False}, status=200)
