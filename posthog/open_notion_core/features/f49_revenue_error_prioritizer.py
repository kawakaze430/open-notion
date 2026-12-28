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
from posthog.open_notion_core.feature_models.f49_models import OpenNotionF49RevenueErrorPriority

FEATURE_ID = "R07-F49"
FEATURE_KEY = "f49_revenue_error_prioritizer"
EVENT_TYPE = "com.strataiq.r07.revenue_impact_error_prioritizer.v1"


def prioritize_revenue_errors(
    error_groups: list[dict[str, Any]],
    *,
    stripe_avg_order_usd: float = 95.0,
) -> dict[str, Any]:
    """Rank error groups by aggregate revenue at risk (zero customer PII, Stripe fallback if $ missing)."""
    if not isinstance(error_groups, list) or not error_groups:
        raise ValueError("error_groups must be a non-empty list of dicts")
    if stripe_avg_order_usd <= 0:
        raise ValueError("stripe_avg_order_usd must be positive")

    ranked: list[dict[str, Any]] = []
    stripe_fallback_used = False
    total_at_risk_usd = 0.0

    for idx, grp in enumerate(error_groups):
        if not isinstance(grp, dict):
            raise ValueError(f"error_groups[{idx}] must be an object")
        fingerprint = str(grp.get("error_fingerprint") or f"err-{idx}").strip()
        affected_sessions = max(0, int(grp.get("affected_sessions", 0)))
        raw_rev = grp.get("checkout_revenue_usd")
        if raw_rev is None:
            stripe_fallback_used = True
            est_rev_usd = round(affected_sessions * float(stripe_avg_order_usd), 2)
            attribution_source = "stripe_auto_bind"
        else:
            est_rev_usd = round(max(0.0, float(raw_rev)), 2)
            attribution_source = "checkout_event"

        total_at_risk_usd += est_rev_usd
        priority_tier = "P0" if est_rev_usd >= 10000.0 else ("P1" if est_rev_usd >= 2000.0 else "P2")
        ranked.append(
            {
                "error_fingerprint_sha256": sha256_hex(fingerprint),
                "affected_sessions": affected_sessions,
                "revenue_at_risk_usd": est_rev_usd,
                "attribution_source": attribution_source,
                "priority_tier": priority_tier,
            }
        )

    ranked.sort(key=lambda r: (-float(r["revenue_at_risk_usd"]), -int(r["affected_sessions"])))
    return {
        "feature_id": FEATURE_ID,
        "aggregate_only_zero_pii": True,
        "stripe_fallback_used": stripe_fallback_used,
        "total_revenue_at_risk_usd": round(total_at_risk_usd, 2),
        "top_priority_error": ranked[0],
        "ranked_errors": ranked,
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


class RevenueErrorPrioritizerView(APIView):
    """DRF API view for R07-F49 Revenue-Impact Error Prioritizer."""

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

        repo = Batch1Repository(OpenNotionF49RevenueErrorPriority)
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
            return no_store_response({"error": "invalid_payload", "detail": "JSON object required"}, status=400)

        idem_key = request.headers.get("Idempotency-Key") or request.META.get("HTTP_IDEMPOTENCY_KEY")
        try:
            cached = check_idempotency(auth.tenant_id, FEATURE_KEY, idem_key, payload)
        except AuthGuardError as exc:
            return error_response(exc)
        if cached is not None:
            return no_store_response(cached[1], status=cached[0])

        started_ns = time.perf_counter_ns()
        try:
            raw_groups = payload.get("error_groups")
            groups: list[dict[str, Any]] = list(raw_groups) if isinstance(raw_groups, list) else []
            result = prioritize_revenue_errors(
                groups,
                stripe_avg_order_usd=float(payload.get("stripe_avg_order_usd", 95.0)),
            )
            checksum = sha256_hex(json.dumps(result, sort_keys=True, separators=(",", ":")))
        except (TypeError, ValueError) as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 3)
        repo = Batch1Repository(OpenNotionF49RevenueErrorPriority)
        rec = repo.create_record(
            tenant_id=auth.tenant_id,
            idempotency_key=idem_key or "",
            status="active",
            payload_json=result,
            audit_checksum=checksum,
            latency_ms=latency_ms,
        )
        append_usage_ledger(
            tenant_id=auth.tenant_id,
            feature_id=FEATURE_ID,
            actor_id=auth.actor_id,
            resource_id=str(rec["id"]),
            units_consumed=1,
            cost_usd_micros=100,
        )
        evt = _cloud_event(auth.tenant_id, auth.actor_id, str(rec["id"]), "created", checksum)
        body = {"item": {**rec, "result_json": result, "checksum_sha256": checksum}, "event": evt}
        if idem_key:
            save_idempotency(auth.tenant_id, FEATURE_KEY, idem_key, payload, 201, body)
        return no_store_response(body, status=201)

    def patch(self, request: Request, record_id: str | None = None) -> Response:
        try:
            auth = authenticate_request(request, required_permission="open_notion:write")
            enforce_rate_limit(auth.tenant_id, FEATURE_KEY)
            check_circuit_breaker(auth.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

        payload = request.data if isinstance(request.data, dict) else {}
        target_id = str(record_id or payload.get("id") or "").strip()
        expected_version = payload.get("expected_version")
        if not target_id or not isinstance(expected_version, int) or isinstance(expected_version, bool):
            return no_store_response(
                {"error": "validation_error", "detail": "record_id and integer expected_version are required"},
                status=400,
            )

        started_ns = time.perf_counter_ns()
        try:
            raw_groups = payload.get("error_groups")
            groups: list[dict[str, Any]] = (
                list(raw_groups)
                if isinstance(raw_groups, list)
                else [{"error_fingerprint": "updated", "affected_sessions": 1}]
            )
            result = prioritize_revenue_errors(
                groups,
                stripe_avg_order_usd=float(payload.get("stripe_avg_order_usd", 95.0)),
            )
            checksum = sha256_hex(json.dumps(result, sort_keys=True, separators=(",", ":")))
        except (TypeError, ValueError) as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 3)
        repo = Batch1Repository(OpenNotionF49RevenueErrorPriority)
        try:
            updated = repo.update_record(
                tenant_id=auth.tenant_id,
                record_id=target_id,
                expected_version=expected_version,
                status="active",
                payload_json=result,
                audit_checksum=checksum,
                latency_ms=latency_ms,
            )
        except VersionConflictError as exc:
            return no_store_response({"error": "version_conflict", "detail": str(exc)}, status=409)

        evt = _cloud_event(auth.tenant_id, auth.actor_id, target_id, "updated", checksum)
        return no_store_response(
            {"item": {**updated, "result_json": result, "checksum_sha256": checksum}, "event": evt},
            status=200,
        )

    def delete(self, request: Request, record_id: str | None = None) -> Response:
        try:
            auth = authenticate_request(request, required_permission="open_notion:write")
            enforce_rate_limit(auth.tenant_id, FEATURE_KEY)
            check_circuit_breaker(auth.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

        target_id = str(record_id or request.query_params.get("id") or "").strip()
        if not target_id:
            return no_store_response({"error": "validation_error", "detail": "record_id is required"}, status=400)

        repo = Batch1Repository(OpenNotionF49RevenueErrorPriority)
        if not repo.soft_delete(auth.tenant_id, target_id):
            return no_store_response({"error": "not_found", "feature_id": FEATURE_ID}, status=404)
        return no_store_response({"deleted": True, "id": target_id, "ledger_refunded": False}, status=200)
