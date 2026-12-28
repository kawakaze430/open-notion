"""R07-F66: PLG Activation-Milestone Auto-Discovery (Issue #3).

ClickHouse cohort-lift mutual-information discovery job over anonymized cohorts,
ranking top-3 activation milestones, enforcing correlation != causation (R16 causal
experiment required), and generating R38 hypothesis narratives.
"""

from __future__ import annotations

import json
import math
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
from posthog.open_notion_core.feature_models.f66_models import OpenNotionF66PlgActivationDiscovery

FEATURE_ID = "R07-F66"
FEATURE_KEY = "f66_plg_activation_discovery"
EVENT_TYPE = "com.strataiq.r07.plg_activation_milestone_auto_discovery.v1"


def _mutual_info_proxy(
    retained_with: int,
    total_with: int,
    retained_without: int,
    total_without: int,
) -> float:
    """Compute binary mutual information I(event; retained) in bits."""
    n = total_with + total_without
    if n <= 0:
        return 0.0
    n11 = retained_with
    n10 = total_with - retained_with
    n01 = retained_without
    n00 = total_without - retained_without
    row1 = total_with
    row0 = total_without
    col1 = n11 + n01
    col0 = n10 + n00

    mi = 0.0
    for count, row_tot, col_tot in (
        (n11, row1, col1),
        (n10, row1, col0),
        (n01, row0, col1),
        (n00, row0, col0),
    ):
        if count > 0 and row_tot > 0 and col_tot > 0:
            p_xy = count / n
            mi += p_xy * math.log2((n * count) / (row_tot * col_tot))
    return round(max(0.0, mi), 6)


def discover_activation_milestones(
    cohort_name: str,
    candidate_events: list[dict[str, Any]],
    *,
    min_cohort_size: int = 50,
) -> dict[str, Any]:
    """Discover top-3 activation milestones from anonymized cohort retention counts."""
    clean_cohort = cohort_name.strip()
    if not clean_cohort:
        raise ValueError("cohort_name must be non-empty.")
    if min_cohort_size < 1:
        raise ValueError("min_cohort_size must be >= 1.")
    if not candidate_events:
        raise ValueError("candidate_events must be non-empty.")

    scored_events: list[dict[str, Any]] = []
    for ev in candidate_events:
        if not isinstance(ev, dict):
            raise ValueError("Each candidate event must be a dict.")
        if "user_emails" in ev or "raw_user_ids" in ev:
            raise ValueError("Anonymized cohorts required: user_emails and raw_user_ids are forbidden.")

        event_name = str(ev.get("event_name") or "").strip()
        if not event_name:
            raise ValueError("Each candidate event must include a non-empty event_name.")

        retained_with = int(ev.get("retained_with_event", 0))
        total_with = int(ev.get("total_with_event", 0))
        retained_without = int(ev.get("retained_without_event", 0))
        total_without = int(ev.get("total_without_event", 0))

        if retained_with < 0 or total_with < 0 or retained_without < 0 or total_without < 0:
            raise ValueError("Event cohort counts must be >= 0.")
        if retained_with > total_with or retained_without > total_without:
            raise ValueError("Retained counts cannot exceed total counts.")
        cohort_size = total_with + total_without
        if cohort_size < min_cohort_size:
            raise ValueError(
                f"Cohort size {cohort_size} for event '{event_name}' is below min_cohort_size={min_cohort_size}."
            )

        ret_with = retained_with / total_with if total_with > 0 else 0.0
        ret_without = retained_without / total_without if total_without > 0 else 0.0
        retention_lift = round(ret_with / max(ret_without, 1e-6), 4)
        mi_score = _mutual_info_proxy(retained_with, total_with, retained_without, total_without)

        scored_events.append(
            {
                "event_name": event_name,
                "retained_with_event": retained_with,
                "total_with_event": total_with,
                "retained_without_event": retained_without,
                "total_without_event": total_without,
                "cohort_size": cohort_size,
                "retention_rate_with": round(ret_with, 4),
                "retention_rate_without": round(ret_without, 4),
                "retention_lift": retention_lift,
                "mutual_info_score": mi_score,
            }
        )

    scored_events.sort(
        key=lambda item: (item["retention_lift"], item["mutual_info_score"], item["event_name"]),
        reverse=True,
    )
    top_3_milestones = scored_events[:3]
    top3_exceeds_2x_lift = bool(top_3_milestones) and all(item["retention_lift"] > 2.0 for item in top_3_milestones)
    risk_score = round(min(1.0, max(item["mutual_info_score"] for item in top_3_milestones)), 4)

    milestone_summary = ", ".join(
        f"{item['event_name']} ({item['retention_lift']}x lift, MI={item['mutual_info_score']})"
        for item in top_3_milestones
    )
    hypothesis_narrative = (
        f"Cohort '{clean_cohort}' hypothesis: top activation milestones are {milestone_summary}. "
        "Correlation != causation; run an R16 causal experiment before changing onboarding defaults."
    )

    return {
        "feature_id": FEATURE_ID,
        "anonymized_cohorts": True,
        "cohort_name": clean_cohort,
        "min_cohort_size": min_cohort_size,
        "events_evaluated": len(scored_events),
        "scored_events": scored_events,
        "top_3_milestones": top_3_milestones,
        "top3_exceeds_2x_lift": top3_exceeds_2x_lift,
        "r16_causal_experiment_required": True,
        "r38_hypothesis_narrative": hypothesis_narrative,
        "risk_score": risk_score,
        "cost_usd_micros": 80,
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


class PlgActivationDiscoveryView(APIView):
    """DRF endpoint for R07-F66 PLG Activation-Milestone Auto-Discovery."""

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

        repo = Batch1Repository(OpenNotionF66PlgActivationDiscovery)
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
            raw_events = payload.get("candidate_events")
            if not isinstance(raw_events, list):
                raise ValueError("candidate_events must be a list of event dicts.")
            result = discover_activation_milestones(
                cohort_name=str(payload.get("cohort_name") or ""),
                candidate_events=raw_events,
                min_cohort_size=int(payload.get("min_cohort_size", 50)),
            )
            checksum = sha256_hex(json.dumps(result, sort_keys=True, separators=(",", ":")))
        except (TypeError, ValueError) as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 3)
        repo = Batch1Repository(OpenNotionF66PlgActivationDiscovery)
        rec = repo.create_record(
            tenant_id=auth.tenant_id,
            idempotency_key=idem_key or "",
            status="validated_lift" if result["top3_exceeds_2x_lift"] else "exploratory",
            payload_json=result,
            audit_checksum=checksum,
            latency_ms=latency_ms,
            extra_fields={
                "actor_id": auth.actor_id,
                "domain_ref": result["cohort_name"][:128],
                "risk_score": result["risk_score"],
                "cost_usd_micros": result["cost_usd_micros"],
            },
        )
        append_usage_ledger(
            tenant_id=auth.tenant_id,
            feature_id=FEATURE_ID,
            actor_id=auth.actor_id,
            resource_id=rec["id"],
            units_consumed=1,
            cost_usd_micros=result["cost_usd_micros"],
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
        repo = Batch1Repository(OpenNotionF66PlgActivationDiscovery)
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
        repo = Batch1Repository(OpenNotionF66PlgActivationDiscovery)
        if not repo.soft_delete(auth.tenant_id, target_id):
            return no_store_response({"error": "not_found"}, status=404)
        return no_store_response({"deleted": True, "id": target_id, "ledger_refunded": False}, status=200)
