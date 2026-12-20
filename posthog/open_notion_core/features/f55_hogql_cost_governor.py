from __future__ import annotations

import re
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
from posthog.open_notion_core.feature_models.f55_models import OpenNotionF55HogqlCostGovernor

FEATURE_ID = "R07-F55"
FEATURE_KEY = "f55_hogql_cost_governor"
EVENT_TYPE = "com.strataiq.r07.hogql_cost_governor_partition_advisor.v1"


def evaluate_hogql_query_cost(
    hogql_query: str,
    *,
    estimated_scan_gb: float = 2.5,
    org_quota_gb: float = 20.0,
    admin_override: bool = False,
) -> dict[str, Any]:
    """Estimate HogQL scan cost, advise partition pruning, and enforce org-scoped ClickHouse quotas."""
    if not isinstance(hogql_query, str) or not hogql_query.strip():
        raise ValueError("hogql_query must be a non-empty string")
    if estimated_scan_gb < 0 or org_quota_gb <= 0:
        raise ValueError("estimated_scan_gb must be >= 0 and org_quota_gb must be > 0")

    lowered = hogql_query.lower()
    rewrite_hints: list[str] = []
    has_timestamp_filter = "timestamp" in lowered and ("where" in lowered)
    has_select_star = bool(re.search(r"select\s+\*", lowered))
    has_limit = "limit" in lowered

    if not has_timestamp_filter:
        rewrite_hints.append("Add a bounded WHERE timestamp >= now() - INTERVAL 7 DAY predicate for partition pruning.")
    if has_select_star:
        rewrite_hints.append("Replace SELECT * with explicit columns to cut ClickHouse column-read I/O.")
    if not has_limit:
        rewrite_hints.append("Add a LIMIT clause to cap result-set memory allocation.")

    exceeds_quota = estimated_scan_gb > org_quota_gb
    blocked = exceeds_quota and not admin_override
    decision = "override_allowed" if (exceeds_quota and admin_override) else ("blocked" if blocked else "allowed")

    return {
        "feature_id": FEATURE_ID,
        "org_scoped_quota_gb": round(float(org_quota_gb), 2),
        "estimated_scan_gb": round(float(estimated_scan_gb), 2),
        "exceeds_quota": exceeds_quota,
        "admin_override_applied": bool(exceeds_quota and admin_override),
        "decision": decision,
        "partition_pruned": has_timestamp_filter,
        "rewrite_hints": rewrite_hints,
        "query_sha256": sha256_hex(hogql_query.strip()),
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


class HogqlCostGovernorView(APIView):
    """DRF API view for R07-F55 HogQL Cost Governor & Partition Advisor."""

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

        repo = Batch1Repository(OpenNotionF55HogqlCostGovernor)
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
            requested_override = bool(payload.get("admin_override", False))
            if requested_override and not (
                "admin" in auth.roles or "open_notion:admin" in auth.permissions or "*" in auth.permissions
            ):
                return no_store_response(
                    {
                        "error": "admin_override_forbidden",
                        "detail": "Admin role or open_notion:admin permission required for quota override.",
                    },
                    status=403,
                )
            result = evaluate_hogql_query_cost(
                hogql_query=str(payload.get("hogql_query") or ""),
                estimated_scan_gb=float(payload.get("estimated_scan_gb", 2.5)),
                org_quota_gb=float(payload.get("org_quota_gb", 20.0)),
                admin_override=requested_override,
            )
            checksum = sha256_hex(json.dumps(result, sort_keys=True, separators=(",", ":")))
        except (TypeError, ValueError) as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 3)
        repo = Batch1Repository(OpenNotionF55HogqlCostGovernor)
        rec = repo.create_record(
            tenant_id=auth.tenant_id,
            idempotency_key=idem_key or "",
            status=result["decision"],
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
            result = evaluate_hogql_query_cost(
                hogql_query=str(
                    payload.get("hogql_query")
                    or "SELECT event FROM events WHERE timestamp > now() - INTERVAL 1 DAY LIMIT 100"
                ),
                estimated_scan_gb=float(payload.get("estimated_scan_gb", 2.5)),
                org_quota_gb=float(payload.get("org_quota_gb", 20.0)),
                admin_override=bool(payload.get("admin_override", False)),
            )
            checksum = sha256_hex(json.dumps(result, sort_keys=True, separators=(",", ":")))
        except (TypeError, ValueError) as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 3)
        repo = Batch1Repository(OpenNotionF55HogqlCostGovernor)
        try:
            updated = repo.update_record(
                tenant_id=auth.tenant_id,
                record_id=target_id,
                expected_version=expected_version,
                status=result["decision"],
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

        repo = Batch1Repository(OpenNotionF55HogqlCostGovernor)
        if not repo.soft_delete(auth.tenant_id, target_id):
            return no_store_response({"error": "not_found", "feature_id": FEATURE_ID}, status=404)
        return no_store_response({"deleted": True, "id": target_id, "ledger_refunded": False}, status=200)
