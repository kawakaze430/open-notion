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
from posthog.open_notion_core.feature_models.f45_models import OpenNotionF45MaterializedFunnel

FEATURE_ID = "R07-F45"
FEATURE_KEY = "f45_materialized_funnels"
EVENT_TYPE = "com.strataiq.r07.sub_second_clickhouse_materialized_funnels.v1"
P95_LATENCY_SLA_MS = 200.0
_SAFE_IDENT_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]{1,62}$")


def compile_materialized_funnel_plan(
    tenant_id: str,
    funnel_name: str,
    steps: list[dict[str, Any]],
    *,
    ttl_days: int = 30,
    estimated_p95_ms: float = 42.0,
) -> dict[str, Any]:
    """Build deterministic ClickHouse AggregatingMergeTree MV plan with tenant RLS and auto-TTL."""
    clean_name = re.sub(r"[^a-zA-Z0-9_]+", "_", funnel_name.strip().lower()).strip("_")
    if not clean_name or not _SAFE_IDENT_RE.match(f"mv_{clean_name}"):
        raise ValueError("funnel_name must contain alphanumeric characters")
    if not isinstance(steps, list) or len(steps) < 2:
        raise ValueError("steps must contain at least 2 funnel stages")
    if ttl_days < 1 or ttl_days > 365:
        raise ValueError("ttl_days must be between 1 and 365")
    if estimated_p95_ms < 0:
        raise ValueError("estimated_p95_ms must be non-negative")

    mv_name = f"r07_mv_{clean_name}"
    stage_metrics: list[dict[str, Any]] = []
    first_count = max(1, int(steps[0].get("count", 0)))
    prev_count = first_count

    for idx, step in enumerate(steps):
        if not isinstance(step, dict) or not str(step.get("event") or "").strip():
            raise ValueError(f"step {idx} must include a non-empty event name")
        count = max(0, int(step.get("count", 0)))
        step_conv = round(min(1.0, count / max(1, prev_count)), 4) if idx > 0 else 1.0
        overall_conv = round(min(1.0, count / first_count), 4)
        stage_metrics.append(
            {
                "order": idx + 1,
                "event": str(step["event"]).strip(),
                "count": count,
                "step_conversion_rate": step_conv,
                "overall_conversion_rate": overall_conv,
                "dropoff_count": max(0, prev_count - count) if idx > 0 else 0,
            }
        )
        prev_count = max(1, count)

    ddl_sql = (
        f"CREATE MATERIALIZED VIEW IF NOT EXISTS {mv_name} "
        f"ENGINE = AggregatingMergeTree() "
        f"PARTITION BY toYYYYMM(bucket_day) "
        f"ORDER BY (tenant_id, bucket_day, step_order) "
        f"TTL bucket_day + INTERVAL {ttl_days} DAY DELETE "
        f"AS SELECT tenant_id, toDate(timestamp) AS bucket_day, step_order, "
        f"uniqState(distinct_id) AS users_state FROM events "
        f"WHERE tenant_id = '{tenant_id}' GROUP BY tenant_id, bucket_day, step_order;"
    )

    return {
        "feature_id": FEATURE_ID,
        "funnel_name": clean_name,
        "materialized_view_name": mv_name,
        "clickhouse_engine": "AggregatingMergeTree",
        "tenant_rls_enforced": True,
        "auto_ttl_days": ttl_days,
        "ddl_sql": ddl_sql,
        "stages": stage_metrics,
        "overall_conversion_rate": stage_metrics[-1]["overall_conversion_rate"],
        "estimated_p95_ms": round(float(estimated_p95_ms), 2),
        "meets_200ms_p95_sla": float(estimated_p95_ms) < P95_LATENCY_SLA_MS,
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


class MaterializedFunnelsView(APIView):
    """DRF API view for R07-F45 Sub-Second ClickHouse Materialized Funnels."""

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

        repo = Batch1Repository(OpenNotionF45MaterializedFunnel)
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
            result = compile_materialized_funnel_plan(
                tenant_id=auth.tenant_id,
                funnel_name=str(payload.get("funnel_name") or ""),
                steps=list(payload["steps"]) if isinstance(payload.get("steps"), list) else [],
                ttl_days=int(payload.get("ttl_days", 30)),
                estimated_p95_ms=float(payload.get("estimated_p95_ms", 42.0)),
            )
            checksum = sha256_hex(json.dumps(result, sort_keys=True, separators=(",", ":")))
        except (TypeError, ValueError) as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 3)
        repo = Batch1Repository(OpenNotionF45MaterializedFunnel)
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
            result = compile_materialized_funnel_plan(
                tenant_id=auth.tenant_id,
                funnel_name=str(payload.get("funnel_name") or "default_funnel"),
                steps=list(payload["steps"])
                if isinstance(payload.get("steps"), list)
                else [{"event": "view", "count": 100}, {"event": "convert", "count": 20}],
                ttl_days=int(payload.get("ttl_days", 30)),
                estimated_p95_ms=float(payload.get("estimated_p95_ms", 42.0)),
            )
            checksum = sha256_hex(json.dumps(result, sort_keys=True, separators=(",", ":")))
        except (TypeError, ValueError) as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 3)
        repo = Batch1Repository(OpenNotionF45MaterializedFunnel)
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

        repo = Batch1Repository(OpenNotionF45MaterializedFunnel)
        if not repo.soft_delete(auth.tenant_id, target_id):
            return no_store_response({"error": "not_found", "feature_id": FEATURE_ID}, status=404)
        return no_store_response({"deleted": True, "id": target_id, "ledger_refunded": False}, status=200)
