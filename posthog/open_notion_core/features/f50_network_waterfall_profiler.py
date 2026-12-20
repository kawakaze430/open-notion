from __future__ import annotations

import json
import time
import uuid
from collections import Counter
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
from posthog.open_notion_core.feature_models.f50_models import OpenNotionF50NetworkWaterfallProfile

FEATURE_ID = "R07-F50"
FEATURE_KEY = "f50_network_waterfall_profiler"
EVENT_TYPE = "com.strataiq.r07.network_waterfall_graphql_trpc_profiler.v1"
MAX_BODY_METADATA_BYTES = 4096
_SENSITIVE_HEADERS = frozenset({"authorization", "cookie", "set-cookie", "x-api-key", "proxy-authorization"})


def sanitize_network_headers(headers: dict[str, Any]) -> tuple[dict[str, str], int]:
    """Strip Authorization/Cookie and sensitive headers before storing network profiles."""
    cleaned: dict[str, str] = {}
    stripped = 0
    for k, v in headers.items():
        lk = str(k).strip().lower()
        if lk in _SENSITIVE_HEADERS:
            stripped += 1
            continue
        cleaned[str(k)] = str(v)
    return cleaned, stripped


def profile_network_waterfall(
    requests: list[dict[str, Any]],
    *,
    sdk_cpu_overhead_pct: float = 0.4,
) -> dict[str, Any]:
    """Profile HTTP/GraphQL/tRPC waterfall spans, strip auth headers, cap body metadata, and detect N+1."""
    if not isinstance(requests, list) or not requests:
        raise ValueError("requests must be a non-empty list of dicts")
    if sdk_cpu_overhead_pct < 0:
        raise ValueError("sdk_cpu_overhead_pct must be non-negative")

    sanitized_entries: list[dict[str, Any]] = []
    op_counter: Counter[str] = Counter()
    total_stripped_headers = 0
    capped_body_count = 0
    total_duration_ms = 0.0

    for idx, req in enumerate(requests):
        if not isinstance(req, dict):
            raise ValueError(f"requests[{idx}] must be an object")
        protocol = str(req.get("protocol") or "http").strip().lower()
        operation = str(req.get("operation_name") or req.get("path") or f"op-{idx}").strip()
        duration_ms = max(0.0, float(req.get("duration_ms", 0.0)))
        total_duration_ms += duration_ms

        raw_hdrs_val = req.get("headers")
        raw_hdrs: dict[str, Any] = dict(raw_hdrs_val) if isinstance(raw_hdrs_val, dict) else {}
        safe_hdrs, stripped = sanitize_network_headers(raw_hdrs)
        total_stripped_headers += stripped

        raw_body_bytes = max(0, int(req.get("body_metadata_bytes", 0)))
        if raw_body_bytes > MAX_BODY_METADATA_BYTES:
            capped_body_count += 1
            body_bytes = MAX_BODY_METADATA_BYTES
        else:
            body_bytes = raw_body_bytes

        op_key = f"{protocol}:{operation}"
        op_counter[op_key] += 1
        sanitized_entries.append(
            {
                "protocol": protocol,
                "operation": operation,
                "duration_ms": round(duration_ms, 2),
                "status_code": int(req.get("status_code", 200)),
                "body_metadata_bytes": body_bytes,
                "headers": safe_hdrs,
            }
        )

    n_plus_one_suspects = sorted([op for op, cnt in op_counter.items() if cnt >= 3])
    return {
        "feature_id": FEATURE_ID,
        "request_count": len(sanitized_entries),
        "total_duration_ms": round(total_duration_ms, 2),
        "stripped_sensitive_headers_count": total_stripped_headers,
        "capped_body_metadata_count": capped_body_count,
        "max_body_metadata_bytes": MAX_BODY_METADATA_BYTES,
        "n_plus_one_detected": len(n_plus_one_suspects) > 0,
        "n_plus_one_operations": n_plus_one_suspects,
        "sdk_cpu_overhead_pct": round(float(sdk_cpu_overhead_pct), 3),
        "meets_1pct_cpu_sla": float(sdk_cpu_overhead_pct) < 1.0,
        "entries": sanitized_entries,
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


class NetworkWaterfallProfilerView(APIView):
    """DRF API view for R07-F50 Network-Waterfall & GraphQL/tRPC Profiler."""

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

        repo = Batch1Repository(OpenNotionF50NetworkWaterfallProfile)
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
            raw_reqs = payload.get("requests")
            reqs: list[dict[str, Any]] = list(raw_reqs) if isinstance(raw_reqs, list) else []
            result = profile_network_waterfall(
                reqs,
                sdk_cpu_overhead_pct=float(payload.get("sdk_cpu_overhead_pct", 0.4)),
            )
            checksum = sha256_hex(json.dumps(result, sort_keys=True, separators=(",", ":")))
        except (TypeError, ValueError) as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 3)
        repo = Batch1Repository(OpenNotionF50NetworkWaterfallProfile)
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
            raw_reqs = payload.get("requests")
            reqs: list[dict[str, Any]] = (
                list(raw_reqs)
                if isinstance(raw_reqs, list)
                else [{"protocol": "graphql", "operation_name": "GetUser", "duration_ms": 12.0}]
            )
            result = profile_network_waterfall(
                reqs,
                sdk_cpu_overhead_pct=float(payload.get("sdk_cpu_overhead_pct", 0.4)),
            )
            checksum = sha256_hex(json.dumps(result, sort_keys=True, separators=(",", ":")))
        except (TypeError, ValueError) as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 3)
        repo = Batch1Repository(OpenNotionF50NetworkWaterfallProfile)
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

        repo = Batch1Repository(OpenNotionF50NetworkWaterfallProfile)
        if not repo.soft_delete(auth.tenant_id, target_id):
            return no_store_response({"error": "not_found", "feature_id": FEATURE_ID}, status=404)
        return no_store_response({"deleted": True, "id": target_id, "ledger_refunded": False}, status=200)
