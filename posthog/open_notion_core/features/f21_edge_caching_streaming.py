"""R07-F21: Edge Caching, Streaming & Latency Optimization."""

from __future__ import annotations

import json
import time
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
)
from posthog.open_notion_core.batch1_repository import Batch1Repository, VersionConflictError
from posthog.open_notion_core.feature_models.f21_models import OpenNotionF21PerfBenchmarkRunState

EVENT_TYPE = "com.strataiq.r07.edge_caching_streaming_latency_optimization.v1"
CONTRACT_ID = "internal.core.v1"
SCHEMA_VERSION = "1.0.0"
SLA_REDUCTION_PCT = 40.0

FEATURE_SCOPE = "r07_f21_edge_caching_streaming"
DEFAULT_PAGE_LIMIT = 25
MAX_PAGE_LIMIT = 100


def compute_cache_key(
    tenant_id: str,
    route: str,
    query_params: dict[str, Any],
) -> str:
    """Compute a deterministic SHA-256 cache key from canonical JSON."""
    normalized_tenant = tenant_id.strip()
    normalized_route = route.strip()
    if not normalized_tenant:
        raise ValueError("tenant_id must be a non-empty string.")
    if not normalized_route:
        raise ValueError("route must be a non-empty string.")

    canonical_payload: dict[str, Any] = {
        "query_params": query_params,
        "route": normalized_route,
        "tenant_id": normalized_tenant,
    }
    canonical_json = json.dumps(
        canonical_payload,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return str(sha256_hex(canonical_json))


def run_perf_benchmark_plan(
    *,
    tenant_id: str,
    route: str,
    baseline_p95_ms: float,
    cache_hit_ratio: float,
    coalesced_requests: int = 1,
    ttl_seconds: int = 60,
    query_params: dict[str, Any] | None = None,
    fallback_used: bool = False,
) -> tuple[dict[str, Any], str]:
    """Compute edge caching, singleflight coalescing, and P95 latency reduction plan."""
    if isinstance(baseline_p95_ms, bool) or baseline_p95_ms <= 0:
        raise ValueError("baseline_p95_ms must be a positive number.")
    if isinstance(cache_hit_ratio, bool) or not (0.0 <= cache_hit_ratio <= 1.0):
        raise ValueError("cache_hit_ratio must be between 0.0 and 1.0 inclusive.")
    if isinstance(coalesced_requests, bool) or coalesced_requests < 1:
        raise ValueError("coalesced_requests must be an integer >= 1.")
    if isinstance(ttl_seconds, bool) or ttl_seconds < 1:
        raise ValueError("ttl_seconds must be an integer >= 1.")

    normalized_params: dict[str, Any] = dict(query_params) if query_params is not None else {}
    cache_key = compute_cache_key(tenant_id, route, normalized_params)

    if fallback_used:
        cache_backend = "in_memory_lru_fallback"
        cache_tier = "l1_local_lru"
        cache_hit_latency_ms = min(6.5, baseline_p95_ms * 0.1)
        effective_hit_ratio = round(cache_hit_ratio * 0.85, 4)
    else:
        cache_backend = "redis_edge_l2_with_l1_lru"
        cache_tier = "l1_lru_l2_redis"
        cache_hit_latency_ms = min(8.0, baseline_p95_ms * 0.08)
        effective_hit_ratio = round(cache_hit_ratio, 4)

    swr_seconds = max(5, min(300, ttl_seconds // 2))
    lru_max_entries = 10_000 if cache_hit_ratio >= 0.7 else 4_096
    eviction_policy = "adaptive_lfu_lru" if cache_hit_ratio >= 0.6 else "short_ttl_lru"

    origin_calls_avoided = coalesced_requests - 1
    coalescing_efficiency_pct = round(
        (origin_calls_avoided / coalesced_requests) * 100.0,
        2,
    )
    miss_savings_ratio = 0.35 * (1.0 - (1.0 / coalesced_requests))
    coalesced_miss_p95_ms = round(baseline_p95_ms * (1.0 - miss_savings_ratio), 2)

    hit_component = effective_hit_ratio * cache_hit_latency_ms
    miss_component = (1.0 - effective_hit_ratio) * coalesced_miss_p95_ms
    optimized_p95_ms = round(
        max(1.0, min(baseline_p95_ms, hit_component + miss_component)),
        2,
    )
    reduction_pct = round(
        ((baseline_p95_ms - optimized_p95_ms) / baseline_p95_ms) * 100.0,
        2,
    )
    sla_met = reduction_pct >= SLA_REDUCTION_PCT

    result_dict: dict[str, Any] = {
        "tenant_id": tenant_id.strip(),
        "route": route.strip(),
        "cache_key": cache_key,
        "baseline_p95_ms": round(float(baseline_p95_ms), 2),
        "optimized_p95_ms": optimized_p95_ms,
        "reduction_pct": reduction_pct,
        "sla_threshold_pct": SLA_REDUCTION_PCT,
        "sla_met": sla_met,
        "cache_hit_ratio": round(float(cache_hit_ratio), 4),
        "effective_hit_ratio": effective_hit_ratio,
        "ttl_seconds": ttl_seconds,
        "fallback_used": fallback_used,
        "cache_strategy": {
            "backend": cache_backend,
            "tier": cache_tier,
            "eviction_policy": eviction_policy,
            "lru_max_entries": lru_max_entries,
            "ttl_seconds": ttl_seconds,
            "stale_while_revalidate_seconds": swr_seconds,
            "estimated_hit_latency_ms": round(cache_hit_latency_ms, 2),
        },
        "singleflight": {
            "coalesced_requests": coalesced_requests,
            "origin_calls_avoided": origin_calls_avoided,
            "coalescing_efficiency_pct": coalescing_efficiency_pct,
            "coalesced_miss_p95_ms": coalesced_miss_p95_ms,
        },
        "query_params": normalized_params,
    }

    canonical_result = json.dumps(
        result_dict,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    checksum_sha256 = str(sha256_hex(canonical_result))
    return result_dict, checksum_sha256


def _execute_domain_f21(tenant_id: str, actor_id: str, body: dict[str, Any]) -> tuple[dict[str, Any], str]:
    route = str(body.get("route") or "/api/v2/open_notion/health")
    qp = body.get("query_params") if isinstance(body.get("query_params"), dict) else {}
    return run_perf_benchmark_plan(
        tenant_id=tenant_id,
        route=route,
        baseline_p95_ms=float(body.get("baseline_p95_ms", 200.0)),
        cache_hit_ratio=float(body.get("cache_hit_ratio", 0.75)),
        coalesced_requests=int(body.get("coalesced_requests", 4)),
        ttl_seconds=int(body.get("ttl_seconds", 60)),
        query_params=qp,
        fallback_used=bool(body.get("fallback_used", False)),
    )


def _b5_cloud_event(
    tenant_id: str, record_id: str, event_type: str, source_suffix: str, data: dict[str, Any]
) -> dict[str, Any]:
    return {
        "specversion": "1.0",
        "id": f"evt-{record_id}",
        "source": f"/open_notion/tenants/{tenant_id}/{source_suffix}",
        "type": event_type,
        "datacontenttype": "application/json",
        "subject": record_id,
        "data": data,
    }


def _b5_sse_response(event_name: str, payload: dict[str, Any]) -> HttpResponse:
    body = f"event: {event_name}\ndata: {json.dumps(payload, sort_keys=True)}\n\n"
    resp = HttpResponse(body, content_type="text/event-stream; charset=utf-8")
    resp["Cache-Control"] = "no-store"
    resp["X-Accel-Buffering"] = "no"
    return resp


class EdgeCachingStreamingView(APIView):
    """DRF REST view for R07-F21 Edge Caching, Streaming & Latency Optimization."""

    permission_classes: list[Any] = []
    repo = Batch1Repository(OpenNotionF21PerfBenchmarkRunState)

    def _auth_and_guard(self, request: Request, *, require_write: bool = False) -> Any:
        perm = "open_notion:write" if require_write else "open_notion:read"
        principal = authenticate_request(request, required_permission=perm)
        enforce_rate_limit(principal.tenant_id, "r07_f21")
        check_circuit_breaker(principal.tenant_id, "r07_f21")
        return principal

    def get(self, request: Request, record_id: str | None = None) -> HttpResponse | Response:
        try:
            principal = self._auth_and_guard(request, require_write=False)
        except AuthGuardError as exc:
            return error_response(exc)

        wants_sse = request.query_params.get("stream") == "1" or "text/event-stream" in request.headers.get(
            "Accept", ""
        )
        if record_id:
            data = self.repo.get_for_tenant(principal.tenant_id, record_id)
            if not data:
                return no_store_response({"error": "not_found", "record_id": record_id}, status=404)
            evt = _b5_cloud_event(principal.tenant_id, record_id, EVENT_TYPE, "f21", data)
            if wants_sse:
                return _b5_sse_response("r07_f21.item", evt)
            return no_store_response({"item": data, "event": evt})

        cursor = request.query_params.get("cursor") or None
        try:
            limit = max(1, min(100, int(request.query_params.get("limit", "25"))))
        except ValueError:
            return no_store_response({"error": "invalid_limit"}, status=400)

        items, next_cursor = self.repo.list_for_tenant_cursor(principal.tenant_id, limit=limit, cursor=cursor)
        payload = {
            "items": items,
            "next_cursor": next_cursor,
            "contract_id": CONTRACT_ID,
            "event_type": EVENT_TYPE,
        }
        if wants_sse:
            return _b5_sse_response("r07_f21.list", payload)
        return no_store_response(payload)

    def post(self, request: Request, record_id: str | None = None) -> Response:
        t0 = time.perf_counter()
        try:
            principal = self._auth_and_guard(request, require_write=True)
        except AuthGuardError as exc:
            return error_response(exc)

        body = request.data if isinstance(request.data, dict) else {}
        idem_key = request.headers.get("Idempotency-Key", "").strip() or None
        if idem_key:
            try:
                cached = check_idempotency(principal.tenant_id, "r07_f21", idem_key, body)
                if cached is not None:
                    status_code, resp_payload = cached
                    return no_store_response({**resp_payload, "idempotent_replay": True}, status=status_code)
            except AuthGuardError as exc:
                return error_response(exc)

        try:
            result, checksum = _execute_domain_f21(principal.tenant_id, principal.actor_id, body)
        except (TypeError, ValueError) as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        stored_payload = {**body, "result_json": result, "contract_id": CONTRACT_ID, "checksum_sha256": checksum}
        serialized = self.repo.create_record(
            tenant_id=principal.tenant_id,
            idempotency_key=idem_key,
            status="active",
            payload_json=stored_payload,
            audit_checksum=checksum,
            latency_ms=latency_ms,
        )
        rec_id = str(serialized["id"])
        append_usage_ledger(
            tenant_id=principal.tenant_id,
            feature_id="R07-F21",
            actor_id=principal.actor_id,
            resource_id=rec_id,
            units_consumed=1,
            cost_usd_micros=100,
        )
        item_out = {**serialized, "result_json": result, "checksum_sha256": checksum}
        resp_body = {
            "item": item_out,
            "event": _b5_cloud_event(principal.tenant_id, rec_id, EVENT_TYPE, "f21", item_out),
        }
        if idem_key:
            save_idempotency(principal.tenant_id, "r07_f21", idem_key, body, 201, resp_body)
        return no_store_response(resp_body, status=201)

    def patch(self, request: Request, record_id: str | None = None) -> Response:
        t0 = time.perf_counter()
        try:
            principal = self._auth_and_guard(request, require_write=True)
        except AuthGuardError as exc:
            return error_response(exc)

        if not record_id:
            return no_store_response({"error": "record_id_required"}, status=400)

        body = request.data if isinstance(request.data, dict) else {}
        expected_version = body.get("expected_version")
        if not isinstance(expected_version, int) or isinstance(expected_version, bool) or expected_version < 1:
            return no_store_response(
                {"error": "invalid_expected_version", "detail": "expected_version integer >= 1 required."},
                status=400,
            )

        existing = self.repo.get_for_tenant(principal.tenant_id, record_id)
        if not existing:
            return no_store_response({"error": "not_found", "record_id": record_id}, status=404)

        raw_prev = existing.get("payload_json")
        prev_payload: dict[str, Any] = raw_prev if isinstance(raw_prev, dict) else {}
        merged_body = {k: v for k, v in prev_payload.items() if k != "result_json"}
        merged_body.update({k: v for k, v in body.items() if k != "expected_version"})

        try:
            result, checksum = _execute_domain_f21(principal.tenant_id, principal.actor_id, merged_body)
        except (TypeError, ValueError) as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        stored_payload = {**merged_body, "result_json": result, "contract_id": CONTRACT_ID, "checksum_sha256": checksum}
        try:
            updated = self.repo.update_record(
                tenant_id=principal.tenant_id,
                record_id=record_id,
                expected_version=expected_version,
                status=str(body.get("status", existing.get("status", "active"))),
                payload_json=stored_payload,
                audit_checksum=checksum,
                latency_ms=latency_ms,
            )
        except VersionConflictError as exc:
            return no_store_response(
                {
                    "error": "version_conflict",
                    "detail": str(exc),
                    "expected_version": exc.expected_version,
                    "actual_version": exc.actual_version,
                },
                status=409,
            )

        item_out = {**updated, "result_json": result, "checksum_sha256": checksum}
        return no_store_response(
            {"item": item_out, "event": _b5_cloud_event(principal.tenant_id, record_id, EVENT_TYPE, "f21", item_out)}
        )

    def delete(self, request: Request, record_id: str | None = None) -> Response:
        try:
            principal = self._auth_and_guard(request, require_write=True)
        except AuthGuardError as exc:
            return error_response(exc)

        if not record_id:
            return no_store_response({"error": "record_id_required"}, status=400)

        deleted = self.repo.soft_delete(principal.tenant_id, record_id)
        if not deleted:
            return no_store_response({"error": "not_found", "record_id": record_id}, status=404)
        return no_store_response({"deleted": True, "record_id": record_id, "ledger_refunded": False})
