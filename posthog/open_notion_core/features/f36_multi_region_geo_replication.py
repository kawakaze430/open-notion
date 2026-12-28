"""R07-F36: Active-Active Multi-Region Geo-Replication (internal.core.v1).

Implements deterministic geo-DNS + lowest-latency region routing, replication
plan checksum generation, optimistic-locked shard directory CRUD, cursor
pagination, optional Server-Sent Events (SSE) streaming, idempotency, rate
limiting, circuit breaker enforcement, and usage ledger accounting.
"""

from __future__ import annotations

import re
import json
import time
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

from django.http import StreamingHttpResponse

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
from posthog.open_notion_core.feature_models.f36_models import OpenNotionF36RegionalShardDirectory

FEATURE_ID: str = "R07-F36"
FEATURE_KEY: str = "f36_multi_region_geo_replication"
CONTRACT_ID: str = "internal.core.v1"
EVENT_TYPE: str = "com.strataiq.r07.active_active_multi_region_geo_replication.v1"

SLA_TTFB_THRESHOLD_MS: float = 80.0
DEFAULT_COST_USD_MICROS: int = 100
DEFAULT_LIST_LIMIT: int = 50
MAX_LIST_LIMIT: int = 200
DEFAULT_REGIONS: tuple[str, ...] = ("us-east-1", "us-west-2", "eu-west-1", "ap-south-1")

_REGION_CODE_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")

_MACRO_LATENCY_MS: dict[tuple[str, str], float] = {
    ("us", "eu"): 85.0,
    ("eu", "us"): 85.0,
    ("us", "ap"): 145.0,
    ("ap", "us"): 145.0,
    ("eu", "ap"): 115.0,
    ("ap", "eu"): 115.0,
}


def _normalize_region(value: str) -> str:
    """Normalize and validate a cloud region identifier."""
    normalized = str(value).strip().lower()
    if not normalized or not _REGION_CODE_RE.match(normalized):
        raise ValueError(f"Invalid region identifier: {value!r}")
    return normalized


def _estimate_geo_dns_latency_ms(client_region: str, target_region: str) -> float:
    """Deterministically estimate RTT/TTFB latency via geo-DNS prefix affinity."""
    if client_region == target_region:
        return 12.0
    client_macro = client_region.split("-", 1)[0]
    target_macro = target_region.split("-", 1)[0]
    if client_macro == target_macro:
        return 38.0
    return _MACRO_LATENCY_MS.get((client_macro, target_macro), 120.0)


def _canonical_json(data: dict[str, Any]) -> str:
    """Serialize a dictionary into canonical sorted compact JSON."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"))


def _dedupe_regions(regions: list[str]) -> list[str]:
    """Normalize and deduplicate region identifiers while preserving order."""
    seen: set[str] = set()
    cleaned: list[str] = []
    for raw in regions:
        region = _normalize_region(raw)
        if region not in seen:
            seen.add(region)
            cleaned.append(region)
    return cleaned


def _normalize_latency_map(latency_map_ms: dict[str, float] | None) -> dict[str, float]:
    """Normalize latency map keys and ensure finite non-negative float values."""
    if not latency_map_ms:
        return {}
    normalized: dict[str, float] = {}
    for raw_region, raw_latency in latency_map_ms.items():
        region = _normalize_region(raw_region)
        latency = float(raw_latency)
        if latency < 0.0:
            raise ValueError(f"Negative latency for region {region!r}: {latency}")
        normalized[region] = round(latency, 3)
    return normalized


def select_home_region(
    client_region: str,
    active_regions: list[str],
    latency_map_ms: dict[str, float] | None = None,
) -> tuple[str, float]:
    """Select the optimal active region via deterministic geo-DNS + lowest latency.

    Args:
        client_region: Originating client region code (e.g. ``"eu-west-1"``).
        active_regions: Non-empty list of currently active region codes.
        latency_map_ms: Optional mapping of region code to measured TTFB in ms.

    Returns:
        Tuple of ``(selected_region, estimated_ttfb_ms)``.
    """
    norm_client = _normalize_region(client_region)
    candidates = _dedupe_regions(active_regions)
    if not candidates:
        raise ValueError("active_regions must contain at least one region")

    norm_latencies = _normalize_latency_map(latency_map_ms)

    def _rank(region: str) -> tuple[float, int, str]:
        latency = norm_latencies.get(region, _estimate_geo_dns_latency_ms(norm_client, region))
        exact_mismatch = 0 if region == norm_client else 1
        return (latency, exact_mismatch, region)

    best_region = min(candidates, key=_rank)
    best_latency = norm_latencies.get(best_region, _estimate_geo_dns_latency_ms(norm_client, best_region))
    return best_region, round(float(best_latency), 3)


def build_geo_replication_plan(
    *,
    tenant_id: str,
    home_region: str,
    replica_regions: list[str],
    client_region: str,
    latency_map_ms: dict[str, float] | None = None,
    fallback_used: bool = False,
) -> tuple[dict[str, Any], str]:
    """Build a deterministic active-active multi-region geo-replication plan.

    Returns:
        Tuple of ``(plan_payload, checksum_sha256)``.
    """
    norm_tenant = str(tenant_id).strip()
    if not norm_tenant:
        raise ValueError("tenant_id must be a non-empty string")

    norm_home = _normalize_region(home_region)
    norm_client = _normalize_region(client_region)
    norm_replicas = [r for r in _dedupe_regions(replica_regions) if r != norm_home]
    norm_latencies = _normalize_latency_map(latency_map_ms)

    active_regions = [norm_home, *norm_replicas]
    routed_region, estimated_ttfb_ms = select_home_region(
        client_region=norm_client,
        active_regions=active_regions,
        latency_map_ms=norm_latencies,
    )
    meets_80ms_ttfb_sla = estimated_ttfb_ms < SLA_TTFB_THRESHOLD_MS

    routing_table: dict[str, Any] = {
        "contract_id": CONTRACT_ID,
        "tenant_id": norm_tenant,
        "home_region": norm_home,
        "routed_region": routed_region,
        "client_region": norm_client,
        "replica_regions": norm_replicas,
        "replication_mode": "active_active",
        "estimated_ttfb_ms": estimated_ttfb_ms,
        "meets_80ms_ttfb_sla": meets_80ms_ttfb_sla,
        "fallback_used": bool(fallback_used),
    }
    routing_table_sha256 = sha256_hex(_canonical_json(routing_table))

    result: dict[str, Any] = {
        "contract_id": CONTRACT_ID,
        "home_region": norm_home,
        "routed_region": routed_region,
        "estimated_ttfb_ms": estimated_ttfb_ms,
        "meets_80ms_ttfb_sla": meets_80ms_ttfb_sla,
        "replica_regions": norm_replicas,
        "replication_mode": "active_active",
        "routing_table_sha256": routing_table_sha256,
        "fallback_used": bool(fallback_used),
    }
    checksum = sha256_hex(_canonical_json(result))
    return result, checksum


def _build_event(
    *,
    tenant_id: str,
    actor_id: str,
    record_id: str,
    action: str,
    checksum_sha256: str,
) -> dict[str, Any]:
    """Construct a CloudEvents 1.0 envelope for geo-replication mutations."""
    return {
        "specversion": "1.0",
        "id": str(uuid.uuid4()),
        "type": EVENT_TYPE,
        "source": f"/tenants/{tenant_id}/{FEATURE_ID.lower()}",
        "subject": record_id,
        "time": datetime.now(UTC).isoformat(),
        "datacontenttype": "application/json",
        "data": {
            "feature_id": FEATURE_ID,
            "contract_id": CONTRACT_ID,
            "tenant_id": tenant_id,
            "actor_id": actor_id,
            "record_id": record_id,
            "action": action,
            "checksum_sha256": checksum_sha256,
        },
    }


def _sse_response(events: list[dict[str, Any]]) -> StreamingHttpResponse:
    """Wrap structured events in a no-store Server-Sent Events response."""

    def _event_stream() -> Iterator[bytes]:
        for payload in events:
            yield f"data: {_canonical_json(payload)}\n\n".encode()

    response = StreamingHttpResponse(_event_stream(), content_type="text/event-stream")
    response["Cache-Control"] = "no-store"
    response["X-Accel-Buffering"] = "no"
    return response


def _is_truthy_param(value: str | None) -> bool:
    return (value or "").strip().lower() in {"1", "true", "yes"}


def _extract_idempotency_key(request: Request, payload: dict[str, Any]) -> str:
    header_key = (request.headers.get("Idempotency-Key") or request.META.get("HTTP_IDEMPOTENCY_KEY") or "").strip()
    if header_key:
        return header_key
    body_key = str(payload.get("idempotency_key") or "").strip()
    if body_key:
        return body_key
    return str(uuid.uuid4())


def _parse_plan_inputs(
    payload: dict[str, Any],
    *,
    defaults: dict[str, Any] | None = None,
) -> tuple[str, list[str], str, dict[str, float] | None, bool]:
    """Validate and extract geo-replication plan inputs from request JSON."""
    base = defaults or {}
    home_region = payload.get("home_region", base.get("home_region", DEFAULT_REGIONS[0]))
    client_region = payload.get("client_region", base.get("client_region", home_region))
    raw_replicas = payload.get(
        "replica_regions",
        base.get("replica_regions", [r for r in DEFAULT_REGIONS if r != home_region]),
    )
    if not isinstance(raw_replicas, list) or not all(isinstance(r, str) for r in raw_replicas):
        raise ValueError("replica_regions must be a list of region strings")

    raw_latency_map = payload.get("latency_map_ms", base.get("latency_map_ms"))
    if raw_latency_map is not None and not isinstance(raw_latency_map, dict):
        raise ValueError("latency_map_ms must be an object mapping region names to numbers")

    fallback_used = bool(payload.get("fallback_used", base.get("fallback_used", False)))
    return str(home_region), list(raw_replicas), str(client_region), raw_latency_map, fallback_used


class MultiRegionGeoReplicationView(APIView):
    """DRF API view for R07-F36 Active-Active Multi-Region Geo-Replication."""

    def get(self, request: Request, record_id: str | None = None) -> Response | StreamingHttpResponse:
        """Fetch a single regional shard directory record or list with cursor pagination.

        Supports ``?stream=1`` for Server-Sent Events (SSE) output.
        """
        try:
            auth = authenticate_request(request, required_permission="open_notion:read")
            enforce_rate_limit(auth.tenant_id, FEATURE_KEY)
            cb_state = check_circuit_breaker(auth.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

        if cb_state == "open":
            return no_store_response(
                {"error": "circuit_breaker_open", "feature_id": FEATURE_ID},
                status=503,
            )

        repo = Batch1Repository(OpenNotionF36RegionalShardDirectory)
        stream_enabled = _is_truthy_param(request.query_params.get("stream"))
        target_id = record_id or request.query_params.get("record_id")

        if target_id:
            item = repo.get_for_tenant(auth.tenant_id, target_id)
            if item is None:
                return no_store_response(
                    {"error": "not_found", "record_id": target_id},
                    status=404,
                )
            if stream_enabled:
                return _sse_response(
                    [
                        {"event": "item", "contract_id": CONTRACT_ID, "item": item},
                        {"event": "done", "contract_id": CONTRACT_ID, "count": 1},
                    ]
                )
            return no_store_response({"item": item, "contract_id": CONTRACT_ID}, status=200)

        raw_limit = request.query_params.get("limit")
        if raw_limit is None:
            limit = DEFAULT_LIST_LIMIT
        else:
            try:
                limit = int(raw_limit)
            except (TypeError, ValueError):
                return no_store_response(
                    {"error": "invalid_limit", "detail": "limit must be an integer"},
                    status=400,
                )
            if limit < 1 or limit > MAX_LIST_LIMIT:
                return no_store_response(
                    {
                        "error": "invalid_limit",
                        "detail": f"limit must be between 1 and {MAX_LIST_LIMIT}",
                    },
                    status=400,
                )

        cursor = request.query_params.get("cursor") or None
        items, next_cursor = repo.list_for_tenant_cursor(auth.tenant_id, limit=limit, cursor=cursor)

        if stream_enabled:
            sse_events: list[dict[str, Any]] = [
                {"event": "item", "contract_id": CONTRACT_ID, "item": entry} for entry in items
            ]
            sse_events.append(
                {
                    "event": "done",
                    "contract_id": CONTRACT_ID,
                    "count": len(items),
                    "next_cursor": next_cursor,
                }
            )
            return _sse_response(sse_events)

        return no_store_response(
            {"items": items, "next_cursor": next_cursor, "contract_id": CONTRACT_ID},
            status=200,
        )

    def post(self, request: Request) -> Response:
        """Create an active-active multi-region geo-replication plan record."""
        try:
            auth = authenticate_request(request, required_permission="open_notion:write")
            enforce_rate_limit(auth.tenant_id, FEATURE_KEY)
            cb_state = check_circuit_breaker(auth.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

        if cb_state == "open":
            return no_store_response(
                {"error": "circuit_breaker_open", "feature_id": FEATURE_ID},
                status=503,
            )

        payload = request.data
        if not isinstance(payload, dict):
            return no_store_response(
                {"error": "invalid_payload", "detail": "JSON body must be an object"},
                status=400,
            )

        idempotency_key = _extract_idempotency_key(request, payload)
        try:
            cached = check_idempotency(auth.tenant_id, FEATURE_KEY, idempotency_key, payload)
        except AuthGuardError as exc:
            return error_response(exc)
        if cached is not None:
            cached_status, cached_body = cached
            return no_store_response(cached_body, status=cached_status)

        try:
            home_region, replica_regions, client_region, latency_map_ms, fallback_used = _parse_plan_inputs(payload)
            started_ns = time.perf_counter_ns()
            result, checksum = build_geo_replication_plan(
                tenant_id=auth.tenant_id,
                home_region=home_region,
                replica_regions=replica_regions,
                client_region=client_region,
                latency_map_ms=latency_map_ms,
                fallback_used=fallback_used,
            )
            latency_ms = round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 3)
        except (TypeError, ValueError) as exc:
            return no_store_response(
                {"error": "validation_error", "detail": str(exc)},
                status=400,
            )

        repo = Batch1Repository(OpenNotionF36RegionalShardDirectory)
        serialized = repo.create_record(
            tenant_id=auth.tenant_id,
            idempotency_key=idempotency_key or "",
            status="active",
            payload_json=result,
            audit_checksum=checksum,
            latency_ms=latency_ms,
        )
        resource_id = str(serialized.get("id") or serialized.get("record_id") or "")
        evt = _build_event(
            tenant_id=auth.tenant_id,
            actor_id=auth.actor_id,
            record_id=resource_id,
            action="created",
            checksum_sha256=checksum,
        )

        append_usage_ledger(
            tenant_id=auth.tenant_id,
            feature_id=FEATURE_ID,
            actor_id=auth.actor_id,
            resource_id=resource_id,
            units_consumed=1,
            cost_usd_micros=DEFAULT_COST_USD_MICROS,
        )

        response_body: dict[str, Any] = {
            "item": {**serialized, "result_json": result, "checksum_sha256": checksum},
            "event": evt,
        }
        save_idempotency(auth.tenant_id, FEATURE_KEY, idempotency_key, payload, 201, response_body)
        return no_store_response(response_body, status=201)

    def patch(self, request: Request, record_id: str | None = None) -> Response:
        """Update an existing shard directory record with optimistic version locking."""
        try:
            auth = authenticate_request(request, required_permission="open_notion:write")
            enforce_rate_limit(auth.tenant_id, FEATURE_KEY)
            cb_state = check_circuit_breaker(auth.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

        if cb_state == "open":
            return no_store_response(
                {"error": "circuit_breaker_open", "feature_id": FEATURE_ID},
                status=503,
            )

        payload = request.data
        if not isinstance(payload, dict):
            return no_store_response(
                {"error": "invalid_payload", "detail": "JSON body must be an object"},
                status=400,
            )

        target_id = record_id or payload.get("record_id") or request.query_params.get("record_id")
        if not target_id or not isinstance(target_id, str):
            return no_store_response(
                {"error": "missing_record_id", "detail": "record_id is required"},
                status=400,
            )

        raw_version = payload.get("expected_version")
        if isinstance(raw_version, bool) or not isinstance(raw_version, int) or raw_version < 1:
            return no_store_response(
                {
                    "error": "invalid_expected_version",
                    "detail": "expected_version must be a positive integer",
                },
                status=400,
            )
        expected_version: int = raw_version

        repo = Batch1Repository(OpenNotionF36RegionalShardDirectory)
        existing = repo.get_for_tenant(auth.tenant_id, target_id)
        if existing is None:
            return no_store_response(
                {"error": "not_found", "record_id": target_id},
                status=404,
            )

        existing_payload = existing.get("payload_json")
        defaults = existing_payload if isinstance(existing_payload, dict) else {}

        try:
            home_region, replica_regions, client_region, latency_map_ms, fallback_used = _parse_plan_inputs(
                payload, defaults=defaults
            )
            started_ns = time.perf_counter_ns()
            result, checksum = build_geo_replication_plan(
                tenant_id=auth.tenant_id,
                home_region=home_region,
                replica_regions=replica_regions,
                client_region=client_region,
                latency_map_ms=latency_map_ms,
                fallback_used=fallback_used,
            )
            latency_ms = round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 3)
        except (TypeError, ValueError) as exc:
            return no_store_response(
                {"error": "validation_error", "detail": str(exc)},
                status=400,
            )

        try:
            serialized = repo.update_record(
                tenant_id=auth.tenant_id,
                record_id=target_id,
                expected_version=expected_version,
                status="active",
                payload_json=result,
                audit_checksum=checksum,
                latency_ms=latency_ms,
            )
        except VersionConflictError:
            return no_store_response(
                {
                    "error": "version_conflict",
                    "record_id": target_id,
                    "expected_version": expected_version,
                },
                status=409,
            )

        evt = _build_event(
            tenant_id=auth.tenant_id,
            actor_id=auth.actor_id,
            record_id=target_id,
            action="updated",
            checksum_sha256=checksum,
        )
        return no_store_response(
            {
                "item": {**serialized, "result_json": result, "checksum_sha256": checksum},
                "event": evt,
            },
            status=200,
        )

    def delete(self, request: Request, record_id: str | None = None) -> Response:
        """Soft-delete a regional shard directory record without refunding usage ledger."""
        try:
            auth = authenticate_request(request, required_permission="open_notion:write")
            enforce_rate_limit(auth.tenant_id, FEATURE_KEY)
            cb_state = check_circuit_breaker(auth.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

        if cb_state == "open":
            return no_store_response(
                {"error": "circuit_breaker_open", "feature_id": FEATURE_ID},
                status=503,
            )

        target_id = record_id or request.query_params.get("record_id")
        if not target_id or not isinstance(target_id, str):
            return no_store_response(
                {"error": "missing_record_id", "detail": "record_id is required"},
                status=400,
            )

        repo = Batch1Repository(OpenNotionF36RegionalShardDirectory)
        deleted = repo.soft_delete(auth.tenant_id, target_id)
        if not deleted:
            return no_store_response(
                {"error": "not_found", "record_id": target_id},
                status=404,
            )

        return no_store_response(
            {
                "deleted": True,
                "record_id": target_id,
                "ledger_refunded": False,
                "contract_id": CONTRACT_ID,
            },
            status=200,
        )


__all__ = [
    "CONTRACT_ID",
    "EVENT_TYPE",
    "FEATURE_ID",
    "MultiRegionGeoReplicationView",
    "build_geo_replication_plan",
    "select_home_region",
]
