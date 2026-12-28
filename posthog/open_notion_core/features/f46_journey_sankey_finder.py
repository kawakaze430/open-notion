"""R07-F46: Live Journey Sankey & Dead-End Path Finder."""

from __future__ import annotations

import re
import json
import time
import uuid
from collections import Counter
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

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
from posthog.open_notion_core.feature_models.f46_models import OpenNotionF46JourneySankeyPath

FEATURE_ID = "R07-F46"
FEATURE_KEY = "f46_journey_sankey_finder"
EVENT_TYPE = "com.strataiq.r07.live_journey_sankey_dead_end_path_finder.v1"

SLA_LATENCY_MS = 800.0
DEFAULT_MAX_STEPS = 10
DEFAULT_COST_USD_MICROS = 100

_UUID_SEGMENT_RE = re.compile(
    r"/(?:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9a-fA-F]{32})(?=/|$)"
)
_NUMERIC_SEGMENT_RE = re.compile(r"/\d+(?=/|$)")
_MULTI_SLASH_RE = re.compile(r"/{2,}")


def normalize_url_path(url: str) -> str:
    """Normalize a URL path by collapsing UUIDs and numeric IDs to prevent high cardinality."""
    raw = url.strip()
    if not raw:
        return "/"

    parsed = urlsplit(raw)
    path = parsed.path if parsed.path else "/"
    if not path.startswith("/"):
        path = f"/{path}"

    path = _MULTI_SLASH_RE.sub("/", path)
    path = _UUID_SEGMENT_RE.sub("/:uuid", path)
    path = _NUMERIC_SEGMENT_RE.sub("/:id", path)

    if len(path) > 1 and path.endswith("/"):
        path = path.rstrip("/")
    return path


def anonymize_session_id(session_id: str) -> str:
    """Hash a raw session ID so raw identifiers are never persisted."""
    return sha256_hex(session_id.strip())


def _canonical_checksum(payload: dict[str, Any]) -> str:
    serialized = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return sha256_hex(serialized)


def _has_journey_loop(paths: list[str]) -> bool:
    """Detect immediate self-loops (A->A) or short ping-pong cycles (A->B->A)."""
    for idx in range(len(paths) - 1):
        if paths[idx] == paths[idx + 1]:
            return True
    for idx in range(len(paths) - 2):
        if paths[idx] == paths[idx + 2]:
            return True
    return False


def build_journey_sankey(sessions: list[dict[str, Any]], *, max_steps: int = DEFAULT_MAX_STEPS) -> dict[str, Any]:
    """Build Sankey transition edges, dead-end drop-off nodes, and loop statistics."""
    if max_steps < 1:
        raise ValueError("max_steps must be >= 1")

    start_ns = time.perf_counter_ns()
    edge_counts: Counter[tuple[str, str]] = Counter()
    dead_end_counts: Counter[str] = Counter()
    anonymized_hashes: list[str] = []
    loop_sessions_count = 0

    for session in sessions:
        raw_session_id = str(session.get("session_id", ""))
        anonymized_hashes.append(anonymize_session_id(raw_session_id))

        raw_paths = session.get("paths", [])
        if not isinstance(raw_paths, list):
            continue

        normalized_paths = [
            normalize_url_path(str(p)) for p in raw_paths[:max_steps] if p is not None and str(p).strip()
        ]
        if not normalized_paths:
            continue

        if _has_journey_loop(normalized_paths):
            loop_sessions_count += 1

        for idx in range(len(normalized_paths) - 1):
            edge_counts[(normalized_paths[idx], normalized_paths[idx + 1])] += 1

        dead_end_counts[normalized_paths[-1]] += 1

    edges: list[dict[str, Any]] = [
        {"source": source, "target": target, "count": count}
        for (source, target), count in sorted(
            edge_counts.items(),
            key=lambda item: (-item[1], item[0][0], item[0][1]),
        )
    ]

    dead_end_paths: list[dict[str, Any]] = [
        {"path": path, "drop_off_count": count}
        for path, count in sorted(
            dead_end_counts.items(),
            key=lambda item: (-item[1], item[0]),
        )
    ]

    elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
    return {
        "edges": edges,
        "dead_end_paths": dead_end_paths,
        "loop_sessions_count": loop_sessions_count,
        "anonymized_session_hashes": anonymized_hashes,
        "total_sessions": len(anonymized_hashes),
        "max_steps": max_steps,
        "processing_latency_ms": round(elapsed_ms, 3),
        "meets_800ms_sla": elapsed_ms <= SLA_LATENCY_MS,
    }


def _build_event(
    *,
    tenant_id: str,
    actor_id: str,
    record_id: str,
    checksum: str,
    result: dict[str, Any],
) -> dict[str, Any]:
    return {
        "specversion": "1.0",
        "id": str(uuid.uuid4()),
        "source": f"urn:strataiq:{FEATURE_KEY}",
        "type": EVENT_TYPE,
        "subject": record_id,
        "time": datetime.now(UTC).isoformat(),
        "datacontenttype": "application/json",
        "data": {
            "feature_id": FEATURE_ID,
            "tenant_id": tenant_id,
            "actor_id": actor_id,
            "record_id": record_id,
            "checksum_sha256": checksum,
            "total_sessions": result["total_sessions"],
            "edge_count": len(result["edges"]),
            "dead_end_count": len(result["dead_end_paths"]),
            "loop_sessions_count": result["loop_sessions_count"],
            "meets_800ms_sla": result["meets_800ms_sla"],
        },
    }


def _extract_payload(request: Request) -> dict[str, Any]:
    data = request.data
    if isinstance(data, dict):
        return dict(data)
    return {}


def _extract_sessions_and_max_steps(payload: dict[str, Any]) -> tuple[list[dict[str, Any]], int]:
    raw_sessions = payload.get("sessions", [])
    if not isinstance(raw_sessions, list):
        raise ValueError("'sessions' must be a list of session objects")
    sessions: list[dict[str, Any]] = [s for s in raw_sessions if isinstance(s, dict)]

    raw_max_steps = payload.get("max_steps", DEFAULT_MAX_STEPS)
    max_steps = int(raw_max_steps)
    if max_steps < 1:
        raise ValueError("'max_steps' must be >= 1")
    return sessions, max_steps


def _idempotency_key(request: Request) -> str:
    header_val = request.headers.get("Idempotency-Key") or request.headers.get("X-Idempotency-Key") or ""
    return header_val.strip()


class JourneySankeyFinderView(APIView):
    """REST endpoint for R07-F46 Live Journey Sankey & Dead-End Path Finder."""

    authentication_classes: list[Any] = []
    permission_classes: list[Any] = []

    def _repo(self) -> Batch1Repository:
        return Batch1Repository(OpenNotionF46JourneySankeyPath)

    def get(self, request: Request, record_id: str | None = None) -> Response | HttpResponse:
        try:
            auth = authenticate_request(request, required_permission="open_notion:read")
            enforce_rate_limit(auth.tenant_id, FEATURE_KEY)
            check_circuit_breaker(auth.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

        repo = self._repo()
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
        payload = _extract_payload(request)
        idem_key = _idempotency_key(request)

        try:
            auth = authenticate_request(request, required_permission="open_notion:write")
            enforce_rate_limit(auth.tenant_id, FEATURE_KEY)
            check_circuit_breaker(auth.tenant_id, FEATURE_KEY)
            cached = check_idempotency(auth.tenant_id, FEATURE_KEY, idem_key, payload)
        except AuthGuardError as exc:
            return error_response(exc)

        if cached is not None:
            return no_store_response(cached[1], status=cached[0])

        try:
            sessions, max_steps = _extract_sessions_and_max_steps(payload)
        except (TypeError, ValueError) as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        t0 = time.perf_counter_ns()
        result = build_journey_sankey(sessions, max_steps=max_steps)
        latency_ms = max(0, int((time.perf_counter_ns() - t0) / 1_000_000))
        checksum = _canonical_checksum(result)

        repo = self._repo()
        rec = repo.create_record(
            tenant_id=auth.tenant_id,
            idempotency_key=idem_key or "",
            status="active",
            payload_json=result,
            audit_checksum=checksum,
            latency_ms=latency_ms,
        )

        record_id = str(rec["id"])
        append_usage_ledger(
            tenant_id=auth.tenant_id,
            feature_id=FEATURE_ID,
            actor_id=auth.actor_id,
            resource_id=record_id,
            units_consumed=1,
            cost_usd_micros=DEFAULT_COST_USD_MICROS,
        )

        evt = _build_event(
            tenant_id=auth.tenant_id,
            actor_id=auth.actor_id,
            record_id=record_id,
            checksum=checksum,
            result=result,
        )
        body: dict[str, Any] = {
            "item": {**rec, "result_json": result, "checksum_sha256": checksum},
            "event": evt,
        }
        save_idempotency(auth.tenant_id, FEATURE_KEY, idem_key, payload, 201, body)
        return no_store_response(body, status=201)

    def put(self, request: Request, record_id: str | None = None) -> Response:
        payload = _extract_payload(request)
        try:
            auth = authenticate_request(request, required_permission="open_notion:write")
            enforce_rate_limit(auth.tenant_id, FEATURE_KEY)
            check_circuit_breaker(auth.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

        target_id = (record_id or str(payload.get("id", ""))).strip()
        if not target_id:
            return no_store_response({"error": "validation_error", "detail": "record id is required"}, status=400)

        try:
            expected_version = int(payload.get("expected_version", payload.get("version", 1)))
            sessions, max_steps = _extract_sessions_and_max_steps(payload)
        except (TypeError, ValueError) as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        t0 = time.perf_counter_ns()
        result = build_journey_sankey(sessions, max_steps=max_steps)
        latency_ms = max(0, int((time.perf_counter_ns() - t0) / 1_000_000))
        checksum = _canonical_checksum(result)

        repo = self._repo()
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

        if updated is None:
            return no_store_response({"error": "not_found", "detail": f"record {target_id} not found"}, status=404)

        evt = _build_event(
            tenant_id=auth.tenant_id,
            actor_id=auth.actor_id,
            record_id=str(updated["id"]),
            checksum=checksum,
            result=result,
        )
        return no_store_response(
            {
                "item": {**updated, "result_json": result, "checksum_sha256": checksum},
                "event": evt,
            },
            status=200,
        )

    def patch(self, request: Request, record_id: str | None = None) -> Response:
        return self.put(request, record_id=record_id)

    def delete(self, request: Request, record_id: str | None = None) -> Response:
        payload = _extract_payload(request)
        try:
            auth = authenticate_request(request, required_permission="open_notion:write")
            enforce_rate_limit(auth.tenant_id, FEATURE_KEY)
            check_circuit_breaker(auth.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

        target_id = (record_id or str(request.query_params.get("id", "")) or str(payload.get("id", ""))).strip()
        if not target_id:
            return no_store_response({"error": "validation_error", "detail": "record id is required"}, status=400)

        repo = self._repo()
        deleted = repo.soft_delete(auth.tenant_id, target_id)
        if not deleted:
            return no_store_response({"error": "not_found", "detail": f"record {target_id} not found"}, status=404)

        return no_store_response(
            {"deleted": True, "id": target_id, "ledger_refunded": False},
            status=200,
        )
