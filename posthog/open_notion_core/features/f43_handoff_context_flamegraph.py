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
from posthog.open_notion_core.feature_models.f43_models import OpenNotionF43AgentHandoffFlamegraph

FEATURE_ID = "R07-F43"
FEATURE_KEY = "f43_handoff_context_flamegraph"
EVENT_TYPE = "com.strataiq.r07.multi_agent_handoff_context_bloat_flamegraph.v1"

DEFAULT_LIST_LIMIT = 50
MAX_LIST_LIMIT = 200


def _canonical_json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def _coerce_non_negative_int(value: Any, field_name: str, index: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"spans[{index}].{field_name} must be an integer")
    if value < 0:
        raise ValueError(f"spans[{index}].{field_name} must be non-negative")
    return value


def _coerce_non_negative_float(value: Any, field_name: str, index: int) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"spans[{index}].{field_name} must be a number")
    result = float(value)
    if result < 0.0:
        raise ValueError(f"spans[{index}].{field_name} must be non-negative")
    return result


def _validate_trace_and_spans(
    payload: dict[str, Any],
) -> tuple[str, list[dict[str, Any]]]:
    trace_id = payload.get("trace_id")
    if not isinstance(trace_id, str) or not trace_id.strip():
        raise ValueError("trace_id must be a non-empty string")

    spans = payload.get("spans")
    if not isinstance(spans, list) or len(spans) == 0:
        raise ValueError("spans must be a non-empty list of span objects")

    for idx, span in enumerate(spans):
        if not isinstance(span, dict):
            raise ValueError(f"spans[{idx}] must be an object")

    return trace_id.strip(), spans


def _compute_depth(
    span_id: str,
    parent_map: dict[str, str | None],
    memo: dict[str, int],
) -> int:
    if span_id in memo:
        return memo[span_id]

    visited: set[str] = set()
    chain: list[str] = []
    current: str | None = span_id

    while current is not None and current not in memo and current not in visited:
        visited.add(current)
        chain.append(current)
        parent = parent_map.get(current)
        if parent is None or parent == current or parent not in parent_map:
            current = None
        else:
            current = parent

    base_depth = memo[current] + 1 if (current is not None and current in memo) else 0
    for node in reversed(chain):
        memo[node] = base_depth
        base_depth += 1

    return memo[span_id]


def build_handoff_flamegraph(
    trace_id: str,
    spans: list[dict[str, Any]],
) -> dict[str, Any]:
    """Build a multi-agent handoff and context-bloat flamegraph payload.

    Each span dict expects:
      - span_id (str)
      - parent_span_id (str | None, optional)
      - agent_name (str)
      - prompt_tokens (int)
      - completion_tokens (int)
      - duration_ms (float)

    Any non-root span missing ``parent_span_id`` is auto-linked to the first
    span's ``span_id`` and counted in ``auto_injected_parent_count``.
    """
    if not isinstance(trace_id, str) or not trace_id.strip():
        raise ValueError("trace_id must be a non-empty string")
    if not isinstance(spans, list) or len(spans) == 0:
        raise ValueError("spans must be a non-empty list")

    normalized_spans: list[dict[str, Any]] = []
    auto_injected_parent_count = 0
    root_span_id: str | None = None

    for idx, raw_span in enumerate(spans):
        if not isinstance(raw_span, dict):
            raise ValueError(f"spans[{idx}] must be a dict")

        span_id = raw_span.get("span_id")
        if not isinstance(span_id, str) or not span_id.strip():
            raise ValueError(f"spans[{idx}].span_id must be a non-empty string")
        span_id = span_id.strip()

        agent_name = raw_span.get("agent_name")
        if not isinstance(agent_name, str) or not agent_name.strip():
            raise ValueError(f"spans[{idx}].agent_name must be a non-empty string")
        agent_name = agent_name.strip()

        prompt_tokens = _coerce_non_negative_int(
            raw_span.get("prompt_tokens", 0),
            "prompt_tokens",
            idx,
        )
        completion_tokens = _coerce_non_negative_int(
            raw_span.get("completion_tokens", 0),
            "completion_tokens",
            idx,
        )
        duration_ms = _coerce_non_negative_float(
            raw_span.get("duration_ms", 0.0),
            "duration_ms",
            idx,
        )

        raw_parent = raw_span.get("parent_span_id")
        parent_span_id: str | None
        if isinstance(raw_parent, str) and raw_parent.strip():
            parent_span_id = raw_parent.strip()
        else:
            parent_span_id = None

        auto_injected_parent = False
        if idx == 0:
            root_span_id = span_id
        elif parent_span_id is None and root_span_id is not None:
            parent_span_id = root_span_id
            auto_injected_parent_count += 1
            auto_injected_parent = True

        normalized_spans.append(
            {
                "span_id": span_id,
                "parent_span_id": parent_span_id,
                "agent_name": agent_name,
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
                "duration_ms": duration_ms,
                "auto_injected_parent": auto_injected_parent,
            }
        )

    first_prompt_tokens = normalized_spans[0]["prompt_tokens"]
    max_prompt_tokens = max(s["prompt_tokens"] for s in normalized_spans)
    total_prompt_tokens = sum(s["prompt_tokens"] for s in normalized_spans)
    total_completion_tokens = sum(s["completion_tokens"] for s in normalized_spans)

    handoff_count = sum(
        1 for s in normalized_spans if s["parent_span_id"] is not None and s["parent_span_id"] != s["span_id"]
    )

    bloat_ratio = round(max_prompt_tokens / max(1, first_prompt_tokens), 4)
    estimated_compaction_savings_pct = round(
        min(60.0, max(0.0, (bloat_ratio - 1.0) * 25.0)),
        2,
    )
    compaction_recommended = bloat_ratio >= 1.5

    parent_map: dict[str, str | None] = {s["span_id"]: s["parent_span_id"] for s in normalized_spans}
    depth_memo: dict[str, int] = {}

    flamegraph_frames: list[dict[str, Any]] = []
    offset_ms = 0.0
    baseline_prompt = max(1, first_prompt_tokens)

    for order_idx, span in enumerate(normalized_spans):
        depth = _compute_depth(span["span_id"], parent_map, depth_memo)
        start_offset_ms = round(offset_ms, 3)
        offset_ms += span["duration_ms"]
        end_offset_ms = round(offset_ms, 3)
        span_total_tokens = span["prompt_tokens"] + span["completion_tokens"]
        frame_bloat_factor = round(span["prompt_tokens"] / baseline_prompt, 4)

        flamegraph_frames.append(
            {
                "order": order_idx,
                "depth": depth,
                "span_id": span["span_id"],
                "parent_span_id": span["parent_span_id"],
                "agent_name": span["agent_name"],
                "prompt_tokens": span["prompt_tokens"],
                "completion_tokens": span["completion_tokens"],
                "total_tokens": span_total_tokens,
                "duration_ms": round(span["duration_ms"], 3),
                "start_offset_ms": start_offset_ms,
                "end_offset_ms": end_offset_ms,
                "bloat_factor": frame_bloat_factor,
                "auto_injected_parent": span["auto_injected_parent"],
            }
        )

    flamegraph_frames.sort(key=lambda frame: (frame["depth"], frame["order"]))

    return {
        "feature_id": FEATURE_ID,
        "feature_key": FEATURE_KEY,
        "trace_id": trace_id.strip(),
        "span_count": len(normalized_spans),
        "handoff_count": handoff_count,
        "auto_injected_parent_count": auto_injected_parent_count,
        "first_prompt_tokens": first_prompt_tokens,
        "max_prompt_tokens": max_prompt_tokens,
        "total_prompt_tokens": total_prompt_tokens,
        "total_completion_tokens": total_completion_tokens,
        "total_duration_ms": round(offset_ms, 3),
        "bloat_ratio": bloat_ratio,
        "estimated_compaction_savings_pct": estimated_compaction_savings_pct,
        "compaction_recommended": compaction_recommended,
        "flamegraph_frames": flamegraph_frames,
    }


def _build_cloudevent(
    tenant_id: str,
    record_id: str,
    checksum: str,
    data: dict[str, Any],
) -> dict[str, Any]:
    return {
        "specversion": "1.0",
        "id": str(uuid.uuid4()),
        "source": f"urn:strataiq:tenant:{tenant_id}:{FEATURE_KEY}",
        "type": EVENT_TYPE,
        "subject": f"{FEATURE_KEY}/{record_id}",
        "time": datetime.now(UTC).isoformat(),
        "datacontenttype": "application/json",
        "audit_checksum": checksum,
        "data": data,
    }


class HandoffContextFlamegraphView(APIView):
    authentication_classes: list[Any] = []
    permission_classes: list[Any] = []

    def _repository(self) -> Batch1Repository:
        return Batch1Repository(OpenNotionF43AgentHandoffFlamegraph)

    def _guard(self, request: Request) -> Any:
        auth = authenticate_request(
            request,
            required_permission=(
                "open_notion:read" if request.method in ("GET", "HEAD", "OPTIONS") else "open_notion:write"
            ),
        )
        enforce_rate_limit(auth.tenant_id, FEATURE_KEY)
        check_circuit_breaker(auth.tenant_id, FEATURE_KEY)
        return auth

    def get(self, request: Request, record_id: str | None = None) -> Response | HttpResponse:
        try:
            auth = self._guard(request)
        except AuthGuardError as exc:
            return error_response(exc)

        repo = self._repository()

        if record_id is not None:
            record = repo.get_for_tenant(auth.tenant_id, record_id)
            if record is None:
                return no_store_response(
                    {"error": "not_found", "id": record_id},
                    status=404,
                )
            return no_store_response({"item": record}, status=200)

        cursor = request.query_params.get("cursor")
        raw_limit = request.query_params.get("limit", str(DEFAULT_LIST_LIMIT))
        try:
            limit = max(1, min(MAX_LIST_LIMIT, int(raw_limit)))
        except (TypeError, ValueError):
            return no_store_response(
                {"error": "invalid_limit", "detail": "limit must be an integer"},
                status=400,
            )

        items, next_cursor = repo.list_for_tenant_cursor(
            auth.tenant_id,
            cursor=cursor,
            limit=limit,
        )
        if request.query_params.get("stream") == "true" or "text/event-stream" in request.headers.get("Accept", ""):
            return sse_event_response(
                FEATURE_KEY, {"feature_id": FEATURE_ID, "items": items, "next_cursor": next_cursor}
            )
        return no_store_response({"items": items, "next_cursor": next_cursor}, status=200)

    def post(self, request: Request) -> Response:
        try:
            auth = self._guard(request)
        except AuthGuardError as exc:
            return error_response(exc)

        payload: dict[str, Any] = request.data if isinstance(request.data, dict) else {}
        raw_idem_key = (
            request.headers.get("Idempotency-Key")
            or request.headers.get("X-Idempotency-Key")
            or payload.get("idempotency_key")
        )
        idem_key = raw_idem_key.strip() if isinstance(raw_idem_key, str) else ""

        try:
            cached = check_idempotency(
                auth.tenant_id,
                FEATURE_KEY,
                idem_key,
                payload,
            )
        except AuthGuardError as exc:
            return error_response(exc)

        if cached is not None:
            return no_store_response(cached[1], status=cached[0])

        try:
            trace_id, spans = _validate_trace_and_spans(payload)
            start_ns = time.perf_counter_ns()
            result = build_handoff_flamegraph(trace_id, spans)
            latency_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000.0, 3)
        except ValueError as exc:
            return no_store_response(
                {"error": "validation_error", "detail": str(exc)},
                status=400,
            )

        checksum = sha256_hex(_canonical_json(result))
        repo = self._repository()
        rec = repo.create_record(
            tenant_id=auth.tenant_id,
            idempotency_key=idem_key or "",
            status="active",
            payload_json=result,
            audit_checksum=checksum,
            latency_ms=latency_ms,
        )

        record_id = str(rec.get("id", ""))
        append_usage_ledger(
            tenant_id=auth.tenant_id,
            feature_id=FEATURE_ID,
            actor_id=auth.actor_id,
            resource_id=record_id,
            units_consumed=len(spans),
            cost_usd_micros=len(spans) * 100,
        )

        evt = _build_cloudevent(auth.tenant_id, record_id, checksum, result)
        body: dict[str, Any] = {
            "item": {
                **rec,
                "result_json": result,
                "checksum_sha256": checksum,
            },
            "event": evt,
        }

        if idem_key:
            save_idempotency(auth.tenant_id, FEATURE_KEY, idem_key, payload, 201, body)

        return no_store_response(body, status=201)

    def patch(self, request: Request, record_id: str | None = None) -> Response:
        try:
            auth = self._guard(request)
        except AuthGuardError as exc:
            return error_response(exc)

        payload: dict[str, Any] = request.data if isinstance(request.data, dict) else {}
        raw_target_id = record_id or payload.get("id")
        target_id = raw_target_id.strip() if isinstance(raw_target_id, str) else ""
        if not target_id:
            return no_store_response(
                {"error": "validation_error", "detail": "record_id is required"},
                status=400,
            )

        expected_version = payload.get("expected_version")
        if isinstance(expected_version, bool) or not isinstance(expected_version, int):
            return no_store_response(
                {
                    "error": "validation_error",
                    "detail": "expected_version must be an integer",
                },
                status=400,
            )

        try:
            trace_id, spans = _validate_trace_and_spans(payload)
            start_ns = time.perf_counter_ns()
            result = build_handoff_flamegraph(trace_id, spans)
            latency_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000.0, 3)
        except ValueError as exc:
            return no_store_response(
                {"error": "validation_error", "detail": str(exc)},
                status=400,
            )

        checksum = sha256_hex(_canonical_json(result))
        repo = self._repository()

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
            return no_store_response(
                {"error": "version_conflict", "detail": str(exc)},
                status=409,
            )

        if updated is None:
            return no_store_response(
                {"error": "not_found", "id": target_id},
                status=404,
            )

        evt = _build_cloudevent(auth.tenant_id, target_id, checksum, result)
        return no_store_response(
            {
                "item": {
                    **updated,
                    "result_json": result,
                    "checksum_sha256": checksum,
                },
                "event": evt,
            },
            status=200,
        )

    def delete(self, request: Request, record_id: str | None = None) -> Response:
        try:
            auth = self._guard(request)
        except AuthGuardError as exc:
            return error_response(exc)

        payload: dict[str, Any] = request.data if isinstance(request.data, dict) else {}
        raw_target_id = record_id or payload.get("id")
        target_id = raw_target_id.strip() if isinstance(raw_target_id, str) else ""
        if not target_id:
            return no_store_response(
                {"error": "validation_error", "detail": "record_id is required"},
                status=400,
            )

        repo = self._repository()
        deleted = repo.soft_delete(auth.tenant_id, target_id)
        if not deleted:
            return no_store_response(
                {"error": "not_found", "id": target_id},
                status=404,
            )

        return no_store_response(
            {"deleted": True, "id": target_id, "ledger_refunded": False},
            status=200,
        )
