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
from posthog.open_notion_core.feature_models.f41_models import OpenNotionF41AgentTrajectoryStep

FEATURE_ID = "R07-F41"
FEATURE_KEY = "f41_agent_trajectory_debugger"
EVENT_TYPE = "com.strataiq.r07.agent_trajectory_loop_failure_debugger.v1"

__all__ = [
    "FEATURE_ID",
    "FEATURE_KEY",
    "EVENT_TYPE",
    "redact_pii_tool_args",
    "analyze_agent_trajectory",
    "AgentTrajectoryDebuggerView",
]

_REDACTED_MARKER = "[REDACTED]"
_TOKEN_BUDGET_SPIN_THRESHOLD = 50_000
_TAIL_SAMPLE_STEP_THRESHOLD = 20

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_BEARER_RE = re.compile(r"\bBearer\s+[A-Za-z0-9._\-+/=]+\b", re.IGNORECASE)
_SK_TOKEN_RE = re.compile(r"\bsk-[A-Za-z0-9_\-]{10,}\b")
_PHONE_RE = re.compile(r"(?<!\w)(?:\+?\d{1,3}[\s.\-]?)?(?:\(\d{3}\)|\d{3})[\s.\-]\d{3}[\s.\-]\d{4}(?!\w)")

_PII_PATTERNS: tuple[re.Pattern[str], ...] = (
    _BEARER_RE,
    _SK_TOKEN_RE,
    _EMAIL_RE,
    _SSN_RE,
    _PHONE_RE,
)


def _redact_string(value: str) -> tuple[str, int]:
    total = 0
    current = value
    for pattern in _PII_PATTERNS:
        current, count = pattern.subn(_REDACTED_MARKER, current)
        total += count
    return current, total


def _redact_value(value: Any) -> tuple[Any, int]:
    if isinstance(value, str):
        return _redact_string(value)
    if isinstance(value, dict):
        redacted_dict: dict[str, Any] = {}
        count = 0
        for key, item in value.items():
            redacted_item, item_count = _redact_value(item)
            redacted_dict[str(key)] = redacted_item
            count += item_count
        return redacted_dict, count
    if isinstance(value, list):
        redacted_list: list[Any] = []
        count = 0
        for item in value:
            redacted_item, item_count = _redact_value(item)
            redacted_list.append(redacted_item)
            count += item_count
        return redacted_list, count
    if isinstance(value, tuple):
        redacted_items: list[Any] = []
        count = 0
        for item in value:
            redacted_item, item_count = _redact_value(item)
            redacted_items.append(redacted_item)
            count += item_count
        return tuple(redacted_items), count
    return value, 0


def redact_pii_tool_args(args: dict[str, Any]) -> tuple[dict[str, Any], int]:
    """Recursively redact emails, phone numbers, SSNs, and Bearer/sk- tokens."""
    redacted, count = _redact_value(args)
    if not isinstance(redacted, dict):
        return {}, count
    return redacted, count


def _canonical_json(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def _extract_step_tokens(step: dict[str, Any]) -> int:
    raw_tokens = step.get("tokens")
    if isinstance(raw_tokens, int) and not isinstance(raw_tokens, bool):
        return max(raw_tokens, 0)
    prompt_tokens = step.get("prompt_tokens", step.get("input_tokens", 0))
    completion_tokens = step.get("completion_tokens", step.get("output_tokens", 0))
    total = 0
    if isinstance(prompt_tokens, int) and not isinstance(prompt_tokens, bool):
        total += max(prompt_tokens, 0)
    if isinstance(completion_tokens, int) and not isinstance(completion_tokens, bool):
        total += max(completion_tokens, 0)
    return total


def _extract_step_args(step: dict[str, Any]) -> dict[str, Any]:
    for key in ("args", "tool_args", "arguments", "input"):
        candidate = step.get(key)
        if isinstance(candidate, dict):
            return candidate
    return {}


def analyze_agent_trajectory(
    steps: list[dict[str, Any]],
    *,
    loop_threshold: int = 3,
) -> dict[str, Any]:
    """Analyze agent trajectory steps for repeated tool-call loops and token waste."""
    if loop_threshold < 2:
        raise ValueError("loop_threshold must be >= 2")

    total_tokens = 0
    redacted_pii_count = 0
    sanitized_steps: list[dict[str, Any]] = []
    call_buckets: dict[tuple[str, str], list[tuple[int, int]]] = {}

    for index, step in enumerate(steps):
        tool_name = str(step.get("tool") or step.get("tool_name") or step.get("name") or "unknown")
        raw_args = _extract_step_args(step)
        redacted_args, step_redacted_count = redact_pii_tool_args(raw_args)
        redacted_pii_count += step_redacted_count

        args_hash = sha256_hex(_canonical_json(redacted_args))
        step_tokens = _extract_step_tokens(step)
        total_tokens += step_tokens

        bucket_key = (tool_name, args_hash)
        call_buckets.setdefault(bucket_key, []).append((index, step_tokens))

        sanitized_steps.append(
            {
                "step_index": index,
                "tool": tool_name,
                "args": redacted_args,
                "args_hash": args_hash,
                "tokens": step_tokens,
                "redacted_pii_count": step_redacted_count,
            }
        )

    detected_loops: list[dict[str, Any]] = []
    wasted_loop_tokens = 0

    for (tool_name, args_hash), occurrences in call_buckets.items():
        if len(occurrences) >= loop_threshold:
            loop_wasted = sum(tokens for _, tokens in occurrences[1:])
            wasted_loop_tokens += loop_wasted
            detected_loops.append(
                {
                    "tool": tool_name,
                    "args_hash": args_hash,
                    "count": len(occurrences),
                    "step_indices": [idx for idx, _ in occurrences],
                    "wasted_tokens": loop_wasted,
                }
            )

    loop_detected = len(detected_loops) > 0
    total_steps = len(steps)

    if loop_detected:
        root_cause_class = "tool_retry_loop"
    elif total_tokens >= _TOKEN_BUDGET_SPIN_THRESHOLD:
        root_cause_class = "token_budget_spin"
    else:
        root_cause_class = "healthy"

    tail_sampled = loop_detected or total_steps > _TAIL_SAMPLE_STEP_THRESHOLD

    return {
        "feature_id": FEATURE_ID,
        "total_steps": total_steps,
        "loop_threshold": loop_threshold,
        "total_tokens": total_tokens,
        "wasted_loop_tokens": wasted_loop_tokens,
        "loop_detected": loop_detected,
        "loops": detected_loops,
        "root_cause_class": root_cause_class,
        "tail_sampled": tail_sampled,
        "redacted_pii_count": redacted_pii_count,
        "sanitized_steps": sanitized_steps,
    }


def _build_cloud_event(
    *,
    tenant_id: str,
    actor_id: str,
    resource_id: str,
    checksum: str,
    result: dict[str, Any],
    action: str,
) -> dict[str, Any]:
    return {
        "specversion": "1.0",
        "id": str(uuid.uuid4()),
        "source": f"/tenants/{tenant_id}/features/{FEATURE_KEY}",
        "type": EVENT_TYPE,
        "subject": resource_id,
        "time": datetime.now(UTC).isoformat(),
        "datacontenttype": "application/json",
        "data": {
            "feature_id": FEATURE_ID,
            "action": action,
            "actor_id": actor_id,
            "resource_id": resource_id,
            "checksum_sha256": checksum,
            "loop_detected": result["loop_detected"],
            "root_cause_class": result["root_cause_class"],
            "total_steps": result["total_steps"],
            "total_tokens": result["total_tokens"],
            "wasted_loop_tokens": result["wasted_loop_tokens"],
            "tail_sampled": result["tail_sampled"],
            "redacted_pii_count": result["redacted_pii_count"],
        },
    }


def _extract_idempotency_key(request: Request, payload: dict[str, Any]) -> str | None:
    header_val = request.headers.get("Idempotency-Key") or request.headers.get("X-Idempotency-Key")
    if isinstance(header_val, str) and header_val.strip():
        return header_val.strip()
    body_val = payload.get("idempotency_key")
    if isinstance(body_val, str) and body_val.strip():
        return body_val.strip()
    return None


def _validate_steps_payload(payload: dict[str, Any]) -> tuple[list[dict[str, Any]] | None, int, str | None]:
    steps = payload.get("steps")
    if not isinstance(steps, list) or len(steps) == 0:
        return None, 3, "'steps' must be a non-empty list of step objects."
    for step in steps:
        if not isinstance(step, dict):
            return None, 3, "Every element in 'steps' must be a JSON object."

    raw_threshold = payload.get("loop_threshold", 3)
    if not isinstance(raw_threshold, int) or isinstance(raw_threshold, bool) or raw_threshold < 2:
        return None, 3, "'loop_threshold' must be an integer >= 2."

    return steps, raw_threshold, None


class AgentTrajectoryDebuggerView(APIView):
    authentication_classes: list[Any] = []
    permission_classes: list[Any] = []

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._repo = Batch1Repository(OpenNotionF41AgentTrajectoryStep)

    def _guard_request(self, request: Request) -> Any:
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
            auth = self._guard_request(request)
        except AuthGuardError as exc:
            return error_response(exc)

        if record_id is not None:
            record = self._repo.get_for_tenant(auth.tenant_id, record_id)
            if record is None:
                return no_store_response(
                    {"error": "not_found", "detail": f"Record '{record_id}' not found."},
                    status=404,
                )
            return no_store_response({"item": record}, status=200)

        items, next_cursor = self._repo.list_for_tenant_cursor(auth.tenant_id)
        if request.query_params.get("stream") == "true" or "text/event-stream" in request.headers.get("Accept", ""):
            return sse_event_response(
                FEATURE_KEY, {"feature_id": FEATURE_ID, "items": items, "next_cursor": next_cursor}
            )
        return no_store_response({"items": items, "next_cursor": next_cursor}, status=200)

    def post(self, request: Request) -> Response:
        try:
            auth = self._guard_request(request)
        except AuthGuardError as exc:
            return error_response(exc)

        payload = request.data if isinstance(request.data, dict) else {}
        idem_key = _extract_idempotency_key(request, payload)

        if idem_key:
            try:
                cached = check_idempotency(auth.tenant_id, FEATURE_KEY, idem_key, payload)
            except AuthGuardError as exc:
                return error_response(exc)
            if cached is not None:
                return no_store_response(cached[1], status=cached[0])

        steps, loop_threshold, validation_error = _validate_steps_payload(payload)
        if validation_error is not None or steps is None:
            return no_store_response(
                {"error": "validation_error", "detail": validation_error},
                status=400,
            )

        started_ns = time.perf_counter_ns()
        result = analyze_agent_trajectory(steps, loop_threshold=loop_threshold)
        checksum = sha256_hex(_canonical_json(result))
        latency_ms = max(0, (time.perf_counter_ns() - started_ns) // 1_000_000)

        rec = self._repo.create_record(
            tenant_id=auth.tenant_id,
            idempotency_key=idem_key or "",
            status="active",
            payload_json=result,
            audit_checksum=checksum,
            latency_ms=latency_ms,
        )

        resource_id = str(rec["id"])
        append_usage_ledger(
            tenant_id=auth.tenant_id,
            feature_id=FEATURE_ID,
            actor_id=auth.actor_id,
            resource_id=resource_id,
            units_consumed=1,
            cost_usd_micros=100,
        )

        evt = _build_cloud_event(
            tenant_id=auth.tenant_id,
            actor_id=auth.actor_id,
            resource_id=resource_id,
            checksum=checksum,
            result=result,
            action="created",
        )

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
            auth = self._guard_request(request)
        except AuthGuardError as exc:
            return error_response(exc)

        payload = request.data if isinstance(request.data, dict) else {}
        target_id = record_id or (str(payload["id"]) if payload.get("id") else None)
        if not target_id:
            return no_store_response(
                {"error": "validation_error", "detail": "Record id is required."},
                status=400,
            )

        expected_version = payload.get("expected_version")
        if not isinstance(expected_version, int) or isinstance(expected_version, bool):
            return no_store_response(
                {"error": "validation_error", "detail": "'expected_version' must be an integer."},
                status=400,
            )

        steps, loop_threshold, validation_error = _validate_steps_payload(payload)
        if validation_error is not None or steps is None:
            return no_store_response(
                {"error": "validation_error", "detail": validation_error},
                status=400,
            )

        started_ns = time.perf_counter_ns()
        result = analyze_agent_trajectory(steps, loop_threshold=loop_threshold)
        checksum = sha256_hex(_canonical_json(result))
        latency_ms = max(0, (time.perf_counter_ns() - started_ns) // 1_000_000)

        try:
            updated = self._repo.update_record(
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
                    "detail": f"Version conflict for record '{target_id}'.",
                },
                status=409,
            )

        evt = _build_cloud_event(
            tenant_id=auth.tenant_id,
            actor_id=auth.actor_id,
            resource_id=str(updated["id"]),
            checksum=checksum,
            result=result,
            action="updated",
        )

        body: dict[str, Any] = {
            "item": {
                **updated,
                "result_json": result,
                "checksum_sha256": checksum,
            },
            "event": evt,
        }
        return no_store_response(body, status=200)

    def delete(self, request: Request, record_id: str | None = None) -> Response:
        try:
            auth = self._guard_request(request)
        except AuthGuardError as exc:
            return error_response(exc)

        payload = request.data if isinstance(request.data, dict) else {}
        target_id = record_id or (str(payload["id"]) if payload.get("id") else None)
        if not target_id:
            return no_store_response(
                {"error": "validation_error", "detail": "Record id is required."},
                status=400,
            )

        deleted = self._repo.soft_delete(auth.tenant_id, target_id)
        if not deleted:
            return no_store_response(
                {"error": "not_found", "detail": f"Record '{target_id}' not found."},
                status=404,
            )

        return no_store_response(
            {"deleted": True, "id": target_id, "ledger_refunded": False},
            status=200,
        )
