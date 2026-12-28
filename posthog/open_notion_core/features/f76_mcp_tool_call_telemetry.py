"""R07-F76: AI-Agent Tool-Call Success & Schema Telemetry (Issue #3).

Records ClickHouse `mcp_tool_calls` telemetry with 100% latency tracking,
secret scrubbing, schema-diff-only logging for oversized arguments, and
R38 schema-fix hints for failed or schema-invalid MCP tool calls.
"""

from __future__ import annotations

import re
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
from posthog.open_notion_core.feature_models.f76_models import OpenNotionF76McpToolCallTelemetry

FEATURE_ID = "R07-F76"
FEATURE_KEY = "f76_mcp_tool_call_telemetry"
EVENT_TYPE = "com.strataiq.r07.ai_agent_tool_call_success_schema_telemetry.v1"

_SECRET_KEY_SUBSTRINGS = ("api_key", "password", "token", "secret")
_BEARER_RE = re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE)
_SK_RE = re.compile(r"\bsk-[A-Za-z0-9_\-]{6,}\b")
_KV_SECRET_RE = re.compile(r"(?i)\b(api_key|password|token|secret)\s*([:=])\s*([^\s,;\"']+)")
_REDACTED = "[REDACTED]"


def _scrub_string(value: str) -> tuple[str, bool]:
    """Redact secret tokens from a string value."""
    changed = False

    def _replace_bearer(_match: re.Match[str]) -> str:
        nonlocal changed
        changed = True
        return f"Bearer {_REDACTED}"

    def _replace_sk(_match: re.Match[str]) -> str:
        nonlocal changed
        changed = True
        return _REDACTED

    def _replace_kv(match: re.Match[str]) -> str:
        nonlocal changed
        changed = True
        return f"{match.group(1)}{match.group(2)}{_REDACTED}"

    out = _BEARER_RE.sub(_replace_bearer, value)
    out = _SK_RE.sub(_replace_sk, out)
    out = _KV_SECRET_RE.sub(_replace_kv, out)
    return out, changed


def _is_secret_key(key: str) -> bool:
    lowered = key.lower()
    return any(marker in lowered for marker in _SECRET_KEY_SUBSTRINGS)


def _scrub_value(value: Any) -> tuple[Any, bool]:
    """Recursively scrub secrets from dicts, lists, and strings."""
    if isinstance(value, str):
        return _scrub_string(value)
    if isinstance(value, dict):
        scrubbed_dict: dict[str, Any] = {}
        found = False
        for k, v in value.items():
            key_str = str(k)
            if _is_secret_key(key_str):
                scrubbed_dict[key_str] = _REDACTED
                found = True
            else:
                clean_v, v_found = _scrub_value(v)
                scrubbed_dict[key_str] = clean_v
                if v_found:
                    found = True
        return scrubbed_dict, found
    if isinstance(value, list):
        scrubbed_list: list[Any] = []
        found = False
        for item in value:
            clean_item, item_found = _scrub_value(item)
            scrubbed_list.append(clean_item)
            if item_found:
                found = True
        return scrubbed_list, found
    return value, False


def _percentile_95(values: list[float]) -> float:
    """Compute nearest-rank P95 latency in milliseconds."""
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = max(0, math.ceil(0.95 * len(ordered)) - 1)
    return round(ordered[idx], 2)


def _build_schema_fix_hint(tool_name: str, error_code: str, error_message: str) -> dict[str, str]:
    """Generate an R38 schema-fix hint for a failed or schema-error tool call."""
    code_upper = error_code.upper()
    msg_lower = error_message.lower()
    if "SCHEMA" in code_upper or "VALIDATION" in code_upper or "schema" in msg_lower or "missing" in msg_lower:
        hint = (
            f"R38: Validate input JSON schema for '{tool_name}' against required fields "
            "and coerce mismatched types before dispatching."
        )
    elif "TIMEOUT" in code_upper or "timeout" in msg_lower:
        hint = f"R38: Increase retry budget or split payload for '{tool_name}' to avoid MCP timeout."
    elif "AUTH" in code_upper or "401" in code_upper or "403" in code_upper:
        hint = f"R38: Refresh scoped MCP credentials for '{tool_name}' without logging secrets."
    else:
        hint = f"R38: Inspect '{tool_name}' error contract ({error_code or 'UNKNOWN'}) and tighten tool schema."
    return {
        "tool_name": tool_name,
        "error_code": error_code or "TOOL_ERROR",
        "hint": hint,
    }


def record_mcp_tool_telemetry(
    server_name: str,
    tool_calls: list[dict[str, Any]],
    *,
    max_arg_bytes: int = 4096,
) -> dict[str, Any]:
    """Record MCP tool-call telemetry with secret scrubbing and schema-diff-only caps."""
    clean_server = server_name.strip()
    if not clean_server:
        raise ValueError("server_name must be non-empty.")
    if not isinstance(tool_calls, list) or not tool_calls:
        raise ValueError("tool_calls must be a non-empty list.")
    if max_arg_bytes < 1:
        raise ValueError("max_arg_bytes must be >= 1.")

    secrets_scrubbed = False
    oversized_args_diff_only_count = 0
    success_count = 0
    error_count = 0
    latencies_ms: list[float] = []
    r38_schema_fix_hints: list[dict[str, str]] = []
    tool_summaries: list[dict[str, Any]] = []

    for idx, call in enumerate(tool_calls):
        if not isinstance(call, dict):
            raise ValueError(f"tool_calls[{idx}] must be an object.")

        tool_name = str(call.get("tool_name") or call.get("name") or f"tool_{idx}").strip()
        raw_status = str(call.get("status") or "").strip().lower()
        error_code_raw = str(call.get("error_code") or "").strip()
        error_msg_raw = str(call.get("error") or call.get("error_message") or "").strip()
        clean_error_msg, err_scrubbed = _scrub_string(error_msg_raw)
        if err_scrubbed:
            secrets_scrubbed = True

        raw_latency = call.get("latency_ms", 0.0)
        latency_val = max(0.0, float(raw_latency)) if isinstance(raw_latency, (int, float)) else 0.0
        latencies_ms.append(latency_val)

        raw_args = call.get("args") if "args" in call else call.get("arguments", {})
        scrubbed_args, args_scrubbed = _scrub_value(raw_args)
        if args_scrubbed:
            secrets_scrubbed = True

        serialized_args = json.dumps(scrubbed_args, sort_keys=True, separators=(",", ":"), default=str)
        if len(serialized_args) > max_arg_bytes:
            oversized_args_diff_only_count += 1
            diff_keys = sorted(str(k) for k in scrubbed_args) if isinstance(scrubbed_args, dict) else ["<non_object>"]
            args_payload: dict[str, Any] = {
                "args_mode": "schema_diff_only",
                "schema_diff_keys": diff_keys,
            }
        else:
            args_payload = {
                "args_mode": "full_scrubbed",
                "args_bytes": len(serialized_args),
            }

        is_error = (
            call.get("success") is False
            or raw_status in ("error", "failed", "failure", "schema_error")
            or bool(error_code_raw)
            or bool(clean_error_msg)
        )
        if is_error:
            error_count += 1
            r38_schema_fix_hints.append(
                _build_schema_fix_hint(tool_name, error_code_raw or "SCHEMA_OR_TOOL_ERROR", clean_error_msg)
            )
        else:
            success_count += 1

        tool_summaries.append(
            {
                "tool_name": tool_name,
                "status": "error" if is_error else "success",
                "error_code": error_code_raw if is_error else "",
                "latency_ms": round(latency_val, 2),
                **args_payload,
            }
        )

    total_calls = len(tool_calls)
    success_rate_pct = round((success_count / total_calls) * 100.0, 2)
    p95_latency_ms = _percentile_95(latencies_ms)
    error_ratio = error_count / total_calls
    risk_score = round(
        min(
            1.0,
            (error_ratio * 0.7)
            + (0.2 if secrets_scrubbed else 0.0)
            + (0.1 if oversized_args_diff_only_count > 0 else 0.0),
        ),
        4,
    )

    return {
        "feature_id": FEATURE_ID,
        "server_name": clean_server,
        "clickhouse_table": "mcp_tool_calls",
        "max_arg_bytes": max_arg_bytes,
        "total_calls": total_calls,
        "success_count": success_count,
        "error_count": error_count,
        "success_rate_pct": success_rate_pct,
        "p95_latency_ms": p95_latency_ms,
        "tracks_100pct_latencies": True,
        "secrets_scrubbed": secrets_scrubbed,
        "oversized_args_diff_only_count": oversized_args_diff_only_count,
        "r38_schema_fix_hints": r38_schema_fix_hints,
        "tool_summaries": tool_summaries[:50],
        "risk_score": risk_score,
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


class McpToolCallTelemetryView(APIView):
    """DRF endpoint for R07-F76 AI-Agent Tool-Call Success & Schema Telemetry."""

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

        repo = Batch1Repository(OpenNotionF76McpToolCallTelemetry)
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
            raw_calls = payload.get("tool_calls")
            calls_arg: list[dict[str, Any]] = (
                [c for c in raw_calls if isinstance(c, dict)] if isinstance(raw_calls, list) else []
            )
            if isinstance(raw_calls, list) and len(calls_arg) != len(raw_calls):
                raise ValueError("All entries in tool_calls must be JSON objects.")
            result = record_mcp_tool_telemetry(
                server_name=str(payload.get("server_name") or ""),
                tool_calls=calls_arg,
                max_arg_bytes=int(payload.get("max_arg_bytes", 4096)),
            )
            checksum = sha256_hex(json.dumps(result, sort_keys=True, separators=(",", ":")))
        except (TypeError, ValueError) as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 3)
        repo = Batch1Repository(OpenNotionF76McpToolCallTelemetry)
        rec = repo.create_record(
            tenant_id=auth.tenant_id,
            idempotency_key=idem_key or "",
            status="degraded" if result["error_count"] > 0 else "healthy",
            payload_json=result,
            audit_checksum=checksum,
            latency_ms=latency_ms,
            extra_fields={
                "actor_id": auth.actor_id,
                "domain_ref": result["server_name"][:128],
                "risk_score": result["risk_score"],
                "cost_usd_micros": 70,
            },
        )
        append_usage_ledger(
            tenant_id=auth.tenant_id,
            feature_id=FEATURE_ID,
            actor_id=auth.actor_id,
            resource_id=rec["id"],
            units_consumed=max(1, result["total_calls"]),
            cost_usd_micros=70,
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
        if not target_id or not isinstance(expected_version, int) or isinstance(expected_version, bool):
            return no_store_response({"error": "validation_error"}, status=400)
        repo = Batch1Repository(OpenNotionF76McpToolCallTelemetry)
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
        repo = Batch1Repository(OpenNotionF76McpToolCallTelemetry)
        if not repo.soft_delete(auth.tenant_id, target_id):
            return no_store_response({"error": "not_found"}, status=404)
        return no_store_response({"deleted": True, "id": target_id, "ledger_refunded": False}, status=200)
