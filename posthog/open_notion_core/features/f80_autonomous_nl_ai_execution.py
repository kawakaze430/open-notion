"""R07-F80: Autonomous Natural-Language AI Execution (Issue #3).

Exposes the `strata-analytics-mcp` allowlisted tool surface (`compile_hogql_query`,
`inspect_funnel_dropoff`, `cluster_session_replays`, `audit_llm_traces`,
`configure_feature_flag`, `trigger_alert_webhook`, `handoff_experiment_or_bi`)
with R03/R38 routing budget guardrails and mandatory PII masking.
"""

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
from posthog.open_notion_core.feature_models.f80_models import OpenNotionF80AutonomousNlAiExecution

FEATURE_ID = "R07-F80"
FEATURE_KEY = "f80_autonomous_nl_ai_execution"
EVENT_TYPE = "com.strataiq.r07.autonomous_natural_language_ai_execution.v1"

ALLOWED_MCP_TOOLS: frozenset[str] = frozenset(
    {
        "compile_hogql_query",
        "inspect_funnel_dropoff",
        "cluster_session_replays",
        "audit_llm_traces",
        "configure_feature_flag",
        "trigger_alert_webhook",
        "handoff_experiment_or_bi",
    }
)


def plan_autonomous_nl_execution(
    prompt: str,
    tool_name: str,
    *,
    max_clickhouse_bytes_scanned: int = 500_000_000,
    max_replay_vision_frames: int = 50,
    max_llm_usd_per_run: float = 0.50,
    pii_masking_enforced: bool = True,
) -> dict[str, Any]:
    """Validate MCP tool allowlist, PII masking, and R03/R38 durable run budgets."""
    clean_prompt = prompt.strip()
    clean_tool = tool_name.strip()
    if not clean_prompt:
        raise ValueError("prompt must be non-empty.")
    if clean_tool not in ALLOWED_MCP_TOOLS:
        raise ValueError(f"Unsupported MCP tool '{clean_tool}'. Must be in allowlist.")
    if not pii_masking_enforced:
        raise PermissionError("pii_masking_enforced must be True for autonomous NL AI execution.")
    if max_clickhouse_bytes_scanned <= 0 or max_replay_vision_frames <= 0 or max_llm_usd_per_run <= 0:
        raise ValueError("Budget guardrails must all be > 0.")

    requires_human_approval = clean_tool in {"configure_feature_flag", "trigger_alert_webhook"}
    return {
        "feature_id": FEATURE_ID,
        "mcp_server": "strata-analytics-mcp",
        "tool_name": clean_tool,
        "prompt_preview": clean_prompt[:200],
        "prompt_sha256": sha256_hex(clean_prompt),
        "pii_masking_enforced": True,
        "requires_human_approval": requires_human_approval,
        "durable_r03_n8n_job": clean_tool in {"cluster_session_replays", "audit_llm_traces"},
        "guardrails": {
            "max_clickhouse_bytes_scanned": max_clickhouse_bytes_scanned,
            "max_replay_vision_frames": max_replay_vision_frames,
            "max_llm_usd_per_run": round(max_llm_usd_per_run, 4),
        },
        "risk_score": 0.45 if requires_human_approval else 0.12,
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


class AutonomousNlAiExecutionView(APIView):
    """DRF endpoint for R07-F80 Autonomous Natural-Language AI Execution."""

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

        repo = Batch1Repository(OpenNotionF80AutonomousNlAiExecution)
        if record_id:
            rec = repo.get_for_tenant(auth.tenant_id, record_id)
            if rec is None:
                return no_store_response({"error": "not_found", "feature_id": FEATURE_ID}, status=404)
            return no_store_response({"item": rec}, status=200)

        items, next_cursor = repo.list_for_tenant_cursor(auth.tenant_id)
        if request.query_params.get("stream") == "true" or "text/event-stream" in request.headers.get("Accept", ""):
            return sse_event_response(
                FEATURE_KEY,
                {
                    "feature_id": FEATURE_ID,
                    "items": items,
                    "next_cursor": next_cursor,
                    "allowed_tools": sorted(ALLOWED_MCP_TOOLS),
                },
            )
        return no_store_response(
            {"items": items, "next_cursor": next_cursor, "allowed_tools": sorted(ALLOWED_MCP_TOOLS)}, status=200
        )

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
            result = plan_autonomous_nl_execution(
                prompt=str(payload.get("prompt") or ""),
                tool_name=str(payload.get("tool_name") or ""),
                max_clickhouse_bytes_scanned=int(payload.get("max_clickhouse_bytes_scanned", 500_000_000)),
                max_replay_vision_frames=int(payload.get("max_replay_vision_frames", 50)),
                max_llm_usd_per_run=float(payload.get("max_llm_usd_per_run", 0.50)),
                pii_masking_enforced=bool(payload.get("pii_masking_enforced", True)),
            )
            checksum = sha256_hex(json.dumps(result, sort_keys=True, separators=(",", ":")))
        except PermissionError as exc:
            return no_store_response({"error": "pii_policy_violation", "detail": str(exc)}, status=403)
        except (TypeError, ValueError) as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 3)
        repo = Batch1Repository(OpenNotionF80AutonomousNlAiExecution)
        rec = repo.create_record(
            tenant_id=auth.tenant_id,
            idempotency_key=idem_key or "",
            status="awaiting_approval" if result["requires_human_approval"] else "planned",
            payload_json=result,
            audit_checksum=checksum,
            latency_ms=latency_ms,
            extra_fields={
                "actor_id": auth.actor_id,
                "domain_ref": result["tool_name"][:128],
                "risk_score": result["risk_score"],
                "cost_usd_micros": 120,
            },
        )
        append_usage_ledger(
            tenant_id=auth.tenant_id,
            feature_id=FEATURE_ID,
            actor_id=auth.actor_id,
            resource_id=rec["id"],
            units_consumed=1,
            cost_usd_micros=120,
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
        repo = Batch1Repository(OpenNotionF80AutonomousNlAiExecution)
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
        repo = Batch1Repository(OpenNotionF80AutonomousNlAiExecution)
        if not repo.soft_delete(auth.tenant_id, target_id):
            return no_store_response({"error": "not_found"}, status=404)
        return no_store_response({"deleted": True, "id": target_id, "ledger_refunded": False}, status=200)
