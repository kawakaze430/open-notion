from __future__ import annotations

import json
import time
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

from django.http import HttpResponse, StreamingHttpResponse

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
from posthog.open_notion_core.feature_models.f35_models import OpenNotionF35AutonomousAgentRun

FEATURE_ID = "R07-F35"
FEATURE_KEY = "f35_autonomous_domain_agent_v2"
CONTRACT_ID = "internal.core.v1"
EVENT_TYPE = "com.strataiq.r07.self_optimizing_autonomous_domain_agent_v2.v1"
SCHEMA_VERSION = "1.0"
MAX_TOKEN_BUDGET = 128000


def compute_reflection_score(
    *,
    accuracy_signal: float,
    tool_success_rate: float,
    tokens_used: int,
    token_budget: int,
) -> float:
    """Deterministic multi-objective reward score balancing quality, reliability, and token efficiency."""
    acc = min(max(accuracy_signal, 0.0), 1.0)
    tsr = min(max(tool_success_rate, 0.0), 1.0)
    eff = 1.0 - min(max(tokens_used / max(token_budget, 1), 0.0), 1.0)
    return round(0.5 * acc + 0.35 * tsr + 0.15 * eff, 4)


def build_autonomous_agent_plan(
    *,
    tenant_id: str,
    domain: str,
    goal: str,
    max_steps: int,
    token_budget: int,
    accuracy_signal: float = 0.88,
    tool_success_rate: float = 0.94,
    tokens_used: int = 1200,
    fallback_used: bool = False,
) -> tuple[dict[str, Any], str]:
    bounded_budget = min(max(token_budget, 100), MAX_TOKEN_BUDGET)
    bounded_steps = min(max(max_steps, 1), 20)
    bounded_tokens = min(max(tokens_used, 0), bounded_budget)
    score = compute_reflection_score(
        accuracy_signal=accuracy_signal,
        tool_success_rate=tool_success_rate,
        tokens_used=bounded_tokens,
        token_budget=bounded_budget,
    )
    policy_action = "promote_strategy" if score >= 0.75 else "refine_and_retry"
    steps = [
        {
            "step": i + 1,
            "phase": ("plan", "execute", "verify", "reflect")[i % 4],
            "status": "scheduled",
        }
        for i in range(min(bounded_steps, 4))
    ]
    result: dict[str, Any] = {
        "contract_id": CONTRACT_ID,
        "schema_version": SCHEMA_VERSION,
        "feature_id": FEATURE_ID,
        "domain": domain,
        "goal_sha256": sha256_hex(goal),
        "max_steps": bounded_steps,
        "token_budget": bounded_budget,
        "tokens_used": bounded_tokens,
        "reflection_score": score,
        "policy_action": policy_action,
        "steps": steps,
        "fallback_used": fallback_used,
    }
    checksum = sha256_hex(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return result, checksum


def _cloud_event(tenant_id: str, record_id: str, data: dict[str, Any]) -> dict[str, Any]:
    return {
        "specversion": "1.0",
        "id": str(uuid.uuid4()),
        "source": f"/open-notion/{tenant_id}/{FEATURE_ID.lower()}",
        "type": EVENT_TYPE,
        "time": datetime.now(UTC).isoformat(),
        "datacontenttype": "application/json",
        "data": data,
        "subject": record_id,
    }


def _sse_stream(events: list[tuple[str, dict[str, Any]]]) -> StreamingHttpResponse:
    def _gen() -> Iterator[str]:
        for name, payload in events:
            yield f"event: {name}\ndata: {json.dumps(payload, sort_keys=True, default=str)}\n\n"

    resp = StreamingHttpResponse(_gen(), content_type="text/event-stream")
    resp["Cache-Control"] = "no-store"
    return resp


class AutonomousDomainAgentV2View(APIView):
    """CRUD + SSE DRF endpoint for R07-F35 Self-Optimizing Autonomous Domain Agent v2."""

    repo = Batch1Repository(OpenNotionF35AutonomousAgentRun)

    def get(self, request: Request, record_id: str | None = None) -> Response | HttpResponse | StreamingHttpResponse:
        try:
            principal = authenticate_request(request, required_permission="open_notion:read")
            enforce_rate_limit(principal.tenant_id, FEATURE_KEY)
            cb_state = check_circuit_breaker(principal.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

        if record_id is not None:
            data = self.repo.get_for_tenant(principal.tenant_id, record_id)
            if data is None:
                return no_store_response({"error": "not_found", "record_id": record_id}, status=404)
            evt = _cloud_event(principal.tenant_id, record_id, data)
            if request.query_params.get("stream") == "1":
                return _sse_stream([("agent_run", evt)])
            return no_store_response({"item": data, "event": evt, "circuit_breaker_state": cb_state})

        raw_limit = request.query_params.get("limit", "50")
        limit = min(max(int(raw_limit) if raw_limit.isdigit() else 50, 1), 100)
        cursor = request.query_params.get("cursor")
        items, next_cursor = self.repo.list_for_tenant_cursor(principal.tenant_id, limit=limit, cursor=cursor)
        if request.query_params.get("stream") == "true" or "text/event-stream" in request.headers.get("Accept", ""):
            return sse_event_response(
                "f35_autonomous_domain_agent_v2", {"feature_id": "R07-F35", "items": items, "next_cursor": next_cursor}
            )
        return no_store_response({"items": items, "next_cursor": next_cursor, "circuit_breaker_state": cb_state})

    def post(self, request: Request) -> Response:
        started = time.perf_counter()
        try:
            principal = authenticate_request(request, required_permission="open_notion:write")
            enforce_rate_limit(principal.tenant_id, FEATURE_KEY)
            cb_state = check_circuit_breaker(principal.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

        if not isinstance(request.data, dict):
            return no_store_response({"error": "validation_error", "detail": "JSON object required."}, status=400)
        body = dict(request.data)

        idem_key = (request.headers.get("Idempotency-Key") or "").strip()
        if idem_key:
            try:
                cached = check_idempotency(principal.tenant_id, FEATURE_KEY, idem_key, body)
            except AuthGuardError as exc:
                return error_response(exc)
            if cached is not None:
                cached_status, cached_body = cached
                return no_store_response(cached_body, status=cached_status)

        domain = str(body.get("domain", "")).strip()
        goal = str(body.get("goal", "")).strip()
        if not domain or not goal:
            return no_store_response(
                {"error": "validation_error", "detail": "domain and goal are required."}, status=400
            )

        result, checksum = build_autonomous_agent_plan(
            tenant_id=principal.tenant_id,
            domain=domain,
            goal=goal,
            max_steps=int(body.get("max_steps", 4)),
            token_budget=int(body.get("token_budget", 8000)),
            accuracy_signal=float(body.get("accuracy_signal", 0.88)),
            tool_success_rate=float(body.get("tool_success_rate", 0.94)),
            tokens_used=int(body.get("tokens_used", 1200)),
            fallback_used=(cb_state != "closed"),
        )
        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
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
            feature_id=FEATURE_ID,
            actor_id=principal.actor_id,
            resource_id=rec_id,
            units_consumed=max(1, int(result["tokens_used"]) // 1000),
            cost_usd_micros=250,
        )
        item_out = {**serialized, "result_json": result, "checksum_sha256": checksum}
        resp_body = {
            "item": item_out,
            "event": _cloud_event(principal.tenant_id, rec_id, item_out),
            "circuit_breaker_state": cb_state,
        }
        if idem_key:
            save_idempotency(principal.tenant_id, FEATURE_KEY, idem_key, body, 201, resp_body)
        return no_store_response(resp_body, status=201)

    def patch(self, request: Request, record_id: str | None = None) -> Response:
        started = time.perf_counter()
        try:
            principal = authenticate_request(request, required_permission="open_notion:write")
            enforce_rate_limit(principal.tenant_id, FEATURE_KEY)
            cb_state = check_circuit_breaker(principal.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

        if record_id is None:
            return no_store_response({"error": "validation_error", "detail": "record_id is required."}, status=400)
        if not isinstance(request.data, dict):
            return no_store_response({"error": "validation_error", "detail": "JSON object required."}, status=400)
        body = dict(request.data)

        expected_version = body.get("expected_version")
        if not isinstance(expected_version, int) or isinstance(expected_version, bool):
            return no_store_response(
                {"error": "validation_error", "detail": "expected_version integer is required."}, status=400
            )

        existing = self.repo.get_for_tenant(principal.tenant_id, record_id)
        if existing is None:
            return no_store_response({"error": "not_found", "record_id": record_id}, status=404)

        merged = {**(existing.get("payload_json") or {}), **body}
        result, checksum = build_autonomous_agent_plan(
            tenant_id=principal.tenant_id,
            domain=str(merged.get("domain", "general")),
            goal=str(merged.get("goal", "optimize")),
            max_steps=int(merged.get("max_steps", 4)),
            token_budget=int(merged.get("token_budget", 8000)),
            accuracy_signal=float(merged.get("accuracy_signal", 0.88)),
            tool_success_rate=float(merged.get("tool_success_rate", 0.94)),
            tokens_used=int(merged.get("tokens_used", 1200)),
            fallback_used=(cb_state != "closed"),
        )
        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
        stored_payload = {**merged, "result_json": result, "contract_id": CONTRACT_ID, "checksum_sha256": checksum}
        try:
            updated = self.repo.update_record(
                tenant_id=principal.tenant_id,
                record_id=record_id,
                expected_version=expected_version,
                status="active",
                payload_json=stored_payload,
                audit_checksum=checksum,
                latency_ms=latency_ms,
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

        item_out = {**updated, "result_json": result, "checksum_sha256": checksum}
        return no_store_response(
            {
                "item": item_out,
                "event": _cloud_event(principal.tenant_id, record_id, item_out),
                "circuit_breaker_state": cb_state,
            }
        )

    def delete(self, request: Request, record_id: str | None = None) -> Response:
        try:
            principal = authenticate_request(request, required_permission="open_notion:write")
            enforce_rate_limit(principal.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

        if record_id is None:
            return no_store_response({"error": "validation_error", "detail": "record_id is required."}, status=400)
        deleted = self.repo.soft_delete(principal.tenant_id, record_id)
        if not deleted:
            return no_store_response({"error": "not_found", "record_id": record_id}, status=404)
        return no_store_response(
            {
                "deleted": True,
                "soft_deleted": True,
                "record_id": record_id,
                "ledger_refunded": False,
            }
        )
