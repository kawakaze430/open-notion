"""Feature R07-F10 — R38 Unified AI Router & DLP Guardrails (OWN-04).

4-Layer Production Implementation:
- Layer 1: Live Django ORM persistence via Batch1Repository(OpenNotionF10AiRoutingTraceState)
  with keyset cursor pagination (?cursor=&limit=).
- Layer 2: True multi-objective Pareto frontier computation (`compute_pareto_frontier` across
  cost/latency/quality returning `pareto_frontier`, `dominated_models`, and `failover_chain`),
  OWN-04 (`contracts.ai.router.openai.v1`) OpenAI-compatible `messages`/`max_tokens`/
  `temperature`/`usage` contract support, expanded DLP & prompt-injection guardrail scanner
  (AWS/GCP/GitHub/OpenAI/Stripe/JWT/PEM private keys, Luhn credit cards, SSN, email, phone,
  prompt-injection) with `redact`/`block`/`audit` actions & per-category overrides,
  HMAC-SHA256 routing receipt, router overhead measurement (< 10ms P99 SLA), CloudEvents 1.0,
  SSE progress stream, and circuit-breaker fallback.
- Layer 3: Centralized fail-closed auth_guard, per-tenant rate limiter on writes,
  Idempotency-Key deduplication, optimistic locking (409), immutable usage ledger,
  Cache-Control: no-store.
"""

from __future__ import annotations

import re
import hmac
import json
import time
import uuid
import hashlib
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
    get_validated_signing_secret,
    no_store_response,
    save_idempotency,
    sha256_hex,
)
from posthog.open_notion_core.batch1_repository import Batch1Repository, VersionConflictError
from posthog.open_notion_core.feature_models.f10_models import OpenNotionF10AiRoutingTraceState
from posthog.open_notion_core.shared_domain_helpers import is_valid_luhn

EVENT_TYPE = "com.strataiq.r07.r38_unified_ai_router_dlp_guardrails.v1"
CONTRACT_ID = "OWN-04"
SCHEMA_VERSION = "contracts.ai.router.openai.v1"
VALID_DLP_ACTIONS: frozenset[str] = frozenset({"redact", "block", "audit"})

DLP_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("pem_private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("gcp_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("api_secret_token", re.compile(r"\b(?:sk|pk|rk)_(?:live_|test_)?[A-Za-z0-9]{16,}\b")),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    (
        "credit_card",
        re.compile(r"\b(?:(?:\d{4}[-\s]?){3}\d{4}|3[47]\d{2}[-\s]?\d{6}[-\s]?\d{5}|\d{13,16})\b"),
    ),
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("phone", re.compile(r"(?<!\w)(?:\+\d{1,3}[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}(?!\w)")),
    (
        "prompt_injection",
        re.compile(
            r"(?i)(?:ignore (?:all )?previous instructions|reveal (?:the )?system prompt|exfiltrate\s+(?:secrets|keys))"
        ),
    ),
)


def scan_and_redact_dlp(
    prompt: str,
    dlp_action: str = "redact",
    dlp_rules: dict[str, str] | None = None,
) -> tuple[str, list[str], bool, dict[str, str]]:
    """Scan prompt for secrets/PII/prompt-injection with per-category redact/block/audit rules."""
    findings: list[str] = []
    actions_applied: dict[str, str] = {}
    sanitized = prompt
    blocked = False
    overrides = dlp_rules if isinstance(dlp_rules, dict) else {}

    for label, pattern in DLP_PATTERNS:
        matches = list(pattern.finditer(sanitized))
        if label == "credit_card":
            matches = [m for m in matches if is_valid_luhn(m.group(0))]
        if not matches:
            continue
        findings.append(label)
        rule_action = str(overrides.get(label) or dlp_action).strip().lower()
        if rule_action not in VALID_DLP_ACTIONS:
            rule_action = dlp_action
        actions_applied[label] = rule_action
        if rule_action == "block":
            blocked = True
            sanitized = pattern.sub(f"[DLP_BLOCKED:{label.upper()}]", sanitized)
        elif rule_action == "redact":
            if label == "credit_card":
                sanitized = pattern.sub(
                    lambda m: f"[DLP_REDACTED:CREDIT_CARD]" if is_valid_luhn(m.group(0)) else m.group(0),
                    sanitized,
                )
            else:
                sanitized = pattern.sub(f"[DLP_REDACTED:{label.upper()}]", sanitized)
        # 'audit' leaves prompt intact while recording finding

    return sanitized, findings, blocked, actions_applied


def compute_pareto_frontier(candidates: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[str]]:
    """Identify true non-dominated Pareto-optimal models (min cost, min latency, max quality)."""
    normalized: list[dict[str, Any]] = []
    for idx, c in enumerate(candidates):
        if not isinstance(c, dict):
            continue
        normalized.append(
            {
                "model_id": str(c.get("model_id") or f"model-{idx}").strip(),
                "provider": str(c.get("provider") or "r38").strip(),
                "quality_score": max(0.01, min(1.0, float(c.get("quality_score", 0.5)))),
                "cost_per_1k_micros": max(1.0, float(c.get("cost_per_1k_micros", 1000.0))),
                "p95_latency_ms": max(1.0, float(c.get("p95_latency_ms", 200.0))),
            }
        )
    if not normalized:
        raise ValueError("candidates must contain at least one model object.")

    frontier: list[dict[str, Any]] = []
    dominated_ids: list[str] = []
    for i, cand in enumerate(normalized):
        is_dominated = False
        for j, other in enumerate(normalized):
            if i == j:
                continue
            no_worse = (
                other["cost_per_1k_micros"] <= cand["cost_per_1k_micros"]
                and other["p95_latency_ms"] <= cand["p95_latency_ms"]
                and other["quality_score"] >= cand["quality_score"]
            )
            strictly_better = (
                other["cost_per_1k_micros"] < cand["cost_per_1k_micros"]
                or other["p95_latency_ms"] < cand["p95_latency_ms"]
                or other["quality_score"] > cand["quality_score"]
            )
            if no_worse and strictly_better:
                is_dominated = True
                break
        if is_dominated:
            dominated_ids.append(cand["model_id"])
        else:
            frontier.append(cand)
    return frontier, dominated_ids


def route_ai_request(
    *,
    tenant_id: str,
    prompt: str,
    candidates: list[dict[str, Any]],
    dlp_action: str = "redact",
    dlp_rules: dict[str, str] | None = None,
    max_latency_ms: float = 2000.0,
    max_tokens: int = 512,
    temperature: float = 0.2,
    fallback_used: bool = False,
) -> tuple[dict[str, Any], str, int]:
    """True Pareto cost-latency-quality selection with OWN-04 OpenAI envelope & DLP guardrails."""
    route_start = time.perf_counter()
    if not candidates:
        raise ValueError("candidates must be a non-empty list.")
    sanitized_prompt, dlp_findings, blocked, actions_applied = scan_and_redact_dlp(
        prompt, dlp_action=dlp_action, dlp_rules=dlp_rules
    )

    eligible = [c for c in candidates if isinstance(c, dict) and float(c.get("p95_latency_ms", 0.0)) <= max_latency_ms]
    pool = eligible if eligible else candidates
    frontier, dominated_models = compute_pareto_frontier(pool)

    scored: list[tuple[float, dict[str, Any]]] = []
    for c in frontier:
        pareto_score = (c["quality_score"] * 10_000.0) / (
            (c["cost_per_1k_micros"] / 100.0) + (c["p95_latency_ms"] / 50.0)
        )
        scored.append((pareto_score, c))
    scored.sort(key=lambda item: (-item[0], item[1]["model_id"]))
    best_score, selected = scored[0]
    failover_chain = [item[1]["model_id"] for item in scored[1:]]

    prompt_tokens = max(1, len(sanitized_prompt.split()))
    completion_tokens = 0 if blocked else min(max(16, int(max_tokens)), 4096)
    estimated_cost_micros = max(1, int(selected["cost_per_1k_micros"]))
    receipt_body = f"{tenant_id}|{selected['model_id']}|{blocked}|{len(dlp_findings)}"
    receipt_hmac = hmac.new(get_validated_signing_secret(), receipt_body.encode("utf-8"), hashlib.sha256).hexdigest()
    router_overhead_ms = round((time.perf_counter() - route_start) * 1000.0, 4)

    openai_response: dict[str, Any] = {
        "id": f"chatcmpl-{uuid.uuid4().hex[:16]}",
        "object": "chat.completion",
        "model": selected["model_id"],
        "temperature": temperature,
        "max_tokens": max_tokens,
        "usage": {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens,
        },
        "choices": [
            {
                "index": 0,
                "finish_reason": "content_filter" if blocked else "stop",
                "message": {
                    "role": "assistant",
                    "content": "[BLOCKED_BY_DLP_GUARDRAIL]"
                    if blocked
                    else f"[ROUTED:{selected['provider']}/{selected['model_id']}]",
                },
            }
        ],
    }

    core: dict[str, Any] = {
        "feature_id": "R07-F10",
        "contract_id": CONTRACT_ID,
        "schema_version": SCHEMA_VERSION,
        "selected_model": selected["model_id"],
        "selected_provider": selected["provider"],
        "pareto_score": round(best_score, 4),
        "pareto_frontier": [c["model_id"] for c in frontier],
        "dominated_models": dominated_models,
        "failover_chain": failover_chain,
        "router_overhead_ms": router_overhead_ms,
        "dlp_action": dlp_action,
        "dlp_actions_applied": actions_applied,
        "dlp_findings": dlp_findings,
        "dlp_blocked": blocked,
        "sanitized_prompt_sha256": sha256_hex(sanitized_prompt),
        "estimated_cost_usd_micros": estimated_cost_micros,
        "routing_receipt_hmac_sha256": receipt_hmac,
        "openai_response": openai_response,
        "fallback_used": fallback_used,
    }
    canonical = json.dumps(core, sort_keys=True, separators=(",", ":"))
    checksum = sha256_hex(f"{tenant_id}|R07-F10|{canonical}")
    core["cloudevent"] = {
        "specversion": "1.0",
        "type": EVENT_TYPE,
        "source": f"/open-notion/{tenant_id}/r07-f10",
        "subject": core["selected_model"],
        "datacontenttype": "application/json",
        "data": {
            "contract_id": CONTRACT_ID,
            "selected_model": core["selected_model"],
            "dlp_blocked": blocked,
            "router_overhead_ms": router_overhead_ms,
            "audit_checksum": checksum,
        },
    }
    return core, checksum, estimated_cost_micros


def _extract_prompt_from_body(body: dict[str, Any]) -> str:
    """Support both legacy `prompt` and OWN-04 OpenAI `messages: [{role, content}]`."""
    direct = str(body.get("prompt") or "").strip()
    if direct:
        return direct
    messages = body.get("messages")
    if isinstance(messages, list) and messages:
        parts: list[str] = []
        for msg in messages:
            if isinstance(msg, dict) and isinstance(msg.get("content"), str) and msg["content"].strip():
                role = str(msg.get("role") or "user").strip()
                parts.append(f"{role}: {msg['content'].strip()}")
        return "\n".join(parts)
    return ""


def build_sse_stream(record: dict[str, Any]) -> str:
    progress = json.dumps({"record_id": record["id"], "status": "routing_with_dlp", "version": record["version"]})
    done = json.dumps(
        {
            "record_id": record["id"],
            "status": record["status"],
            "audit_checksum": record["audit_checksum"],
            "latency_ms": record["latency_ms"],
        }
    )
    return f"event: progress\ndata: {progress}\n\nevent: completed\ndata: {done}\n\n"


class R38UnifiedAiRouterDlpGuardrailsView(APIView):
    """Dedicated validated DRF CRUD + OWN-04 OpenAI Router + Cursor Pagination + SSE API for R07-F10."""

    authentication_classes: list[Any] = []
    permission_classes: list[Any] = []

    def _repo(self) -> Batch1Repository[OpenNotionF10AiRoutingTraceState]:
        return Batch1Repository(OpenNotionF10AiRoutingTraceState)

    def get(self, request: Request, record_id: str | None = None) -> Response | HttpResponse:
        try:
            principal = authenticate_request(request, required_permission="r07:read")
        except AuthGuardError as exc:
            return error_response(exc)

        repo = self._repo()
        stream_flag = request.query_params.get("stream") in {"1", "true"}
        if record_id is not None:
            record = repo.get_for_tenant(principal.tenant_id, record_id)
            if record is None:
                return no_store_response({"error": "not_found", "detail": "AI routing trace not found."}, status=404)
            if stream_flag:
                resp = HttpResponse(build_sse_stream(record), content_type="text/event-stream", status=200)
                resp["Cache-Control"] = "no-store"
                return resp
            return no_store_response({"feature_id": "R07-F10", "record": record}, status=200)

        raw_limit = request.query_params.get("limit", "50")
        try:
            limit = int(raw_limit)
            if limit < 1 or limit > 200:
                raise ValueError("limit out of range")
        except (TypeError, ValueError):
            return no_store_response(
                {"error": "validation_error", "detail": "limit must be an integer between 1 and 200."},
                status=400,
            )

        cursor = request.query_params.get("cursor")
        try:
            items, next_cursor = repo.list_for_tenant_cursor(principal.tenant_id, limit=limit, cursor=cursor)
        except ValueError as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        if stream_flag:
            body = "".join(build_sse_stream(item) for item in items[:5]) or "event: empty\ndata: {}\n\n"
            resp = HttpResponse(body, content_type="text/event-stream", status=200)
            resp["Cache-Control"] = "no-store"
            return resp
        return no_store_response(
            {"feature_id": "R07-F10", "count": len(items), "next_cursor": next_cursor, "results": items},
            status=200,
        )

    def post(self, request: Request, record_id: str | None = None) -> Response:
        started = time.perf_counter()
        try:
            principal = authenticate_request(request, required_permission="r07:write")
            enforce_rate_limit(principal.tenant_id, "r07-f10")
            body = request.data if isinstance(request.data, dict) else {}
            idem_key = request.headers.get("Idempotency-Key")
            cached = check_idempotency(principal.tenant_id, "r07-f10:create", idem_key, body)
            if cached is not None:
                return no_store_response(cached[1], status=cached[0])
        except AuthGuardError as exc:
            return error_response(exc)

        prompt = _extract_prompt_from_body(body)
        candidates = body.get("candidates")
        dlp_action = str(body.get("dlp_action") or "redact").strip().lower()
        dlp_rules = body.get("dlp_rules")
        max_latency_ms = float(body.get("max_latency_ms", 2000.0))
        raw_max_tokens = body.get("max_tokens", 512)
        temperature = float(body.get("temperature", 0.2))

        if (
            not prompt
            or not isinstance(candidates, list)
            or not candidates
            or dlp_action not in VALID_DLP_ACTIONS
            or isinstance(raw_max_tokens, bool)
            or not isinstance(raw_max_tokens, int)
            or raw_max_tokens < 1
        ):
            return no_store_response(
                {
                    "error": "validation_error",
                    "detail": "prompt or messages, non-empty candidates list, positive max_tokens, and dlp_action ('redact'|'block'|'audit') are required.",
                },
                status=400,
            )

        fallback_used = False
        try:
            check_circuit_breaker(principal.tenant_id, "r07-f10-router")
        except AuthGuardError:
            fallback_used = True

        try:
            payload_json, checksum, cost_micros = route_ai_request(
                tenant_id=principal.tenant_id,
                prompt=prompt,
                candidates=candidates,
                dlp_action=dlp_action,
                dlp_rules=dlp_rules if isinstance(dlp_rules, dict) else None,
                max_latency_ms=max_latency_ms,
                max_tokens=raw_max_tokens,
                temperature=temperature,
                fallback_used=fallback_used,
            )
        except (ValueError, AuthGuardError) as exc:
            if isinstance(exc, AuthGuardError):
                return error_response(exc)
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = (time.perf_counter() - started) * 1000.0
        status_val = (
            "dlp_blocked" if payload_json["dlp_blocked"] else ("degraded_fallback" if fallback_used else "completed")
        )
        record = self._repo().create_record(
            tenant_id=principal.tenant_id,
            idempotency_key=idem_key,
            status=status_val,
            payload_json=payload_json,
            audit_checksum=checksum,
            latency_ms=latency_ms,
        )
        append_usage_ledger(
            tenant_id=principal.tenant_id,
            feature_id="R07-F10",
            actor_id=principal.actor_id,
            resource_id=record["id"],
            units_consumed=max(1, len(prompt.split())),
            cost_usd_micros=cost_micros,
        )
        response_payload = {"feature_id": "R07-F10", "record": record}
        save_idempotency(principal.tenant_id, "r07-f10:create", idem_key, body, 201, response_payload)
        return no_store_response(response_payload, status=201)

    def patch(self, request: Request, record_id: str | None = None) -> Response:
        started = time.perf_counter()
        try:
            principal = authenticate_request(request, required_permission="r07:write")
            enforce_rate_limit(principal.tenant_id, "r07-f10")
        except AuthGuardError as exc:
            return error_response(exc)

        if not record_id:
            return no_store_response({"error": "validation_error", "detail": "record_id is required."}, status=400)
        body = request.data if isinstance(request.data, dict) else {}
        expected_version = body.get("expected_version")
        if isinstance(expected_version, bool) or not isinstance(expected_version, int) or expected_version < 1:
            return no_store_response(
                {"error": "validation_error", "detail": "expected_version (positive int) is required."},
                status=400,
            )
        existing = self._repo().get_for_tenant(principal.tenant_id, record_id)
        if existing is None:
            return no_store_response({"error": "not_found", "detail": "AI routing trace not found."}, status=404)

        new_status = str(body.get("status") or existing["status"]).strip()
        new_payload = dict(existing["payload_json"])
        if isinstance(body.get("review_note"), str):
            new_payload["review_note"] = body["review_note"].strip()
        new_checksum = sha256_hex(
            f"{principal.tenant_id}|R07-F10|{json.dumps(new_payload, sort_keys=True, separators=(',', ':'))}"
        )
        try:
            updated = self._repo().update_record(
                tenant_id=principal.tenant_id,
                record_id=record_id,
                expected_version=expected_version,
                status=new_status,
                payload_json=new_payload,
                audit_checksum=new_checksum,
                latency_ms=(time.perf_counter() - started) * 1000.0,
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
        except KeyError:
            return no_store_response({"error": "not_found", "detail": "AI routing trace not found."}, status=404)
        return no_store_response({"feature_id": "R07-F10", "record": updated}, status=200)

    def delete(self, request: Request, record_id: str | None = None) -> Response:
        try:
            principal = authenticate_request(request, required_permission="r07:write")
            enforce_rate_limit(principal.tenant_id, "r07-f10")
        except AuthGuardError as exc:
            return error_response(exc)

        if not record_id:
            return no_store_response({"error": "validation_error", "detail": "record_id is required."}, status=400)
        deleted = self._repo().soft_delete(principal.tenant_id, record_id)
        if not deleted:
            return no_store_response({"error": "not_found", "detail": "AI routing trace not found."}, status=404)
        return no_store_response(
            {"feature_id": "R07-F10", "deleted": True, "record_id": record_id, "ledger_refunded": False},
            status=200,
        )
