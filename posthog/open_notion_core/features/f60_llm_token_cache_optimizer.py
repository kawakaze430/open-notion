"""R07-F60: LLM Token-Cache & Prefix Hit-Rate Optimizer (Issue #3).

Hash-only SHA-256 prefix tree analyzer across normalized multi-provider LLM spans
(OpenAI, Anthropic, Gemini) generating R38 prompt-reorder hints and hard USD savings.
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
from posthog.open_notion_core.feature_models.f60_models import OpenNotionF60LlmTokenCacheOptimizer

FEATURE_ID = "R07-F60"
FEATURE_KEY = "f60_llm_token_cache_optimizer"
EVENT_TYPE = "com.strataiq.r07.llm_token_cache_prefix_hit_rate_optimizer.v1"
SUPPORTED_PROVIDERS = frozenset({"openai", "anthropic", "gemini", "vertex", "bedrock"})


def normalize_provider_span(span: dict[str, Any]) -> dict[str, Any]:
    """Normalize provider-specific token cache telemetry into a hash-only segment representation."""
    provider = str(span.get("provider") or "openai").strip().lower()
    if provider not in SUPPORTED_PROVIDERS:
        raise ValueError(f"Unsupported provider '{provider}'.")
    prompt_tokens = max(0, int(span.get("prompt_tokens", span.get("input_tokens", 0))))
    cached_tokens = max(
        0,
        int(
            span.get(
                "cached_tokens",
                span.get("cache_read_input_tokens", span.get("cached_content_token_count", 0)),
            )
        ),
    )
    cached_tokens = min(cached_tokens, prompt_tokens)
    raw_segments = span.get("segments")
    if not isinstance(raw_segments, list) or not raw_segments:
        raise ValueError("Each span must include a non-empty segments list.")

    hashed_segments: list[dict[str, Any]] = []
    for seg in raw_segments:
        if not isinstance(seg, dict):
            raise ValueError("Each segment must be a JSON object.")
        role = str(seg.get("role") or "system").strip().lower()
        is_dynamic = bool(seg.get("is_dynamic", False))
        seg_tokens = max(0, int(seg.get("tokens", 0)))
        # Hash-only prefix tree: never persist raw prompt content!
        seg_hash = str(seg.get("content_sha256") or sha256_hex(str(seg.get("content") or f"{role}:{seg_tokens}")))
        hashed_segments.append(
            {
                "role": role,
                "is_dynamic": is_dynamic,
                "tokens": seg_tokens,
                "segment_sha256": seg_hash,
            }
        )
    return {
        "provider": provider,
        "model": str(span.get("model") or "unknown").strip(),
        "prompt_tokens": prompt_tokens,
        "cached_tokens": cached_tokens,
        "segments": hashed_segments,
    }


def analyze_prefix_cache(
    spans: list[dict[str, Any]],
    *,
    input_cost_per_1m_usd: float = 3.0,
    cached_discount_ratio: float = 0.75,
) -> dict[str, Any]:
    """Build a hash-only prefix tree across spans and emit R38 prompt-reorder savings hints."""
    if not isinstance(spans, list) or not spans:
        raise ValueError("spans must be a non-empty list.")
    if input_cost_per_1m_usd < 0 or not (0.0 < cached_discount_ratio <= 0.95):
        raise ValueError("Invalid cost or discount parameters.")

    normalized = [normalize_provider_span(s) for s in spans]
    total_prompt_tokens = sum(s["prompt_tokens"] for s in normalized)
    total_cached_tokens = sum(s["cached_tokens"] for s in normalized)
    prefix_counts: dict[str, int] = {}
    reorder_hints: list[dict[str, Any]] = []
    recoverable_tokens = 0

    for idx, span in enumerate(normalized):
        running_prefix = ""
        seen_dynamic = False
        misplaced_static_tokens = 0
        for seg in span["segments"]:
            running_prefix = sha256_hex(f"{running_prefix}:{seg['segment_sha256']}")
            prefix_counts[running_prefix] = prefix_counts.get(running_prefix, 0) + 1
            if seg["is_dynamic"]:
                seen_dynamic = True
            elif seen_dynamic:
                misplaced_static_tokens += seg["tokens"]
        if misplaced_static_tokens > 0:
            recoverable_tokens += misplaced_static_tokens
            reorder_hints.append(
                {
                    "span_index": idx,
                    "provider": span["provider"],
                    "r38_hint": "Move static system/few-shot blocks ahead of dynamic user/timestamp variables to unlock prefix caching.",
                    "recoverable_tokens": misplaced_static_tokens,
                }
            )

    current_hit_rate_pct = (
        round((total_cached_tokens / total_prompt_tokens) * 100.0, 2) if total_prompt_tokens > 0 else 0.0
    )
    projected_cached = min(total_prompt_tokens, total_cached_tokens + recoverable_tokens)
    projected_hit_rate_pct = (
        round((projected_cached / total_prompt_tokens) * 100.0, 2) if total_prompt_tokens > 0 else 0.0
    )
    hit_rate_gain_pct = round(projected_hit_rate_pct - current_hit_rate_pct, 2)
    estimated_savings_usd = (recoverable_tokens / 1_000_000.0) * input_cost_per_1m_usd * cached_discount_ratio
    estimated_savings_usd_micros = int(round(estimated_savings_usd * 1_000_000))
    shared_prefix_nodes = sum(1 for c in prefix_counts.values() if c > 1)

    return {
        "feature_id": FEATURE_ID,
        "hash_only_prefix_tree": True,
        "spans_analyzed": len(normalized),
        "providers_normalized": sorted({s["provider"] for s in normalized}),
        "total_prompt_tokens": total_prompt_tokens,
        "total_cached_tokens": total_cached_tokens,
        "recoverable_tokens": recoverable_tokens,
        "current_hit_rate_pct": current_hit_rate_pct,
        "projected_hit_rate_pct": projected_hit_rate_pct,
        "hit_rate_gain_pct": hit_rate_gain_pct,
        "meets_plus_30pct_target": hit_rate_gain_pct >= 30.0,
        "shared_prefix_nodes": shared_prefix_nodes,
        "estimated_savings_usd_micros": estimated_savings_usd_micros,
        "r38_prompt_reorder_hints": reorder_hints,
        "cost_usd_micros": estimated_savings_usd_micros,
        "risk_score": round(max(0.0, min(1.0, 1.0 - (current_hit_rate_pct / 100.0))), 4),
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


class LlmTokenCacheOptimizerView(APIView):
    """DRF endpoint for R07-F60 LLM Token-Cache & Prefix Hit-Rate Optimizer."""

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

        repo = Batch1Repository(OpenNotionF60LlmTokenCacheOptimizer)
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
            raw_spans = payload.get("spans")
            spans_arg: list[dict[str, Any]] = list(raw_spans) if isinstance(raw_spans, list) else []
            result = analyze_prefix_cache(
                spans_arg,
                input_cost_per_1m_usd=float(payload.get("input_cost_per_1m_usd", 3.0)),
                cached_discount_ratio=float(payload.get("cached_discount_ratio", 0.75)),
            )
            checksum = sha256_hex(json.dumps(result, sort_keys=True, separators=(",", ":")))
        except (TypeError, ValueError) as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 3)
        repo = Batch1Repository(OpenNotionF60LlmTokenCacheOptimizer)
        rec = repo.create_record(
            tenant_id=auth.tenant_id,
            idempotency_key=idem_key or "",
            status="optimized" if result["r38_prompt_reorder_hints"] else "optimal",
            payload_json=result,
            audit_checksum=checksum,
            latency_ms=latency_ms,
            extra_fields={
                "actor_id": auth.actor_id,
                "domain_ref": ",".join(result["providers_normalized"])[:128],
                "risk_score": result["risk_score"],
                "cost_usd_micros": result["estimated_savings_usd_micros"],
            },
        )
        append_usage_ledger(
            tenant_id=auth.tenant_id,
            feature_id=FEATURE_ID,
            actor_id=auth.actor_id,
            resource_id=rec["id"],
            units_consumed=max(1, len(spans_arg)),
            cost_usd_micros=100,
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
            cb_state = check_circuit_breaker(auth.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

        if cb_state == "open":
            return no_store_response({"error": "circuit_breaker_open", "feature_id": FEATURE_ID}, status=503)

        payload = request.data if isinstance(request.data, dict) else None
        if payload is None:
            return no_store_response({"error": "invalid_payload"}, status=400)
        target_id = record_id or str(payload.get("id") or "")
        expected_version = payload.get("expected_version")
        if not target_id or not isinstance(expected_version, int):
            return no_store_response(
                {"error": "validation_error", "detail": "id and integer expected_version are required."}, status=400
            )

        repo = Batch1Repository(OpenNotionF60LlmTokenCacheOptimizer)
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
            return no_store_response({"error": "validation_error", "detail": "record id required."}, status=400)
        repo = Batch1Repository(OpenNotionF60LlmTokenCacheOptimizer)
        if not repo.soft_delete(auth.tenant_id, target_id):
            return no_store_response({"error": "not_found"}, status=404)
        return no_store_response({"deleted": True, "id": target_id, "ledger_refunded": False}, status=200)
