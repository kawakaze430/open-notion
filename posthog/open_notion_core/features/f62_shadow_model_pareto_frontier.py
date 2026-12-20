"""R07-F62: Shadow-Model Quality-vs-Cost Frontier (Issue #3).

Evaluates open-weight and shadow model candidates against a baseline LLM using
multi-judge ensemble scoring (anti-bias), PII-scrubbed prompt hashing (only
SHA-256 stored), Pareto frontier computation, and -50% cost-parity detection.
"""

from __future__ import annotations

import re
import json
import math
import time
import uuid
import statistics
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
from posthog.open_notion_core.feature_models.f62_models import OpenNotionF62ShadowModelParetoFrontier

FEATURE_ID = "R07-F62"
FEATURE_KEY = "f62_shadow_model_pareto_frontier"
EVENT_TYPE = "com.strataiq.r07.shadow_model_quality_vs_cost_frontier.v1"
COST_PARITY_TARGET_PCT = 50.0

_EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
_TOKEN_RE = re.compile(r"(?:Bearer\s+[A-Za-z0-9._~+/=-]+|sk-[A-Za-z0-9_-]{8,})")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")


def _scrub_prompt(raw_prompt: str) -> str:
    scrubbed = _EMAIL_RE.sub("[REDACTED_EMAIL]", raw_prompt)
    scrubbed = _TOKEN_RE.sub("[REDACTED_TOKEN]", scrubbed)
    return _SSN_RE.sub("[REDACTED_SSN]", scrubbed)


def _is_dominated(candidate: dict[str, Any], others: list[dict[str, Any]]) -> bool:
    cand_cost = float(candidate["cost_per_1m_usd"])
    cand_quality = float(candidate["mean_quality"])
    for other in others:
        if other is candidate:
            continue
        other_cost = float(other["cost_per_1m_usd"])
        other_quality = float(other["mean_quality"])
        if (
            other_cost <= cand_cost
            and other_quality >= cand_quality
            and (other_cost < cand_cost or other_quality > cand_quality)
        ):
            return True
    return False


def evaluate_shadow_pareto_frontier(
    baseline_model: str,
    eval_prompt_sample: str,
    candidates: list[dict[str, Any]],
    *,
    quality_parity_floor: float = 0.95,
) -> dict[str, Any]:
    """Compute Pareto-optimal shadow models with multi-judge ensemble anti-bias and PII scrubbing."""
    clean_baseline = baseline_model.strip()
    if not clean_baseline:
        raise ValueError("baseline_model must be a non-empty string.")
    if not eval_prompt_sample.strip():
        raise ValueError("eval_prompt_sample must be a non-empty string.")
    if not math.isfinite(quality_parity_floor) or not (0.0 < quality_parity_floor <= 1.0):
        raise ValueError("quality_parity_floor must be a finite float in (0.0, 1.0].")
    if not candidates:
        raise ValueError("candidates must contain at least one model entry.")

    scrubbed_prompt = _scrub_prompt(eval_prompt_sample)
    prompt_sha256 = sha256_hex(scrubbed_prompt)

    evaluated: list[dict[str, Any]] = []
    seen_models: set[str] = set()
    for entry in candidates:
        if not isinstance(entry, dict):
            raise ValueError("Each candidate must be a dict.")
        model_name = str(entry.get("model") or "").strip()
        if not model_name:
            raise ValueError("Each candidate must include a non-empty 'model'.")
        if model_name in seen_models:
            raise ValueError(f"Duplicate candidate model: '{model_name}'.")
        seen_models.add(model_name)

        raw_cost = entry.get("cost_per_1m_usd")
        if raw_cost is None or isinstance(raw_cost, bool):
            raise ValueError(f"Candidate '{model_name}' must include numeric 'cost_per_1m_usd'.")
        cost_per_1m_usd = float(raw_cost)
        if not math.isfinite(cost_per_1m_usd) or cost_per_1m_usd < 0.0:
            raise ValueError(f"Candidate '{model_name}' cost_per_1m_usd must be a finite float >= 0.0.")

        raw_scores = entry.get("judge_scores")
        if not isinstance(raw_scores, list) or len(raw_scores) < 2:
            raise ValueError(
                f"Candidate '{model_name}' must include 'judge_scores' list with at least 2 floats for multi-judge anti-bias."
            )
        scores: list[float] = []
        for raw_score in raw_scores:
            if isinstance(raw_score, bool):
                raise ValueError(f"Candidate '{model_name}' judge_scores must be floats in 0.0..1.0.")
            score = float(raw_score)
            if not math.isfinite(score) or not (0.0 <= score <= 1.0):
                raise ValueError(f"Candidate '{model_name}' judge_scores must be finite floats in 0.0..1.0.")
            scores.append(score)

        mean_quality = statistics.fmean(scores)
        judge_stddev = statistics.pstdev(scores)
        evaluated.append(
            {
                "model": model_name,
                "cost_per_1m_usd": round(cost_per_1m_usd, 6),
                "judge_count": len(scores),
                "mean_quality": round(mean_quality, 4),
                "judge_stddev": round(judge_stddev, 4),
            }
        )

    baseline_entry = next((item for item in evaluated if item["model"] == clean_baseline), None)
    if baseline_entry is None:
        raise ValueError(f"baseline_model '{clean_baseline}' not found in candidates.")

    baseline_quality = float(baseline_entry["mean_quality"])
    baseline_cost = float(baseline_entry["cost_per_1m_usd"])
    parity_threshold = baseline_quality * quality_parity_floor

    pareto_frontier: list[dict[str, Any]] = []
    for item in evaluated:
        is_pareto = not _is_dominated(item, evaluated)
        item_cost = float(item["cost_per_1m_usd"])
        savings_pct = round(((baseline_cost - item_cost) / baseline_cost) * 100.0, 2) if baseline_cost > 0.0 else 0.0
        meets_quality_parity = float(item["mean_quality"]) >= parity_threshold
        item["is_baseline"] = item["model"] == clean_baseline
        item["is_pareto_optimal"] = is_pareto
        item["savings_pct"] = savings_pct
        item["meets_quality_parity"] = meets_quality_parity
        if is_pareto:
            pareto_frontier.append(item)

    pareto_frontier.sort(key=lambda c: (float(c["cost_per_1m_usd"]), -float(c["mean_quality"]), str(c["model"])))

    parity_candidates = [item for item in evaluated if not item["is_baseline"] and bool(item["meets_quality_parity"])]
    parity_candidates.sort(
        key=lambda c: (
            float(c["cost_per_1m_usd"]),
            -float(c["mean_quality"]),
            float(c["judge_stddev"]),
            str(c["model"]),
        )
    )
    best_parity = parity_candidates[0] if parity_candidates else None
    best_savings_pct = float(best_parity["savings_pct"]) if best_parity is not None else 0.0
    meets_50pct_cost_parity = bool(best_parity is not None and best_savings_pct >= COST_PARITY_TARGET_PCT)

    if meets_50pct_cost_parity and best_parity is not None:
        decision = "switch_candidate"
        recommended_model = str(best_parity["model"])
    elif best_parity is not None:
        decision = "evaluate_parity_candidate"
        recommended_model = str(best_parity["model"])
    else:
        decision = "retain_baseline"
        recommended_model = clean_baseline

    max_judge_stddev = max(float(item["judge_stddev"]) for item in evaluated)
    if best_parity is not None:
        quality_gap = max(0.0, baseline_quality - float(best_parity["mean_quality"]))
        disagreement = float(best_parity["judge_stddev"])
    else:
        quality_gap = max(0.0, 1.0 - quality_parity_floor)
        disagreement = max_judge_stddev
    risk_score = min(1.0, round(min(1.0, disagreement * 2.0) * 0.6 + min(1.0, quality_gap * 5.0) * 0.4, 4))
    cost_usd_micros = 100 + len(evaluated) * 25

    return {
        "feature_id": FEATURE_ID,
        "baseline_model": clean_baseline,
        "prompt_scrubbed": True,
        "prompt_sha256": prompt_sha256,
        "quality_parity_floor": round(quality_parity_floor, 4),
        "baseline_mean_quality": baseline_quality,
        "baseline_cost_per_1m_usd": baseline_cost,
        "parity_quality_threshold": round(parity_threshold, 4),
        "candidates": evaluated,
        "pareto_frontier": [str(item["model"]) for item in pareto_frontier],
        "pareto_frontier_models": pareto_frontier,
        "best_parity_model": str(best_parity["model"]) if best_parity is not None else None,
        "best_savings_pct": best_savings_pct,
        "meets_50pct_cost_parity": meets_50pct_cost_parity,
        "recommended_model": recommended_model,
        "decision": decision,
        "cost_usd_micros": cost_usd_micros,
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


class ShadowModelParetoFrontierView(APIView):
    """DRF endpoint for R07-F62 Shadow-Model Quality-vs-Cost Frontier."""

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

        repo = Batch1Repository(OpenNotionF62ShadowModelParetoFrontier)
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
            raw_candidates = payload.get("candidates")
            if not isinstance(raw_candidates, list):
                raise ValueError("candidates must be a list of candidate model dicts.")
            raw_floor = payload.get("quality_parity_floor", 0.95)
            if isinstance(raw_floor, bool):
                raise ValueError("quality_parity_floor must be a float in (0.0, 1.0].")
            result = evaluate_shadow_pareto_frontier(
                baseline_model=str(payload.get("baseline_model") or ""),
                eval_prompt_sample=str(payload.get("eval_prompt_sample") or ""),
                candidates=raw_candidates,
                quality_parity_floor=float(raw_floor),
            )
            checksum = sha256_hex(json.dumps(result, sort_keys=True, separators=(",", ":")))
        except (TypeError, ValueError) as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 3)
        repo = Batch1Repository(OpenNotionF62ShadowModelParetoFrontier)
        rec = repo.create_record(
            tenant_id=auth.tenant_id,
            idempotency_key=idem_key or "",
            status=result["decision"],
            payload_json=result,
            audit_checksum=checksum,
            latency_ms=latency_ms,
            extra_fields={
                "actor_id": auth.actor_id,
                "domain_ref": result["baseline_model"],
                "risk_score": result["risk_score"],
            },
        )
        append_usage_ledger(
            tenant_id=auth.tenant_id,
            feature_id=FEATURE_ID,
            actor_id=auth.actor_id,
            resource_id=rec["id"],
            units_consumed=1,
            cost_usd_micros=int(result["cost_usd_micros"]),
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
        if not target_id or not isinstance(expected_version, int) or isinstance(expected_version, bool):
            return no_store_response(
                {"error": "validation_error", "detail": "id and integer expected_version are required."}, status=400
            )

        repo = Batch1Repository(OpenNotionF62ShadowModelParetoFrontier)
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
                extra_fields={"actor_id": auth.actor_id, "domain_ref": str(merged.get("baseline_model") or "")},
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
        repo = Batch1Repository(OpenNotionF62ShadowModelParetoFrontier)
        if not repo.soft_delete(auth.tenant_id, target_id):
            return no_store_response({"error": "not_found"}, status=404)
        return no_store_response({"deleted": True, "id": target_id, "ledger_refunded": False}, status=200)
