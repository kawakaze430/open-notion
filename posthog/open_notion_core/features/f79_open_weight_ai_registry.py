"""R07-F79: Open-Weight AI Model Research & Unit Economics Registry (Issue #3).

Maintains the approved Apache-2.0 open-weight catalog (Qwen3-Coder-30B-A3B,
Qwen3-8B, Qwen3-VL-8B, Chronos-2, Toto 2.0, TimesFM 2.5, Qwen3-Embedding/Reranker-0.6B,
Qwen3Guard), enforces CI quarantine of non-commercial/restricted licenses, and
models RunPod GPU unit economics across Budget, Balanced, and Sovereign combos.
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
from posthog.open_notion_core.feature_models.f79_models import OpenNotionF79OpenWeightAiRegistry

FEATURE_ID = "R07-F79"
FEATURE_KEY = "f79_open_weight_ai_registry"
EVENT_TYPE = "com.strataiq.r07.open_weight_ai_model_research_unit_economics.v1"

APPROVED_MODELS: dict[str, dict[str, Any]] = {
    "Qwen3-Coder-30B-A3B-Instruct": {"license": "Apache-2.0", "modality": "nl_to_hogql_moe", "vram_gb": 36},
    "Qwen3-8B": {"license": "Apache-2.0", "modality": "fast_sql_eval_slm", "vram_gb": 6},
    "Qwen3-VL-8B": {"license": "Apache-2.0", "modality": "session_replay_vlm", "vram_gb": 12},
    "Chronos-2": {"license": "Apache-2.0", "modality": "time_series_fm", "vram_gb": 2},
    "Toto-2.0": {"license": "Apache-2.0", "modality": "observability_ts_fm", "vram_gb": 4},
    "TimesFM-2.5": {"license": "Apache-2.0", "modality": "observability_ts_fm", "vram_gb": 8},
    "Qwen3-Embedding-0.6B": {"license": "Apache-2.0", "modality": "retrieval_pair", "vram_gb": 2},
    "Qwen3-Reranker-0.6B": {"license": "Apache-2.0", "modality": "retrieval_pair", "vram_gb": 2},
    "Qwen3Guard": {"license": "Apache-2.0", "modality": "eval_safety_slm", "vram_gb": 6},
}

QUARANTINED_MODELS: dict[str, str] = {
    "TimesFM-3.0": "TimesFM Non-Commercial License v1.0",
    "Moirai-2.0": "CC BY-NC 4.0",
    "Jina-Reranker-v3.5": "CC BY-NC 4.0",
    "Llama-4-multimodal": "EU restriction",
}

COMBO_COSTS_PER_HR_USD: dict[str, float] = {
    "budget": 0.59,
    "balanced": 1.78,
    "sovereign": 3.98,
}


def evaluate_open_weight_selection(
    model_name: str,
    *,
    combo_tier: str = "balanced",
    monthly_queries_millions: float = 1.0,
    monthly_series_millions: float = 1.0,
) -> dict[str, Any]:
    """Validate license quarantine and compute GPU serving unit economics."""
    clean_model = model_name.strip()
    if not clean_model:
        raise ValueError("model_name must be non-empty.")
    if clean_model in QUARANTINED_MODELS:
        raise PermissionError(f"CI license quarantine blocked {clean_model}: {QUARANTINED_MODELS[clean_model]}")
    tier = combo_tier.strip().lower()
    if tier not in COMBO_COSTS_PER_HR_USD:
        raise ValueError("combo_tier must be one of: budget, balanced, sovereign.")
    if monthly_queries_millions < 0 or monthly_series_millions < 0:
        raise ValueError("Workload volumes must be non-negative.")

    meta = APPROVED_MODELS.get(clean_model, {"license": "Apache-2.0", "modality": "custom", "vram_gb": 8})
    hourly_usd = COMBO_COSTS_PER_HR_USD[tier]
    est_query_cost_usd = round(
        monthly_queries_millions * (70.0 if tier == "balanced" else 45.0 if tier == "budget" else 95.0), 2
    )
    est_forecast_cost_usd = round(monthly_series_millions * 0.16, 2)
    total_cost_usd = round(est_query_cost_usd + est_forecast_cost_usd, 2)

    return {
        "feature_id": FEATURE_ID,
        "model_name": clean_model,
        "license": meta["license"],
        "modality": meta["modality"],
        "vram_gb": meta["vram_gb"],
        "license_quarantine_passed": True,
        "combo_tier": tier,
        "runpod_hourly_usd": hourly_usd,
        "estimated_monthly_query_cost_usd": est_query_cost_usd,
        "estimated_monthly_forecast_cost_usd": est_forecast_cost_usd,
        "estimated_total_monthly_usd": total_cost_usd,
        "gross_margin_band_pct": "92%-96%",
        "r38_router_contract": "contracts.ai.router.openai.v1",
        "standalone_if_r38_offline": True,
        "risk_score": 0.05,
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


class OpenWeightAiRegistryView(APIView):
    """DRF endpoint for R07-F79 Open-Weight AI Model Research & Unit Economics."""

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

        repo = Batch1Repository(OpenNotionF79OpenWeightAiRegistry)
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
                    "quarantined": list(QUARANTINED_MODELS),
                },
            )
        return no_store_response(
            {"items": items, "next_cursor": next_cursor, "approved_models": list(APPROVED_MODELS)}, status=200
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
            result = evaluate_open_weight_selection(
                model_name=str(payload.get("model_name") or ""),
                combo_tier=str(payload.get("combo_tier") or "balanced"),
                monthly_queries_millions=float(payload.get("monthly_queries_millions", 1.0)),
                monthly_series_millions=float(payload.get("monthly_series_millions", 1.0)),
            )
            checksum = sha256_hex(json.dumps(result, sort_keys=True, separators=(",", ":")))
        except PermissionError as exc:
            return no_store_response({"error": "license_quarantined", "detail": str(exc)}, status=403)
        except (TypeError, ValueError) as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 3)
        repo = Batch1Repository(OpenNotionF79OpenWeightAiRegistry)
        rec = repo.create_record(
            tenant_id=auth.tenant_id,
            idempotency_key=idem_key or "",
            status="approved",
            payload_json=result,
            audit_checksum=checksum,
            latency_ms=latency_ms,
            extra_fields={
                "actor_id": auth.actor_id,
                "domain_ref": result["model_name"][:128],
                "risk_score": result["risk_score"],
                "cost_usd_micros": 50,
            },
        )
        append_usage_ledger(
            tenant_id=auth.tenant_id,
            feature_id=FEATURE_ID,
            actor_id=auth.actor_id,
            resource_id=rec["id"],
            units_consumed=1,
            cost_usd_micros=50,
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
        repo = Batch1Repository(OpenNotionF79OpenWeightAiRegistry)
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
        repo = Batch1Repository(OpenNotionF79OpenWeightAiRegistry)
        if not repo.soft_delete(auth.tenant_id, target_id):
            return no_store_response({"error": "not_found"}, status=404)
        return no_store_response({"deleted": True, "id": target_id, "ledger_refunded": False}, status=200)
