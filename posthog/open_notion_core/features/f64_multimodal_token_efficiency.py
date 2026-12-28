"""R07-F64: Multimodal Vision/Audio Token Efficiency (Issue #3).

Zero-raw-media metadata analyzer for image/video/audio token bins, R38 downscale
recommendations targeting -40% vision token waste, and paired eval quality gating.
"""

from __future__ import annotations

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
from posthog.open_notion_core.feature_models.f64_models import OpenNotionF64MultimodalTokenEfficiency

FEATURE_ID = "R07-F64"
FEATURE_KEY = "f64_multimodal_token_efficiency"
EVENT_TYPE = "com.strataiq.r07.multimodal_vision_audio_token_efficiency.v1"


def _resolution_bin(width: int, height: int) -> str:
    px = width * height
    if px <= 512 * 512:
        return "low_<=512px"
    if px <= 1024 * 1024:
        return "medium_<=1024px"
    if px <= 2048 * 2048:
        return "high_<=2048px"
    return "ultra_>2048px"


def analyze_multimodal_efficiency(
    pipeline_name: str,
    media_items: list[dict[str, Any]],
    *,
    target_max_dim: int = 1024,
    max_quality_drop_pct: float = 2.0,
    token_cost_per_1m_usd: float = 2.5,
) -> dict[str, Any]:
    """Analyze vision/audio token bins without storing raw media; gate downscale on paired eval quality."""
    clean_pipeline = pipeline_name.strip()
    if not clean_pipeline:
        raise ValueError("pipeline_name must be non-empty.")
    if not isinstance(media_items, list) or not media_items:
        raise ValueError("media_items must be a non-empty list.")
    if target_max_dim < 256:
        raise ValueError("target_max_dim must be >= 256.")

    total_tokens = 0
    optimized_tokens = 0
    bin_counts: dict[str, int] = {}
    paired_eval_drops: list[float] = []

    for item in media_items:
        if not isinstance(item, dict):
            raise ValueError("Each media item must be a JSON object.")
        if "raw_bytes" in item or "base64_data" in item:
            raise ValueError("Raw media payloads are prohibited (metadata-only analysis).")
        modality = str(item.get("modality") or "image").strip().lower()
        if modality not in ("image", "video_frame", "audio"):
            raise ValueError(f"Unsupported modality '{modality}'.")
        quality_drop = float(item.get("paired_eval_quality_drop_pct", 0.5))
        paired_eval_drops.append(quality_drop)

        if modality in ("image", "video_frame"):
            w = max(1, int(item.get("width", 1024)))
            h = max(1, int(item.get("height", 1024)))
            tiles_orig = math.ceil(w / 512) * math.ceil(h / 512)
            orig_toks = int(item.get("media_tokens") or (85 + 170 * tiles_orig))
            scale = min(1.0, target_max_dim / max(w, h))
            opt_w = max(1, int(w * scale))
            opt_h = max(1, int(h * scale))
            tiles_opt = math.ceil(opt_w / 512) * math.ceil(opt_h / 512)
            opt_toks = min(orig_toks, 85 + 170 * tiles_opt)
            bname = _resolution_bin(w, h)
        else:
            duration_s = max(1.0, float(item.get("duration_sec", 30.0)))
            silence_ratio = min(0.8, max(0.0, float(item.get("silence_ratio", 0.25))))
            orig_toks = int(item.get("media_tokens") or round(duration_s * 32))
            opt_toks = int(round(orig_toks * (1.0 - silence_ratio)))
            bname = "audio_stream"

        total_tokens += orig_toks
        optimized_tokens += opt_toks
        bin_counts[bname] = bin_counts.get(bname, 0) + 1

    saved_tokens = max(0, total_tokens - optimized_tokens)
    waste_reduction_pct = round((saved_tokens / total_tokens) * 100.0, 2) if total_tokens > 0 else 0.0
    max_observed_drop = round(max(paired_eval_drops), 2) if paired_eval_drops else 0.0
    paired_eval_gate_passed = max_observed_drop <= max_quality_drop_pct
    estimated_savings_usd_micros = int(round((saved_tokens / 1_000_000.0) * token_cost_per_1m_usd * 1_000_000))

    return {
        "feature_id": FEATURE_ID,
        "pipeline_name": clean_pipeline,
        "no_raw_media_stored": True,
        "items_analyzed": len(media_items),
        "resolution_bins": bin_counts,
        "total_media_tokens": total_tokens,
        "optimized_media_tokens": optimized_tokens,
        "saved_media_tokens": saved_tokens,
        "waste_reduction_pct": waste_reduction_pct,
        "meets_40pct_waste_target": waste_reduction_pct >= 40.0,
        "max_observed_quality_drop_pct": max_observed_drop,
        "max_quality_drop_pct": max_quality_drop_pct,
        "paired_eval_gate_passed": paired_eval_gate_passed,
        "r38_downscale_recommendation": (
            f"Approve R38 downscale to <= {target_max_dim}px / VAD audio trim"
            if paired_eval_gate_passed and saved_tokens > 0
            else "Hold downscale: paired eval quality drop exceeds budget"
        ),
        "estimated_savings_usd_micros": estimated_savings_usd_micros,
        "cost_usd_micros": estimated_savings_usd_micros,
        "risk_score": round(min(1.0, max_observed_drop / max(max_quality_drop_pct, 0.1)), 4),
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


class MultimodalTokenEfficiencyView(APIView):
    """DRF endpoint for R07-F64 Multimodal Vision/Audio Token Efficiency."""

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

        repo = Batch1Repository(OpenNotionF64MultimodalTokenEfficiency)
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
            raw_items = payload.get("media_items")
            items_arg: list[dict[str, Any]] = list(raw_items) if isinstance(raw_items, list) else []
            result = analyze_multimodal_efficiency(
                pipeline_name=str(payload.get("pipeline_name") or ""),
                media_items=items_arg,
                target_max_dim=int(payload.get("target_max_dim", 1024)),
                max_quality_drop_pct=float(payload.get("max_quality_drop_pct", 2.0)),
                token_cost_per_1m_usd=float(payload.get("token_cost_per_1m_usd", 2.5)),
            )
            checksum = sha256_hex(json.dumps(result, sort_keys=True, separators=(",", ":")))
        except (TypeError, ValueError) as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 3)
        repo = Batch1Repository(OpenNotionF64MultimodalTokenEfficiency)
        rec = repo.create_record(
            tenant_id=auth.tenant_id,
            idempotency_key=idem_key or "",
            status="approved" if result["paired_eval_gate_passed"] else "held_quality_gate",
            payload_json=result,
            audit_checksum=checksum,
            latency_ms=latency_ms,
            extra_fields={
                "actor_id": auth.actor_id,
                "domain_ref": result["pipeline_name"][:128],
                "risk_score": result["risk_score"],
                "cost_usd_micros": result["estimated_savings_usd_micros"],
            },
        )
        append_usage_ledger(
            tenant_id=auth.tenant_id,
            feature_id=FEATURE_ID,
            actor_id=auth.actor_id,
            resource_id=rec["id"],
            units_consumed=max(1, len(items_arg)),
            cost_usd_micros=90,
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
        repo = Batch1Repository(OpenNotionF64MultimodalTokenEfficiency)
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
        repo = Batch1Repository(OpenNotionF64MultimodalTokenEfficiency)
        if not repo.soft_delete(auth.tenant_id, target_id):
            return no_store_response({"error": "not_found"}, status=404)
        return no_store_response({"deleted": True, "id": target_id, "ledger_refunded": False}, status=200)
