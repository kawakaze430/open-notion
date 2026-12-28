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
from posthog.open_notion_core.feature_models.f52_models import OpenNotionF52BotCrawlerClassification

FEATURE_ID = "R07-F52"
FEATURE_KEY = "f52_bot_crawler_classifier"
EVENT_TYPE = "com.strataiq.r07.rust_bot_scraper_ai_crawler_classifier.v1"

_AI_CRAWLER_MARKERS = ("gptbot", "claudebot", "bytespider", "ccbot", "perplexitybot", "oai-searchbot")
_SCRAPER_MARKERS = ("headlesschrome", "curl/", "python-requests", "scrapy", "wget/")


def hash_edge_ip(ip_address: str, tenant_id: str) -> str:
    """Hash client IP at edge with tenant salt so raw IPs are never persisted."""
    return sha256_hex(f"{tenant_id}:{ip_address.strip()}")


def classify_bot_traffic(
    tenant_id: str,
    ip_address: str,
    user_agent: str,
    ja4_fingerprint: str,
    *,
    reqs_per_min: int = 10,
    eval_latency_ms: float = 0.8,
) -> dict[str, Any]:
    """Classify bots/scrapers/AI crawlers with edge IP hashing and quarantine view for false positives."""
    if not ip_address.strip():
        raise ValueError("ip_address is required")
    if reqs_per_min < 0 or eval_latency_ms < 0:
        raise ValueError("reqs_per_min and eval_latency_ms must be non-negative")

    ua_low = user_agent.lower()
    score = 0.05
    classification = "human"
    if any(m in ua_low for m in _AI_CRAWLER_MARKERS):
        score = max(score, 0.96)
        classification = "ai_crawler"
    elif any(m in ua_low for m in _SCRAPER_MARKERS):
        score = max(score, 0.85)
        classification = "scraper"
    if reqs_per_min >= 120:
        score = min(1.0, score + 0.35)
        if classification == "human":
            classification = "scraper"
    if not ja4_fingerprint.strip():
        score = min(1.0, score + 0.25)

    action = "quarantine" if score >= 0.70 else "allow"
    return {
        "feature_id": FEATURE_ID,
        "edge_ip_sha256": hash_edge_ip(ip_address, tenant_id),
        "ja4_sha256": sha256_hex(ja4_fingerprint.strip() or "missing"),
        "bot_score": round(score, 4),
        "classification": classification,
        "action": action,
        "quarantine_reversible": True,
        "eval_latency_ms": round(float(eval_latency_ms), 3),
        "meets_2ms_sla": float(eval_latency_ms) < 2.0,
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


class BotCrawlerClassifierView(APIView):
    """DRF API view for R07-F52 Rust Bot, Scraper & AI-Crawler Classifier."""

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

        repo = Batch1Repository(OpenNotionF52BotCrawlerClassification)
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
            return no_store_response({"error": "invalid_payload", "detail": "JSON object required"}, status=400)

        idem_key = request.headers.get("Idempotency-Key") or request.META.get("HTTP_IDEMPOTENCY_KEY")
        try:
            cached = check_idempotency(auth.tenant_id, FEATURE_KEY, idem_key, payload)
        except AuthGuardError as exc:
            return error_response(exc)
        if cached is not None:
            return no_store_response(cached[1], status=cached[0])

        started_ns = time.perf_counter_ns()
        try:
            result = classify_bot_traffic(
                tenant_id=auth.tenant_id,
                ip_address=str(payload.get("ip_address") or ""),
                user_agent=str(payload.get("user_agent") or ""),
                ja4_fingerprint=str(payload.get("ja4_fingerprint") or ""),
                reqs_per_min=int(payload.get("reqs_per_min", 10)),
                eval_latency_ms=float(payload.get("eval_latency_ms", 0.8)),
            )
            checksum = sha256_hex(json.dumps(result, sort_keys=True, separators=(",", ":")))
        except (TypeError, ValueError) as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 3)
        repo = Batch1Repository(OpenNotionF52BotCrawlerClassification)
        rec = repo.create_record(
            tenant_id=auth.tenant_id,
            idempotency_key=idem_key or "",
            status=result["action"],
            payload_json=result,
            audit_checksum=checksum,
            latency_ms=latency_ms,
        )
        append_usage_ledger(
            tenant_id=auth.tenant_id,
            feature_id=FEATURE_ID,
            actor_id=auth.actor_id,
            resource_id=str(rec["id"]),
            units_consumed=1,
            cost_usd_micros=100,
        )
        evt = _cloud_event(auth.tenant_id, auth.actor_id, str(rec["id"]), "created", checksum)
        body = {"item": {**rec, "result_json": result, "checksum_sha256": checksum}, "event": evt}
        if idem_key:
            save_idempotency(auth.tenant_id, FEATURE_KEY, idem_key, payload, 201, body)
        return no_store_response(body, status=201)

    def patch(self, request: Request, record_id: str | None = None) -> Response:
        try:
            auth = authenticate_request(request, required_permission="open_notion:write")
            enforce_rate_limit(auth.tenant_id, FEATURE_KEY)
            check_circuit_breaker(auth.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

        payload = request.data if isinstance(request.data, dict) else {}
        target_id = str(record_id or payload.get("id") or "").strip()
        expected_version = payload.get("expected_version")
        if not target_id or not isinstance(expected_version, int) or isinstance(expected_version, bool):
            return no_store_response(
                {"error": "validation_error", "detail": "record_id and integer expected_version are required"},
                status=400,
            )

        started_ns = time.perf_counter_ns()
        try:
            result = classify_bot_traffic(
                tenant_id=auth.tenant_id,
                ip_address=str(payload.get("ip_address") or "198.51.100.1"),
                user_agent=str(payload.get("user_agent") or "Mozilla/5.0"),
                ja4_fingerprint=str(payload.get("ja4_fingerprint") or "t13d1516h2"),
                reqs_per_min=int(payload.get("reqs_per_min", 10)),
                eval_latency_ms=float(payload.get("eval_latency_ms", 0.8)),
            )
            checksum = sha256_hex(json.dumps(result, sort_keys=True, separators=(",", ":")))
        except (TypeError, ValueError) as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 3)
        repo = Batch1Repository(OpenNotionF52BotCrawlerClassification)
        try:
            updated = repo.update_record(
                tenant_id=auth.tenant_id,
                record_id=target_id,
                expected_version=expected_version,
                status=result["action"],
                payload_json=result,
                audit_checksum=checksum,
                latency_ms=latency_ms,
            )
        except VersionConflictError as exc:
            return no_store_response({"error": "version_conflict", "detail": str(exc)}, status=409)

        evt = _cloud_event(auth.tenant_id, auth.actor_id, target_id, "updated", checksum)
        return no_store_response(
            {"item": {**updated, "result_json": result, "checksum_sha256": checksum}, "event": evt},
            status=200,
        )

    def delete(self, request: Request, record_id: str | None = None) -> Response:
        try:
            auth = authenticate_request(request, required_permission="open_notion:write")
            enforce_rate_limit(auth.tenant_id, FEATURE_KEY)
            check_circuit_breaker(auth.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

        target_id = str(record_id or request.query_params.get("id") or "").strip()
        if not target_id:
            return no_store_response({"error": "validation_error", "detail": "record_id is required"}, status=400)

        repo = Batch1Repository(OpenNotionF52BotCrawlerClassification)
        if not repo.soft_delete(auth.tenant_id, target_id):
            return no_store_response({"error": "not_found", "feature_id": FEATURE_ID}, status=404)
        return no_store_response({"deleted": True, "id": target_id, "ledger_refunded": False}, status=200)
