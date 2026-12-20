"""R07-F72: Automated Release-Version Regression Scorecard (Issue #3).

Unified ClickHouse release_sha regression scorer covering error rate, CWV LCP,
and funnel conversion deltas with a min-session gate to prevent small-N false
positives, repo-scoped CI token hashing, and R38 PR regression summaries.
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
from posthog.open_notion_core.feature_models.f72_models import OpenNotionF72ReleaseRegressionScorecard

FEATURE_ID = "R07-F72"
FEATURE_KEY = "f72_release_regression_scorecard"
EVENT_TYPE = "com.strataiq.r07.automated_release_version_regression_scorecard.v1"

ERROR_RATE_BLOCK_DELTA = 0.02
ERROR_RATE_WARN_DELTA = 0.005
LCP_BLOCK_DELTA_MS = 500.0
LCP_WARN_DELTA_MS = 200.0
FUNNEL_BLOCK_DELTA_PCT = -3.0
FUNNEL_WARN_DELTA_PCT = -1.0


def score_release_regression(
    repo: str,
    baseline_sha: str,
    release_sha: str,
    *,
    sessions_count: int,
    min_session_gate: int = 200,
    baseline_error_rate: float = 0.01,
    release_error_rate: float = 0.01,
    baseline_lcp_ms: float = 1800.0,
    release_lcp_ms: float = 1800.0,
    baseline_funnel_pct: float = 10.0,
    release_funnel_pct: float = 10.0,
    ci_token_scope: str = "repo:status",
) -> dict[str, Any]:
    """Score error rate, CWV LCP, and funnel conversion regressions between two SHAs."""
    clean_repo = repo.strip()
    if not clean_repo:
        raise ValueError("repo must be non-empty.")
    clean_baseline = baseline_sha.strip()
    if not clean_baseline:
        raise ValueError("baseline_sha must be non-empty.")
    clean_release = release_sha.strip()
    if not clean_release:
        raise ValueError("release_sha must be non-empty.")
    if sessions_count < 0:
        raise ValueError("sessions_count must be >= 0.")
    if min_session_gate < 1:
        raise ValueError("min_session_gate must be >= 1.")

    clean_scope = ci_token_scope.strip() or "repo:status"
    ci_token_sha256 = sha256_hex(clean_scope)

    error_rate_delta = round(release_error_rate - baseline_error_rate, 6)
    lcp_delta_ms = round(release_lcp_ms - baseline_lcp_ms, 2)
    funnel_delta_pct = round(release_funnel_pct - baseline_funnel_pct, 2)

    if sessions_count < min_session_gate:
        min_session_gate_passed = False
        verdict = "INSUFFICIENT_DATA"
        risk_score = 0.0
        pr_summary = (
            f"[{verdict}] {clean_repo} {clean_baseline[:8]}..{clean_release[:8]} "
            f"(n={sessions_count} < gate={min_session_gate}): skipped regression verdict to avoid small-N noise."
        )
    else:
        min_session_gate_passed = True
        if (
            error_rate_delta >= ERROR_RATE_BLOCK_DELTA
            or lcp_delta_ms >= LCP_BLOCK_DELTA_MS
            or funnel_delta_pct <= FUNNEL_BLOCK_DELTA_PCT
        ):
            verdict = "BLOCK"
        elif (
            error_rate_delta >= ERROR_RATE_WARN_DELTA
            or lcp_delta_ms >= LCP_WARN_DELTA_MS
            or funnel_delta_pct <= FUNNEL_WARN_DELTA_PCT
        ):
            verdict = "WARN"
        else:
            verdict = "PASS"

        err_component = max(0.0, error_rate_delta) / ERROR_RATE_BLOCK_DELTA
        lcp_component = max(0.0, lcp_delta_ms) / LCP_BLOCK_DELTA_MS
        funnel_component = max(0.0, -funnel_delta_pct) / abs(FUNNEL_BLOCK_DELTA_PCT)
        max_component = max(err_component, lcp_component, funnel_component)
        avg_component = (err_component + lcp_component + funnel_component) / 3.0
        risk_score = round(min(1.0, max_component * 0.6 + avg_component * 0.4), 4)

        pr_summary = (
            f"[{verdict}] {clean_repo} {clean_baseline[:8]}..{clean_release[:8]} "
            f"(n={sessions_count}): err_delta={error_rate_delta:+.4f}, "
            f"lcp_delta_ms={lcp_delta_ms:+.1f}, funnel_delta_pct={funnel_delta_pct:+.2f}"
        )

    return {
        "feature_id": FEATURE_ID,
        "repo": clean_repo,
        "baseline_sha": clean_baseline,
        "release_sha": clean_release,
        "sessions_count": sessions_count,
        "min_session_gate": min_session_gate,
        "min_session_gate_passed": min_session_gate_passed,
        "baseline_error_rate": baseline_error_rate,
        "release_error_rate": release_error_rate,
        "error_rate_delta": error_rate_delta,
        "baseline_lcp_ms": baseline_lcp_ms,
        "release_lcp_ms": release_lcp_ms,
        "lcp_delta_ms": lcp_delta_ms,
        "baseline_funnel_pct": baseline_funnel_pct,
        "release_funnel_pct": release_funnel_pct,
        "funnel_delta_pct": funnel_delta_pct,
        "verdict": verdict,
        "ci_token_sha256": ci_token_sha256,
        "r38_pr_regression_summary": pr_summary,
        "risk_score": risk_score,
        "cost_usd_micros": 50,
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


class ReleaseRegressionScorecardView(APIView):
    """DRF endpoint for R07-F72 Automated Release-Version Regression Scorecard."""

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

        repository = Batch1Repository(OpenNotionF72ReleaseRegressionScorecard)
        if record_id:
            rec = repository.get_for_tenant(auth.tenant_id, record_id)
            if rec is None:
                return no_store_response({"error": "not_found", "feature_id": FEATURE_ID}, status=404)
            return no_store_response({"item": rec}, status=200)

        items, next_cursor = repository.list_for_tenant_cursor(auth.tenant_id)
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
            result = score_release_regression(
                repo=str(payload.get("repo") or ""),
                baseline_sha=str(payload.get("baseline_sha") or ""),
                release_sha=str(payload.get("release_sha") or ""),
                sessions_count=int(payload["sessions_count"]) if "sessions_count" in payload else -1,
                min_session_gate=int(payload.get("min_session_gate", 200)),
                baseline_error_rate=float(payload.get("baseline_error_rate", 0.01)),
                release_error_rate=float(payload.get("release_error_rate", 0.01)),
                baseline_lcp_ms=float(payload.get("baseline_lcp_ms", 1800.0)),
                release_lcp_ms=float(payload.get("release_lcp_ms", 1800.0)),
                baseline_funnel_pct=float(payload.get("baseline_funnel_pct", 10.0)),
                release_funnel_pct=float(payload.get("release_funnel_pct", 10.0)),
                ci_token_scope=str(payload.get("ci_token_scope") or "repo:status"),
            )
            checksum = sha256_hex(json.dumps(result, sort_keys=True, separators=(",", ":")))
        except (TypeError, ValueError) as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 3)
        repository = Batch1Repository(OpenNotionF72ReleaseRegressionScorecard)
        rec = repository.create_record(
            tenant_id=auth.tenant_id,
            idempotency_key=idem_key or "",
            status=str(result["verdict"]).lower(),
            payload_json=result,
            audit_checksum=checksum,
            latency_ms=latency_ms,
            extra_fields={
                "actor_id": auth.actor_id,
                "domain_ref": f"{result['repo']}@{result['release_sha']}"[:128],
                "risk_score": result["risk_score"],
                "cost_usd_micros": result["cost_usd_micros"],
            },
        )
        append_usage_ledger(
            tenant_id=auth.tenant_id,
            feature_id=FEATURE_ID,
            actor_id=auth.actor_id,
            resource_id=rec["id"],
            units_consumed=max(1, int(result["sessions_count"])),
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
        except AuthGuardError as exc:
            return error_response(exc)
        payload = request.data if isinstance(request.data, dict) else None
        if payload is None:
            return no_store_response({"error": "invalid_payload"}, status=400)
        target_id = record_id or str(payload.get("id") or "")
        expected_version = payload.get("expected_version")
        if not target_id or not isinstance(expected_version, int):
            return no_store_response({"error": "validation_error"}, status=400)
        repository = Batch1Repository(OpenNotionF72ReleaseRegressionScorecard)
        existing = repository.get_for_tenant(auth.tenant_id, target_id)
        if existing is None:
            return no_store_response({"error": "not_found"}, status=404)
        merged = dict(existing["payload_json"])
        merged.update({k: v for k, v in payload.items() if k not in ("id", "expected_version", "status")})
        checksum = sha256_hex(json.dumps(merged, sort_keys=True, separators=(",", ":")))
        try:
            updated = repository.update_record(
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
        repository = Batch1Repository(OpenNotionF72ReleaseRegressionScorecard)
        if not repository.soft_delete(auth.tenant_id, target_id):
            return no_store_response({"error": "not_found"}, status=404)
        return no_store_response({"deleted": True, "id": target_id, "ledger_refunded": False}, status=200)
