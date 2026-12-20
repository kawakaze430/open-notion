"""Feature R07-F15 — Automated Contract, Load & Regression CI Suite.

4-Layer Production Implementation:
- Layer 1: Live Django ORM persistence via Batch1Repository(OpenNotionF15CiQualitySnapshotState).
- Layer 2: OpenAPI/Pact contract drift detector (breaking removals/type changes), zero-skip
  test-report gate, latency SLO evaluator, SHA-256 snapshot checksum, CloudEvents 1.0, SSE,
  and deterministic circuit-breaker fallback.
- Layer 3: Centralized fail-closed auth_guard, per-tenant rate limiter, Idempotency-Key
  deduplication, optimistic locking (409), immutable usage ledger, Cache-Control: no-store.
"""

from __future__ import annotations

import json
import time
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
)
from posthog.open_notion_core.batch1_repository import Batch1Repository, VersionConflictError
from posthog.open_notion_core.feature_models.f15_models import OpenNotionF15CiQualitySnapshotState

EVENT_TYPE = "com.strataiq.r07.automated_contract_load_regression_ci_suite.v1"


def evaluate_ci_quality_snapshot(
    *,
    tenant_id: str,
    commit_sha: str,
    baseline_schema: dict[str, str],
    candidate_schema: dict[str, str],
    passed_tests: int,
    failed_tests: int,
    skipped_tests: int,
    p95_latency_ms: float,
    slo_p95_ms: float = 120.0,
    fallback_used: bool = False,
) -> tuple[dict[str, Any], str]:
    """Fail-closed contract drift + zero-skip test + latency SLO gate."""
    breaking_changes: list[str] = []
    for field, expected_type in sorted(baseline_schema.items()):
        if field not in candidate_schema:
            breaking_changes.append(f"removed:{field}")
        elif candidate_schema[field] != expected_type:
            breaking_changes.append(f"type_changed:{field}:{expected_type}->{candidate_schema[field]}")

    gate_failures: list[str] = []
    if breaking_changes:
        gate_failures.append("contract_drift_detected")
    if failed_tests > 0 or skipped_tests > 0 or passed_tests < 1:
        gate_failures.append("test_suite_not_clean")
    if p95_latency_ms > slo_p95_ms:
        gate_failures.append("slo_p95_exceeded")

    verdict = "passed" if not gate_failures else "failed"
    core: dict[str, Any] = {
        "feature_id": "R07-F15",
        "commit_sha": commit_sha,
        "verdict": verdict,
        "breaking_changes": breaking_changes,
        "gate_failures": gate_failures,
        "passed_tests": passed_tests,
        "failed_tests": failed_tests,
        "skipped_tests": skipped_tests,
        "p95_latency_ms": p95_latency_ms,
        "slo_p95_ms": slo_p95_ms,
        "fallback_used": fallback_used,
    }
    canonical = json.dumps(core, sort_keys=True, separators=(",", ":"))
    checksum = sha256_hex(f"{tenant_id}|R07-F15|{canonical}")
    core["cloudevent"] = {
        "specversion": "1.0",
        "type": EVENT_TYPE,
        "source": f"/open-notion/{tenant_id}/r07-f15",
        "subject": commit_sha,
        "datacontenttype": "application/json",
        "data": {
            "verdict": verdict,
            "breaking_change_count": len(breaking_changes),
            "audit_checksum": checksum,
        },
    }
    return core, checksum


def build_sse_stream(record: dict[str, Any]) -> str:
    progress = json.dumps({"record_id": record["id"], "status": "evaluating_ci_gate", "version": record["version"]})
    done = json.dumps(
        {
            "record_id": record["id"],
            "status": record["status"],
            "audit_checksum": record["audit_checksum"],
            "latency_ms": record["latency_ms"],
        }
    )
    return f"event: progress\ndata: {progress}\n\nevent: completed\ndata: {done}\n\n"


class AutomatedContractLoadRegressionCiSuiteView(APIView):
    """Dedicated validated DRF CRUD + SSE API for R07-F15."""

    authentication_classes: list[Any] = []
    permission_classes: list[Any] = []

    def _repo(self) -> Batch1Repository[OpenNotionF15CiQualitySnapshotState]:
        return Batch1Repository(OpenNotionF15CiQualitySnapshotState)

    def get(self, request: Request, record_id: str | None = None) -> Response | HttpResponse:
        try:
            principal = authenticate_request(request, required_permission="r07:read")
        except AuthGuardError as exc:
            return error_response(exc)

        repo = self._repo()
        if record_id is not None:
            record = repo.get_for_tenant(principal.tenant_id, record_id)
            if record is None:
                return no_store_response({"error": "not_found", "detail": "CI quality snapshot not found."}, status=404)
            if request.query_params.get("stream") == "1":
                resp = HttpResponse(build_sse_stream(record), content_type="text/event-stream", status=200)
                resp["Cache-Control"] = "no-store"
                return resp
            return no_store_response({"feature_id": "R07-F15", "record": record}, status=200)

        items = repo.list_for_tenant(principal.tenant_id)
        if request.query_params.get("stream") == "1":
            body = "".join(build_sse_stream(item) for item in items[:5]) or "event: empty\ndata: {}\n\n"
            resp = HttpResponse(body, content_type="text/event-stream", status=200)
            resp["Cache-Control"] = "no-store"
            return resp
        return no_store_response({"feature_id": "R07-F15", "count": len(items), "results": items}, status=200)

    def post(self, request: Request, record_id: str | None = None) -> Response:
        started = time.perf_counter()
        try:
            principal = authenticate_request(request, required_permission="r07:write")
            enforce_rate_limit(principal.tenant_id, "r07-f15")
            body = request.data if isinstance(request.data, dict) else {}
            idem_key = request.headers.get("Idempotency-Key")
            cached = check_idempotency(principal.tenant_id, "r07-f15:create", idem_key, body)
            if cached is not None:
                return no_store_response(cached[1], status=cached[0])
        except AuthGuardError as exc:
            return error_response(exc)

        commit_sha = str(body.get("commit_sha") or "").strip()
        raw_base = body.get("baseline_schema")
        raw_cand = body.get("candidate_schema")
        passed_tests = body.get("passed_tests")
        failed_tests = body.get("failed_tests", 0)
        skipped_tests = body.get("skipped_tests", 0)
        p95_latency_ms = body.get("p95_latency_ms")
        if (
            not commit_sha
            or not isinstance(raw_base, dict)
            or not isinstance(raw_cand, dict)
            or not isinstance(passed_tests, int)
            or not isinstance(failed_tests, int)
            or not isinstance(skipped_tests, int)
            or not isinstance(p95_latency_ms, (int, float))
        ):
            return no_store_response(
                {
                    "error": "validation_error",
                    "detail": "commit_sha, baseline_schema, candidate_schema, test counts, and p95_latency_ms are required.",
                },
                status=400,
            )

        baseline_schema = {str(k): str(v) for k, v in raw_base.items()}
        candidate_schema = {str(k): str(v) for k, v in raw_cand.items()}

        fallback_used = False
        try:
            check_circuit_breaker(principal.tenant_id, "r07-f15-ci-suite")
        except AuthGuardError:
            fallback_used = True

        payload_json, checksum = evaluate_ci_quality_snapshot(
            tenant_id=principal.tenant_id,
            commit_sha=commit_sha,
            baseline_schema=baseline_schema,
            candidate_schema=candidate_schema,
            passed_tests=passed_tests,
            failed_tests=failed_tests,
            skipped_tests=skipped_tests,
            p95_latency_ms=float(p95_latency_ms),
            slo_p95_ms=float(body.get("slo_p95_ms", 120.0)),
            fallback_used=fallback_used,
        )
        latency_ms = (time.perf_counter() - started) * 1000.0
        status_val = "degraded_fallback" if fallback_used else payload_json["verdict"]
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
            feature_id="R07-F15",
            actor_id=principal.actor_id,
            resource_id=record["id"],
            units_consumed=max(1, passed_tests + failed_tests),
            cost_usd_micros=100,
        )
        response_payload = {"feature_id": "R07-F15", "record": record}
        save_idempotency(principal.tenant_id, "r07-f15:create", idem_key, body, 201, response_payload)
        return no_store_response(response_payload, status=201)

    def patch(self, request: Request, record_id: str | None = None) -> Response:
        started = time.perf_counter()
        try:
            principal = authenticate_request(request, required_permission="r07:write")
        except AuthGuardError as exc:
            return error_response(exc)

        if not record_id:
            return no_store_response({"error": "validation_error", "detail": "record_id is required."}, status=400)
        body = request.data if isinstance(request.data, dict) else {}
        expected_version = body.get("expected_version")
        if not isinstance(expected_version, int) or expected_version < 1:
            return no_store_response(
                {"error": "validation_error", "detail": "expected_version (positive int) is required."},
                status=400,
            )
        existing = self._repo().get_for_tenant(principal.tenant_id, record_id)
        if existing is None:
            return no_store_response({"error": "not_found", "detail": "CI quality snapshot not found."}, status=404)

        new_status = str(body.get("status") or existing["status"]).strip()
        new_payload = dict(existing["payload_json"])
        if isinstance(body.get("release_note"), str):
            new_payload["release_note"] = body["release_note"].strip()
        new_checksum = sha256_hex(
            f"{principal.tenant_id}|R07-F15|{json.dumps(new_payload, sort_keys=True, separators=(',', ':'))}"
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
            return no_store_response({"error": "not_found", "detail": "CI quality snapshot not found."}, status=404)
        return no_store_response({"feature_id": "R07-F15", "record": updated}, status=200)

    def delete(self, request: Request, record_id: str | None = None) -> Response:
        try:
            principal = authenticate_request(request, required_permission="r07:write")
        except AuthGuardError as exc:
            return error_response(exc)

        if not record_id:
            return no_store_response({"error": "validation_error", "detail": "record_id is required."}, status=400)
        deleted = self._repo().soft_delete(principal.tenant_id, record_id)
        if not deleted:
            return no_store_response({"error": "not_found", "detail": "CI quality snapshot not found."}, status=404)
        return no_store_response(
            {"feature_id": "R07-F15", "deleted": True, "record_id": record_id, "ledger_refunded": False},
            status=200,
        )
