from __future__ import annotations

import re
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
from posthog.open_notion_core.feature_models.f42_models import OpenNotionF42RagCitationEval

FEATURE_ID = "R07-F42"
FEATURE_KEY = "f42_rag_citation_faithfulness"
EVENT_TYPE = "com.strataiq.r07.rag_citation_faithfulness_live_telemetry.v1"

_TOKEN_RE = re.compile(r"[a-z0-9]+")
_STOPWORDS: frozenset[str] = frozenset(
    {
        "a",
        "an",
        "and",
        "are",
        "as",
        "at",
        "be",
        "but",
        "by",
        "for",
        "from",
        "had",
        "has",
        "have",
        "in",
        "into",
        "is",
        "it",
        "its",
        "of",
        "on",
        "or",
        "that",
        "the",
        "their",
        "there",
        "these",
        "this",
        "to",
        "was",
        "were",
        "will",
        "with",
    }
)


def _normalize_tokens(text: str) -> set[str]:
    return {tok for tok in _TOKEN_RE.findall(text.lower()) if tok not in _STOPWORDS}


def hash_doc_chunks(chunks: list[str]) -> list[str]:
    """Return SHA-256 hex digests of raw document chunks without retaining raw text."""
    return [sha256_hex(chunk) for chunk in chunks]


def should_stratified_sample(trace_id: str, rate: float = 0.05) -> bool:
    """Deterministic SHA-256 hash-bucket sampling decision."""
    return int(sha256_hex(trace_id)[:8], 16) / 0xFFFFFFFF < rate


def evaluate_rag_faithfulness(
    trace_id: str,
    answer_claims: list[str],
    doc_chunks: list[str],
    cited_indices: list[int],
    *,
    baseline_score: float = 0.90,
) -> dict[str, Any]:
    """Evaluate RAG citation faithfulness without persisting raw document chunks."""
    chunk_hashes = hash_doc_chunks(doc_chunks)
    chunk_count = len(doc_chunks)

    valid_indices = [
        idx for idx in cited_indices if isinstance(idx, int) and not isinstance(idx, bool) and 0 <= idx < chunk_count
    ]
    citation_recall = round(len(valid_indices) / len(cited_indices), 6) if cited_indices else 0.0

    cited_tokens: set[str] = set()
    for idx in set(valid_indices):
        cited_tokens.update(_normalize_tokens(doc_chunks[idx]))

    supported_claim_count = 0
    for claim in answer_claims:
        claim_tokens = _normalize_tokens(claim)
        if claim_tokens and bool(claim_tokens & cited_tokens):
            supported_claim_count += 1

    faithfulness_score = round(supported_claim_count / len(answer_claims), 6) if answer_claims else 0.0
    drift_detected = faithfulness_score < baseline_score
    judge_sampled = should_stratified_sample(trace_id, 0.05)

    return {
        "trace_id": trace_id,
        "faithfulness_score": faithfulness_score,
        "citation_recall": citation_recall,
        "drift_detected": drift_detected,
        "judge_sampled": judge_sampled,
        "baseline_score": baseline_score,
        "claim_count": len(answer_claims),
        "supported_claim_count": supported_claim_count,
        "doc_chunk_count": chunk_count,
        "valid_citation_count": len(valid_indices),
        "chunk_hashes": chunk_hashes,
    }


def _canonical_checksum(payload: dict[str, Any]) -> str:
    return sha256_hex(json.dumps(payload, sort_keys=True, separators=(",", ":")))


def _is_str_list(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def _is_int_list(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(item, int) and not isinstance(item, bool) for item in value)


def _validate_eval_payload(
    payload: dict[str, Any],
) -> tuple[str, list[str], list[str], list[int], float]:
    trace_id = payload.get("trace_id")
    if not isinstance(trace_id, str) or not trace_id.strip():
        raise ValueError("trace_id must be a non-empty string")

    answer_claims = payload.get("answer_claims")
    if not _is_str_list(answer_claims):
        raise ValueError("answer_claims must be a list[str]")

    doc_chunks = payload.get("doc_chunks")
    if not _is_str_list(doc_chunks):
        raise ValueError("doc_chunks must be a list[str]")

    cited_indices = payload.get("cited_indices")
    if not _is_int_list(cited_indices):
        raise ValueError("cited_indices must be a list[int]")

    baseline_raw = payload.get("baseline_score", 0.90)
    if isinstance(baseline_raw, bool) or not isinstance(baseline_raw, (int, float)):
        raise ValueError("baseline_score must be a float between 0.0 and 1.0")
    baseline_score = float(baseline_raw)
    if not (0.0 <= baseline_score <= 1.0):
        raise ValueError("baseline_score must be between 0.0 and 1.0")

    assert isinstance(answer_claims, list) and isinstance(doc_chunks, list) and isinstance(cited_indices, list)
    return (
        trace_id,
        [str(x) for x in answer_claims],
        [str(x) for x in doc_chunks],
        [int(x) for x in cited_indices],
        baseline_score,
    )


def _build_cloudevent(
    *,
    tenant_id: str,
    record_id: str,
    checksum: str,
    result: dict[str, Any],
) -> dict[str, Any]:
    return {
        "specversion": "1.0",
        "id": str(uuid.uuid4()),
        "source": f"/strataiq/tenants/{tenant_id}/{FEATURE_KEY}",
        "type": EVENT_TYPE,
        "subject": f"{FEATURE_ID}:{record_id}",
        "time": datetime.now(UTC).isoformat(),
        "datacontenttype": "application/json",
        "data": {
            "feature_id": FEATURE_ID,
            "tenant_id": tenant_id,
            "record_id": record_id,
            "checksum_sha256": checksum,
            "trace_id": result["trace_id"],
            "faithfulness_score": result["faithfulness_score"],
            "citation_recall": result["citation_recall"],
            "drift_detected": result["drift_detected"],
            "judge_sampled": result["judge_sampled"],
        },
    }


class RagCitationFaithfulnessView(APIView):
    authentication_classes: list[Any] = []
    permission_classes: list[Any] = []

    def _guard(self, request: Request) -> Any:
        auth = authenticate_request(
            request,
            required_permission=(
                "open_notion:read" if request.method in ("GET", "HEAD", "OPTIONS") else "open_notion:write"
            ),
        )
        enforce_rate_limit(auth.tenant_id, FEATURE_KEY)
        check_circuit_breaker(auth.tenant_id, FEATURE_KEY)
        return auth

    def get(self, request: Request, record_id: str | None = None) -> Response | HttpResponse:
        try:
            auth = self._guard(request)
        except AuthGuardError as exc:
            return error_response(exc)

        repo = Batch1Repository(OpenNotionF42RagCitationEval)
        if record_id:
            rec = repo.get_for_tenant(auth.tenant_id, record_id)
            if rec is None:
                return no_store_response({"error": "not_found", "id": record_id}, status=404)
            return no_store_response({"item": rec}, status=200)

        items, next_cursor = repo.list_for_tenant_cursor(auth.tenant_id)
        if request.query_params.get("stream") == "true" or "text/event-stream" in request.headers.get("Accept", ""):
            return sse_event_response(
                FEATURE_KEY, {"feature_id": FEATURE_ID, "items": items, "next_cursor": next_cursor}
            )
        return no_store_response({"items": items, "next_cursor": next_cursor}, status=200)

    def post(self, request: Request) -> Response:
        try:
            auth = self._guard(request)
        except AuthGuardError as exc:
            return error_response(exc)

        payload: dict[str, Any] = request.data if isinstance(request.data, dict) else {}
        idem_key = request.headers.get("Idempotency-Key") or ""

        try:
            cached = check_idempotency(auth.tenant_id, FEATURE_KEY, idem_key, payload)
        except AuthGuardError as exc:
            return error_response(exc)
        if cached is not None:
            return no_store_response(cached[1], status=cached[0])

        try:
            trace_id, answer_claims, doc_chunks, cited_indices, baseline_score = _validate_eval_payload(payload)
        except ValueError as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        start_ns = time.perf_counter_ns()
        result = evaluate_rag_faithfulness(
            trace_id,
            answer_claims,
            doc_chunks,
            cited_indices,
            baseline_score=baseline_score,
        )
        checksum = _canonical_checksum(result)
        latency_ms = max(0, (time.perf_counter_ns() - start_ns) // 1_000_000)

        repo = Batch1Repository(OpenNotionF42RagCitationEval)
        rec = repo.create_record(
            tenant_id=auth.tenant_id,
            idempotency_key=idem_key or "",
            status="active",
            payload_json=result,
            audit_checksum=checksum,
            latency_ms=latency_ms,
        )

        record_id = str(rec.get("id", ""))
        append_usage_ledger(
            tenant_id=auth.tenant_id,
            feature_id=FEATURE_ID,
            actor_id=auth.actor_id,
            resource_id=record_id,
            units_consumed=1,
            cost_usd_micros=100,
        )
        evt = _build_cloudevent(
            tenant_id=auth.tenant_id,
            record_id=record_id,
            checksum=checksum,
            result=result,
        )
        response_body: dict[str, Any] = {
            "item": {**rec, "result_json": result, "checksum_sha256": checksum},
            "event": evt,
        }
        if idem_key:
            save_idempotency(auth.tenant_id, FEATURE_KEY, idem_key, payload, 201, response_body)

        return no_store_response(response_body, status=201)

    def patch(self, request: Request, record_id: str | None = None) -> Response:
        try:
            auth = self._guard(request)
        except AuthGuardError as exc:
            return error_response(exc)

        payload: dict[str, Any] = request.data if isinstance(request.data, dict) else {}
        target_id = record_id or (payload.get("id") if isinstance(payload.get("id"), str) else "")
        if not target_id:
            return no_store_response(
                {"error": "validation_error", "detail": "record_id is required"},
                status=400,
            )

        expected_version = payload.get("expected_version")
        if not isinstance(expected_version, int) or isinstance(expected_version, bool):
            return no_store_response(
                {"error": "validation_error", "detail": "expected_version must be an int"},
                status=400,
            )

        try:
            trace_id, answer_claims, doc_chunks, cited_indices, baseline_score = _validate_eval_payload(payload)
        except ValueError as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        start_ns = time.perf_counter_ns()
        result = evaluate_rag_faithfulness(
            trace_id,
            answer_claims,
            doc_chunks,
            cited_indices,
            baseline_score=baseline_score,
        )
        checksum = _canonical_checksum(result)
        latency_ms = max(0, (time.perf_counter_ns() - start_ns) // 1_000_000)

        repo = Batch1Repository(OpenNotionF42RagCitationEval)
        try:
            rec = repo.update_record(
                tenant_id=auth.tenant_id,
                record_id=target_id,
                expected_version=expected_version,
                status="active",
                payload_json=result,
                audit_checksum=checksum,
                latency_ms=latency_ms,
            )
        except VersionConflictError as exc:
            return no_store_response(
                {"error": "version_conflict", "detail": str(exc)},
                status=409,
            )

        if rec is None:
            return no_store_response({"error": "not_found", "id": target_id}, status=404)

        append_usage_ledger(
            tenant_id=auth.tenant_id,
            feature_id=FEATURE_ID,
            actor_id=auth.actor_id,
            resource_id=target_id,
            units_consumed=1,
            cost_usd_micros=100,
        )
        evt = _build_cloudevent(
            tenant_id=auth.tenant_id,
            record_id=target_id,
            checksum=checksum,
            result=result,
        )
        return no_store_response(
            {
                "item": {**rec, "result_json": result, "checksum_sha256": checksum},
                "event": evt,
            },
            status=200,
        )

    def delete(self, request: Request, record_id: str | None = None) -> Response:
        try:
            auth = self._guard(request)
        except AuthGuardError as exc:
            return error_response(exc)

        payload: dict[str, Any] = request.data if isinstance(request.data, dict) else {}
        target_id = record_id or (payload.get("id") if isinstance(payload.get("id"), str) else "")
        if not target_id:
            return no_store_response(
                {"error": "validation_error", "detail": "record_id is required"},
                status=400,
            )

        repo = Batch1Repository(OpenNotionF42RagCitationEval)
        deleted = repo.soft_delete(auth.tenant_id, target_id)
        if not deleted:
            return no_store_response({"error": "not_found", "id": target_id}, status=404)

        return no_store_response(
            {"deleted": True, "id": target_id, "ledger_refunded": False},
            status=200,
        )
