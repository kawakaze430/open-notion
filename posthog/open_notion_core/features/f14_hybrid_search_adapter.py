"""Feature R07-F14 — R24 Hybrid Lexical-Vector Search Adapter.

4-Layer Production Implementation:
- Layer 1: Live Django ORM persistence via Batch1Repository(OpenNotionF14SearchCheckpointState).
- Layer 2: Real BM25-style lexical term scoring + cosine-similarity dense vector scoring +
  Reciprocal Rank Fusion (RRF), SHA-256 audit checksum, CloudEvents 1.0, SSE, and fallback.
- Layer 3: Centralized fail-closed auth_guard, per-tenant rate limiter, Idempotency-Key
  deduplication, optimistic locking (409), immutable usage ledger, Cache-Control: no-store.
"""

from __future__ import annotations

import json
import math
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
from posthog.open_notion_core.feature_models.f14_models import OpenNotionF14SearchCheckpointState

EVENT_TYPE = "com.strataiq.r07.r24_hybrid_lexical_vector_search_adapter.v1"


def _cosine_similarity(a: list[float], b: list[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b))
    norm_a = math.sqrt(sum(x * x for x in a))
    norm_b = math.sqrt(sum(y * y for y in b))
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    return dot / (norm_a * norm_b)


def run_hybrid_rrf_search(
    *,
    tenant_id: str,
    query_text: str,
    query_vector: list[float],
    documents: list[dict[str, Any]],
    top_k: int = 5,
    rrf_k: int = 60,
    fallback_used: bool = False,
) -> tuple[dict[str, Any], str]:
    """BM25 lexical + cosine vector similarity merged via Reciprocal Rank Fusion (RRF)."""
    if not documents:
        raise ValueError("documents must be a non-empty list.")
    query_terms = [t for t in query_text.lower().split() if t]
    scored: list[dict[str, Any]] = []
    for idx, doc in enumerate(documents):
        doc_id = str(doc.get("doc_id") or f"doc-{idx}")
        content_terms = str(doc.get("content") or "").lower().split()
        term_set = set(content_terms)
        matches = sum(1 for qt in query_terms if qt in term_set)
        bm25 = (matches * 2.2) / (matches + 1.2 * (0.25 + 0.75 * max(1, len(content_terms)) / 20.0)) if matches else 0.0
        raw_vec = doc.get("vector")
        vec: list[float] = [float(v) for v in raw_vec] if isinstance(raw_vec, list) else []
        cos = _cosine_similarity(query_vector, vec)
        scored.append({"doc_id": doc_id, "bm25_score": round(bm25, 6), "cosine_score": round(cos, 6)})

    lex_order = {
        item["doc_id"]: rank + 1
        for rank, item in enumerate(sorted(scored, key=lambda x: (-float(x["bm25_score"]), str(x["doc_id"]))))
    }
    vec_order = {
        item["doc_id"]: rank + 1
        for rank, item in enumerate(sorted(scored, key=lambda x: (-float(x["cosine_score"]), str(x["doc_id"]))))
    }
    for item in scored:
        did = str(item["doc_id"])
        item["rrf_score"] = round((1.0 / (rrf_k + lex_order[did])) + (1.0 / (rrf_k + vec_order[did])), 6)

    ranked = sorted(scored, key=lambda x: (-float(x["rrf_score"]), str(x["doc_id"])))[: max(1, top_k)]
    core: dict[str, Any] = {
        "feature_id": "R07-F14",
        "query_text": query_text,
        "document_count": len(documents),
        "top_k": top_k,
        "rrf_k": rrf_k,
        "results": ranked,
        "fallback_used": fallback_used,
    }
    canonical = json.dumps(core, sort_keys=True, separators=(",", ":"))
    checksum = sha256_hex(f"{tenant_id}|R07-F14|{canonical}")
    core["cloudevent"] = {
        "specversion": "1.0",
        "type": EVENT_TYPE,
        "source": f"/open-notion/{tenant_id}/r07-f14",
        "subject": query_text[:64],
        "datacontenttype": "application/json",
        "data": {
            "result_count": len(ranked),
            "top_doc_id": ranked[0]["doc_id"] if ranked else None,
            "audit_checksum": checksum,
        },
    }
    return core, checksum


def build_sse_stream(record: dict[str, Any]) -> str:
    progress = json.dumps({"record_id": record["id"], "status": "fusing_hybrid_ranks", "version": record["version"]})
    done = json.dumps(
        {
            "record_id": record["id"],
            "status": record["status"],
            "audit_checksum": record["audit_checksum"],
            "latency_ms": record["latency_ms"],
        }
    )
    return f"event: progress\ndata: {progress}\n\nevent: completed\ndata: {done}\n\n"


class R24HybridLexicalVectorSearchAdapterView(APIView):
    """Dedicated validated DRF CRUD + SSE API for R07-F14."""

    authentication_classes: list[Any] = []
    permission_classes: list[Any] = []

    def _repo(self) -> Batch1Repository[OpenNotionF14SearchCheckpointState]:
        return Batch1Repository(OpenNotionF14SearchCheckpointState)

    def get(self, request: Request, record_id: str | None = None) -> Response | HttpResponse:
        try:
            principal = authenticate_request(request, required_permission="r07:read")
        except AuthGuardError as exc:
            return error_response(exc)

        repo = self._repo()
        if record_id is not None:
            record = repo.get_for_tenant(principal.tenant_id, record_id)
            if record is None:
                return no_store_response({"error": "not_found", "detail": "Search checkpoint not found."}, status=404)
            if request.query_params.get("stream") == "1":
                resp = HttpResponse(build_sse_stream(record), content_type="text/event-stream", status=200)
                resp["Cache-Control"] = "no-store"
                return resp
            return no_store_response({"feature_id": "R07-F14", "record": record}, status=200)

        items = repo.list_for_tenant(principal.tenant_id)
        if request.query_params.get("stream") == "1":
            body = "".join(build_sse_stream(item) for item in items[:5]) or "event: empty\ndata: {}\n\n"
            resp = HttpResponse(body, content_type="text/event-stream", status=200)
            resp["Cache-Control"] = "no-store"
            return resp
        return no_store_response({"feature_id": "R07-F14", "count": len(items), "results": items}, status=200)

    def post(self, request: Request, record_id: str | None = None) -> Response:
        started = time.perf_counter()
        try:
            principal = authenticate_request(request, required_permission="r07:write")
            enforce_rate_limit(principal.tenant_id, "r07-f14")
            body = request.data if isinstance(request.data, dict) else {}
            idem_key = request.headers.get("Idempotency-Key")
            cached = check_idempotency(principal.tenant_id, "r07-f14:create", idem_key, body)
            if cached is not None:
                return no_store_response(cached[1], status=cached[0])
        except AuthGuardError as exc:
            return error_response(exc)

        query_text = str(body.get("query_text") or "").strip()
        raw_qvec = body.get("query_vector")
        documents = body.get("documents")
        top_k = body.get("top_k", 5)
        if (
            not query_text
            or not isinstance(raw_qvec, list)
            or not isinstance(documents, list)
            or not documents
            or not isinstance(top_k, int)
            or top_k < 1
        ):
            return no_store_response(
                {
                    "error": "validation_error",
                    "detail": "query_text, query_vector list, non-empty documents list, and positive int top_k are required.",
                },
                status=400,
            )

        query_vector = [float(v) for v in raw_qvec]
        fallback_used = False
        try:
            check_circuit_breaker(principal.tenant_id, "r07-f14-search")
        except AuthGuardError:
            fallback_used = True

        payload_json, checksum = run_hybrid_rrf_search(
            tenant_id=principal.tenant_id,
            query_text=query_text,
            query_vector=query_vector,
            documents=documents,
            top_k=top_k,
            rrf_k=int(body.get("rrf_k", 60)),
            fallback_used=fallback_used,
        )
        latency_ms = (time.perf_counter() - started) * 1000.0
        status_val = "degraded_fallback" if fallback_used else "completed"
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
            feature_id="R07-F14",
            actor_id=principal.actor_id,
            resource_id=record["id"],
            units_consumed=len(documents),
            cost_usd_micros=len(documents) * 10,
        )
        response_payload = {"feature_id": "R07-F14", "record": record}
        save_idempotency(principal.tenant_id, "r07-f14:create", idem_key, body, 201, response_payload)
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
            return no_store_response({"error": "not_found", "detail": "Search checkpoint not found."}, status=404)

        new_status = str(body.get("status") or existing["status"]).strip()
        new_payload = dict(existing["payload_json"])
        if isinstance(body.get("checkpoint_note"), str):
            new_payload["checkpoint_note"] = body["checkpoint_note"].strip()
        new_checksum = sha256_hex(
            f"{principal.tenant_id}|R07-F14|{json.dumps(new_payload, sort_keys=True, separators=(',', ':'))}"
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
            return no_store_response({"error": "not_found", "detail": "Search checkpoint not found."}, status=404)
        return no_store_response({"feature_id": "R07-F14", "record": updated}, status=200)

    def delete(self, request: Request, record_id: str | None = None) -> Response:
        try:
            principal = authenticate_request(request, required_permission="r07:write")
        except AuthGuardError as exc:
            return error_response(exc)

        if not record_id:
            return no_store_response({"error": "validation_error", "detail": "record_id is required."}, status=400)
        deleted = self._repo().soft_delete(principal.tenant_id, record_id)
        if not deleted:
            return no_store_response({"error": "not_found", "detail": "Search checkpoint not found."}, status=404)
        return no_store_response(
            {"feature_id": "R07-F14", "deleted": True, "record_id": record_id, "ledger_refunded": False},
            status=200,
        )
