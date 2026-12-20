from __future__ import annotations

import re
import json
import time
from collections import deque
from collections.abc import Iterator, Mapping, Sequence
from typing import Any

from django.http import StreamingHttpResponse

from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from posthog.open_notion_core.auth_guard import (
    AuthenticatedPrincipal,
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
from posthog.open_notion_core.batch1_repository import Batch1Repository
from posthog.open_notion_core.feature_models.f28_models import OpenNotionF28GraphSyncEntityState

EVENT_TYPE: str = "com.strataiq.r07.r42_lightrag_multi_hop_context_enrichment.v1"
CONTRACT_ID: str = "contracts.rag.graph.http.v1"
SCHEMA_VERSION: str = "1.0.0"
SLA_GRAPH_QUERY_P95_MS: float = 200.0

FEATURE_ID: str = "R07-F28"
FEATURE_KEY: str = "r07_f28"
OWNER_ID: str = "OWN-08"

DEFAULT_MAX_HOPS: int = 2
MAX_ALLOWED_HOPS: int = 4
DEFAULT_PAGE_LIMIT: int = 50
MAX_PAGE_LIMIT: int = 200

_SENTENCE_SPLIT_RE = re.compile(r"[.!?;:\n]+")
_ENTITY_PHRASE_RE = re.compile(r"\b[A-Z][a-zA-Z0-9_-]*(?:\s+[A-Z][a-zA-Z0-9_-]*)*\b")
_RELATION_WORD_RE = re.compile(r"[a-zA-Z0-9]+")

_ENTITY_STOPWORDS: frozenset[str] = frozenset(
    {
        "A",
        "After",
        "Also",
        "An",
        "And",
        "Are",
        "As",
        "At",
        "Be",
        "Before",
        "But",
        "By",
        "During",
        "For",
        "From",
        "Had",
        "Has",
        "Have",
        "He",
        "However",
        "If",
        "In",
        "Is",
        "It",
        "Its",
        "Of",
        "On",
        "Or",
        "She",
        "That",
        "The",
        "Then",
        "There",
        "Therefore",
        "These",
        "They",
        "This",
        "Those",
        "To",
        "Was",
        "We",
        "Were",
        "When",
        "Where",
        "While",
        "With",
    }
)

repo = Batch1Repository(OpenNotionF28GraphSyncEntityState)


def _normalize_relation(between_text: str) -> str:
    tokens = [tok.lower() for tok in _RELATION_WORD_RE.findall(between_text)]
    if not tokens:
        return "related_to"
    return "_".join(tokens[:4])


def extract_entities_and_edges(text: str) -> tuple[list[str], list[dict[str, str]]]:
    """Deterministically extract capitalized entities and relation edges from text."""
    if not text or not text.strip():
        return [], []

    entities: list[str] = []
    seen_entities: set[str] = set()
    edges: list[dict[str, str]] = []
    seen_edges: set[tuple[str, str, str]] = set()

    for sentence in _SENTENCE_SPLIT_RE.split(text):
        cleaned_sentence = sentence.strip()
        if not cleaned_sentence:
            continue

        matches: list[tuple[str, int, int]] = []
        for match in _ENTITY_PHRASE_RE.finditer(cleaned_sentence):
            candidate = match.group(0).strip()
            if not candidate:
                continue
            if " " not in candidate and candidate in _ENTITY_STOPWORDS:
                continue
            matches.append((candidate, match.start(), match.end()))
            if candidate not in seen_entities:
                seen_entities.add(candidate)
                entities.append(candidate)

        for idx in range(len(matches) - 1):
            src_entity, _, src_end = matches[idx]
            dst_entity, dst_start, _ = matches[idx + 1]
            if src_entity == dst_entity:
                continue
            relation = _normalize_relation(cleaned_sentence[src_end:dst_start])
            edge_key = (src_entity, relation, dst_entity)
            if edge_key not in seen_edges:
                seen_edges.add(edge_key)
                edges.append(
                    {
                        "source": src_entity,
                        "relation": relation,
                        "target": dst_entity,
                    }
                )

    return entities, edges


def run_two_hop_graph_query(
    *,
    tenant_id: str,
    seed_entities: list[str],
    edges: list[dict[str, str]],
    max_hops: int = DEFAULT_MAX_HOPS,
) -> list[dict[str, Any]]:
    """Run bounded BFS graph traversal up to ``max_hops`` from ``seed_entities``."""
    bounded_hops = max(0, min(max_hops, MAX_ALLOWED_HOPS))
    adjacency: dict[str, list[tuple[str, str]]] = {}

    for edge in edges:
        source = str(edge.get("source", "")).strip()
        target = str(edge.get("target", "")).strip()
        relation = str(edge.get("relation", "related_to")).strip() or "related_to"
        if not source or not target:
            continue
        adjacency.setdefault(source, []).append((target, relation))
        adjacency.setdefault(target, []).append((source, relation))

    for neighbors in adjacency.values():
        neighbors.sort(key=lambda item: (item[0], item[1]))

    queue: deque[tuple[str, int, list[str], str | None]] = deque()
    visited: set[str] = set()

    for raw_seed in seed_entities:
        seed = raw_seed.strip()
        if not seed or seed in visited:
            continue
        visited.add(seed)
        queue.append((seed, 0, [seed], None))

    reachable: list[dict[str, Any]] = []
    while queue:
        current, hop_distance, path, via_relation = queue.popleft()
        reachable.append(
            {
                "tenant_id": tenant_id,
                "entity": current,
                "hop_distance": hop_distance,
                "path": path,
                "via_relation": via_relation,
            }
        )
        if hop_distance >= bounded_hops:
            continue

        for neighbor, relation in adjacency.get(current, []):
            if neighbor in visited:
                continue
            visited.add(neighbor)
            queue.append((neighbor, hop_distance + 1, [*path, neighbor], relation))

    return reachable


def build_lightrag_enrichment_plan(
    *,
    tenant_id: str,
    document_text: str,
    query_entities: list[str] | None = None,
    existing_edges: list[dict[str, str]] | None = None,
    max_hops: int = DEFAULT_MAX_HOPS,
    fallback_used: bool = False,
) -> tuple[dict[str, Any], str]:
    """Build a LightRAG multi-hop graph enrichment plan and deterministic SHA-256 checksum."""
    started_at = time.perf_counter()
    bounded_hops = max(0, min(max_hops, MAX_ALLOWED_HOPS))

    extracted_entities, extracted_edges = extract_entities_and_edges(document_text)

    merged_edges: list[dict[str, str]] = []
    seen_edges: set[tuple[str, str, str]] = set()
    for edge in [*extracted_edges, *(existing_edges or [])]:
        source = str(edge.get("source", "")).strip()
        target = str(edge.get("target", "")).strip()
        relation = str(edge.get("relation", "related_to")).strip() or "related_to"
        if not source or not target:
            continue
        edge_key = (source, relation, target)
        if edge_key not in seen_edges:
            seen_edges.add(edge_key)
            merged_edges.append(
                {
                    "source": source,
                    "relation": relation,
                    "target": target,
                }
            )

    cleaned_query_entities: list[str] = []
    seen_query: set[str] = set()
    for item in query_entities or []:
        cleaned = item.strip()
        if cleaned and cleaned not in seen_query:
            seen_query.add(cleaned)
            cleaned_query_entities.append(cleaned)

    seed_entities = cleaned_query_entities if cleaned_query_entities else extracted_entities

    all_entities: list[str] = []
    seen_all: set[str] = set()
    for entity in [
        *extracted_entities,
        *cleaned_query_entities,
        *(edge["source"] for edge in merged_edges),
        *(edge["target"] for edge in merged_edges),
    ]:
        if entity and entity not in seen_all:
            seen_all.add(entity)
            all_entities.append(entity)

    reachable_nodes = run_two_hop_graph_query(
        tenant_id=tenant_id,
        seed_entities=seed_entities,
        edges=merged_edges,
        max_hops=bounded_hops,
    )

    query_latency_ms = round((time.perf_counter() - started_at) * 1000.0, 3)
    sla_within_budget = query_latency_ms < SLA_GRAPH_QUERY_P95_MS

    deterministic_body: dict[str, Any] = {
        "contract_id": CONTRACT_ID,
        "edges": merged_edges,
        "entities": all_entities,
        "event_type": EVENT_TYPE,
        "fallback_used": fallback_used,
        "max_hops": bounded_hops,
        "owner": OWNER_ID,
        "reachable_nodes": reachable_nodes,
        "schema_version": SCHEMA_VERSION,
        "seed_entities": seed_entities,
        "tenant_id": tenant_id,
    }
    checksum_sha256 = sha256_hex(json.dumps(deterministic_body, sort_keys=True, separators=(",", ":")))

    result: dict[str, Any] = {
        "event_type": EVENT_TYPE,
        "contract_id": CONTRACT_ID,
        "schema_version": SCHEMA_VERSION,
        "owner": OWNER_ID,
        "tenant_id": tenant_id,
        "entities": all_entities,
        "extracted_entities": extracted_entities,
        "seed_entities": seed_entities,
        "edges": merged_edges,
        "edge_count": len(merged_edges),
        "reachable_nodes": reachable_nodes,
        "max_hops": bounded_hops,
        "fallback_used": fallback_used,
        "checksum_sha256": checksum_sha256,
        "metrics": {
            "entity_count": len(all_entities),
            "edge_count": len(merged_edges),
            "reachable_count": len(reachable_nodes),
            "query_latency_ms": query_latency_ms,
            "sla_p95_ms": SLA_GRAPH_QUERY_P95_MS,
            "sla_within_budget": sla_within_budget,
        },
    }
    return result, checksum_sha256


def _as_dict(value: Any) -> dict[str, Any] | None:
    if isinstance(value, Mapping):
        return {str(k): v for k, v in value.items()}
    return None


def _as_optional_str(value: Any) -> str | None:
    if isinstance(value, str):
        stripped = value.strip()
        return stripped if stripped else None
    return None


def _parse_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def _parse_string_list(value: Any) -> list[str] | None:
    if value is None:
        return None
    if not isinstance(value, list):
        return None
    result: list[str] = []
    for item in value:
        if not isinstance(item, str):
            return None
        stripped = item.strip()
        if stripped:
            result.append(stripped)
    return result


def _parse_edge_list(value: Any) -> list[dict[str, str]] | None:
    if value is None:
        return None
    if not isinstance(value, list):
        return None
    edges: list[dict[str, str]] = []
    for item in value:
        if not isinstance(item, Mapping):
            return None
        source = _as_optional_str(item.get("source"))
        target = _as_optional_str(item.get("target"))
        relation = _as_optional_str(item.get("relation")) or "related_to"
        if source is None or target is None:
            return None
        edges.append({"source": source, "relation": relation, "target": target})
    return edges


def _extract_idempotency_key(request: Request) -> str:
    header_val = request.headers.get("Idempotency-Key")
    if isinstance(header_val, str) and header_val.strip():
        return header_val.strip()
    meta_val = request.META.get("HTTP_IDEMPOTENCY_KEY")
    if isinstance(meta_val, str) and meta_val.strip():
        return meta_val.strip()
    return ""


def _is_sse_request(request: Request) -> bool:
    stream_param = request.query_params.get("stream", "").strip().lower()
    if stream_param in {"1", "true", "yes"}:
        return True
    accept_header = str(request.META.get("HTTP_ACCEPT", "")).lower()
    return "text/event-stream" in accept_header


def _record_id(record: Any) -> str:
    if isinstance(record, Mapping):
        raw = record.get("id") or record.get("record_id") or ""
        return str(raw)
    return str(getattr(record, "id", ""))


def _record_version(record: Any) -> int:
    raw = record.get("version", 1) if isinstance(record, Mapping) else getattr(record, "version", 1)
    parsed = _parse_int(raw)
    return parsed if parsed is not None else 1


def _serialize_record(record: Any) -> dict[str, Any]:
    if isinstance(record, Mapping):
        return {str(k): v for k, v in record.items()}

    created_at = getattr(record, "created_at", None)
    updated_at = getattr(record, "updated_at", None)
    deleted_at = getattr(record, "deleted_at", None)

    return {
        "id": str(getattr(record, "id", "")),
        "tenant_id": str(getattr(record, "tenant_id", "")),
        "status": str(getattr(record, "status", "active")),
        "version": _record_version(record),
        "checksum_sha256": str(getattr(record, "checksum_sha256", "")),
        "payload": getattr(record, "payload", {}),
        "created_at": created_at.isoformat()
        if created_at is not None and hasattr(created_at, "isoformat")
        else created_at,
        "updated_at": updated_at.isoformat()
        if updated_at is not None and hasattr(updated_at, "isoformat")
        else updated_at,
        "deleted_at": deleted_at.isoformat()
        if deleted_at is not None and hasattr(deleted_at, "isoformat")
        else deleted_at,
    }


def _unpack_cursor_page(page: Any) -> tuple[list[Any], str | None]:
    if isinstance(page, tuple) and len(page) == 2:
        raw_items, raw_cursor = page
        items = list(raw_items) if isinstance(raw_items, Sequence) else []
        next_cursor = str(raw_cursor) if raw_cursor is not None else None
        return items, next_cursor
    if isinstance(page, Mapping):
        raw_items = page.get("items", page.get("records", []))
        items = list(raw_items) if isinstance(raw_items, Sequence) else []
        raw_cursor = page.get("next_cursor")
        next_cursor = str(raw_cursor) if raw_cursor is not None else None
        return items, next_cursor
    if isinstance(page, Sequence) and not isinstance(page, (str, bytes)):
        return list(page), None
    return [], None


def _sse_stream(events: Sequence[tuple[str, dict[str, Any]]]) -> StreamingHttpResponse:
    def _generator() -> Iterator[str]:
        for event_name, payload in events:
            encoded = json.dumps(payload, sort_keys=True, default=str)
            yield f"event: {event_name}\ndata: {encoded}\n\n"

    response = StreamingHttpResponse(_generator(), content_type="text/event-stream")
    response["Cache-Control"] = "no-store"
    response["X-Accel-Buffering"] = "no"
    return response


class LightRagMultiHopGraphView(APIView):
    """HTTP view for R07-F28 R42 LightRAG Multi-Hop Context Enrichment."""

    authentication_classes: list[Any] = []
    permission_classes: list[Any] = []

    def _guard_read(self, request: Request) -> tuple[AuthenticatedPrincipal, str]:
        principal = authenticate_request(request, required_permission="open_notion:read")
        enforce_rate_limit(principal.tenant_id, FEATURE_KEY)
        cb_state = check_circuit_breaker(principal.tenant_id, FEATURE_KEY)
        return principal, cb_state

    def _guard_write(self, request: Request) -> tuple[AuthenticatedPrincipal, str]:
        principal = authenticate_request(request, required_permission="open_notion:write")
        enforce_rate_limit(principal.tenant_id, FEATURE_KEY)
        cb_state = check_circuit_breaker(principal.tenant_id, FEATURE_KEY)
        return principal, cb_state

    def get(
        self,
        request: Request,
        record_id: str | None = None,
    ) -> Response | StreamingHttpResponse:
        try:
            principal, cb_state = self._guard_read(request)
        except AuthGuardError as exc:
            return error_response(exc)

        if record_id is not None:
            record = repo.get_for_tenant(principal.tenant_id, record_id)
            if record is None:
                return no_store_response(
                    {
                        "error": "not_found",
                        "record_id": record_id,
                        "contract_id": CONTRACT_ID,
                        "schema_version": SCHEMA_VERSION,
                    },
                    status=404,
                )
            serialized = _serialize_record(record)
            payload: dict[str, Any] = {
                "event_type": EVENT_TYPE,
                "contract_id": CONTRACT_ID,
                "schema_version": SCHEMA_VERSION,
                "circuit_breaker_state": cb_state,
                "record": serialized,
            }
            if _is_sse_request(request):
                return _sse_stream(
                    [
                        ("graph_sync_state", payload),
                        ("done", {"record_id": record_id, "event_type": EVENT_TYPE}),
                    ]
                )
            return no_store_response(payload, status=200)

        cursor = _as_optional_str(request.query_params.get("cursor"))
        raw_limit = request.query_params.get("limit")
        if raw_limit is None:
            limit = DEFAULT_PAGE_LIMIT
        else:
            parsed_limit = _parse_int(raw_limit)
            if parsed_limit is None or parsed_limit < 1 or parsed_limit > MAX_PAGE_LIMIT:
                return no_store_response(
                    {
                        "error": "invalid_limit",
                        "detail": f"limit must be an integer between 1 and {MAX_PAGE_LIMIT}.",
                        "contract_id": CONTRACT_ID,
                    },
                    status=400,
                )
            limit = parsed_limit

        page = repo.list_for_tenant_cursor(principal.tenant_id, cursor=cursor, limit=limit)
        records, next_cursor = _unpack_cursor_page(page)
        serialized_items = [_serialize_record(item) for item in records]

        if _is_sse_request(request):
            sse_events: list[tuple[str, dict[str, Any]]] = [("graph_sync_state", item) for item in serialized_items]
            sse_events.append(
                (
                    "done",
                    {
                        "event_type": EVENT_TYPE,
                        "contract_id": CONTRACT_ID,
                        "schema_version": SCHEMA_VERSION,
                        "circuit_breaker_state": cb_state,
                        "count": len(serialized_items),
                        "next_cursor": next_cursor,
                    },
                )
            )
            return _sse_stream(sse_events)

        return no_store_response(
            {
                "event_type": EVENT_TYPE,
                "contract_id": CONTRACT_ID,
                "schema_version": SCHEMA_VERSION,
                "circuit_breaker_state": cb_state,
                "items": serialized_items,
                "next_cursor": next_cursor,
            },
            status=200,
        )

    def post(self, request: Request) -> Response:
        try:
            principal, cb_state = self._guard_write(request)
        except AuthGuardError as exc:
            return error_response(exc)

        body = _as_dict(request.data)
        if body is None:
            return no_store_response(
                {
                    "error": "invalid_payload",
                    "detail": "Request body must be a JSON object.",
                    "contract_id": CONTRACT_ID,
                },
                status=400,
            )

        idem_key = _extract_idempotency_key(request)
        if idem_key:
            try:
                cached = check_idempotency(principal.tenant_id, FEATURE_KEY, idem_key, body)
            except AuthGuardError as exc:
                return error_response(exc)
            if cached is not None:
                cached_status, cached_body = cached
                return no_store_response(cached_body, status=cached_status)

        document_text = _as_optional_str(body.get("document_text"))
        if document_text is None:
            return no_store_response(
                {
                    "error": "invalid_document_text",
                    "detail": "document_text must be a non-empty string.",
                    "contract_id": CONTRACT_ID,
                },
                status=400,
            )

        raw_query_entities = body.get("query_entities")
        query_entities = _parse_string_list(raw_query_entities)
        if raw_query_entities is not None and query_entities is None:
            return no_store_response(
                {
                    "error": "invalid_query_entities",
                    "detail": "query_entities must be a list of strings.",
                    "contract_id": CONTRACT_ID,
                },
                status=400,
            )

        raw_existing_edges = body.get("existing_edges")
        existing_edges = _parse_edge_list(raw_existing_edges)
        if raw_existing_edges is not None and existing_edges is None:
            return no_store_response(
                {
                    "error": "invalid_existing_edges",
                    "detail": "existing_edges must be a list of {source, target, relation} objects.",
                    "contract_id": CONTRACT_ID,
                },
                status=400,
            )

        raw_max_hops = body.get("max_hops", DEFAULT_MAX_HOPS)
        parsed_hops = _parse_int(raw_max_hops)
        if parsed_hops is None or parsed_hops < 0 or parsed_hops > MAX_ALLOWED_HOPS:
            return no_store_response(
                {
                    "error": "invalid_max_hops",
                    "detail": f"max_hops must be an integer between 0 and {MAX_ALLOWED_HOPS}.",
                    "contract_id": CONTRACT_ID,
                },
                status=400,
            )

        raw_fallback = body.get("fallback_used")
        if raw_fallback is None:
            fallback_used = cb_state != "closed"
        elif isinstance(raw_fallback, bool):
            fallback_used = raw_fallback
        else:
            return no_store_response(
                {
                    "error": "invalid_fallback_used",
                    "detail": "fallback_used must be a boolean.",
                    "contract_id": CONTRACT_ID,
                },
                status=400,
            )

        plan, checksum_sha256 = build_lightrag_enrichment_plan(
            tenant_id=principal.tenant_id,
            document_text=document_text,
            query_entities=query_entities,
            existing_edges=existing_edges,
            max_hops=parsed_hops,
            fallback_used=fallback_used,
        )

        created = repo.create_record(
            tenant_id=principal.tenant_id,
            idempotency_key=idem_key,
            status="active",
            payload_json=plan,
            audit_checksum=checksum_sha256,
            latency_ms=0.0,
        )
        resource_id = _record_id(created)

        append_usage_ledger(
            tenant_id=principal.tenant_id,
            feature_id=FEATURE_ID,
            actor_id=principal.actor_id,
            resource_id=resource_id,
            units_consumed=1,
            cost_usd_micros=100,
        )

        serialized_created = _serialize_record(created)
        item_out = {
            **serialized_created,
            "result_json": {**plan, "contract_id": CONTRACT_ID},
            "checksum_sha256": checksum_sha256,
        }
        response_body: dict[str, Any] = {
            "item": item_out,
            "event_type": EVENT_TYPE,
            "contract_id": CONTRACT_ID,
            "schema_version": SCHEMA_VERSION,
            "circuit_breaker_state": cb_state,
            "record": serialized_created,
            "enrichment_plan": plan,
            "checksum_sha256": checksum_sha256,
        }
        if idem_key:
            save_idempotency(
                principal.tenant_id,
                FEATURE_KEY,
                idem_key,
                body,
                201,
                response_body,
            )
        return no_store_response(response_body, status=201)

    def patch(self, request: Request, record_id: str | None = None) -> Response:
        try:
            principal, cb_state = self._guard_write(request)
        except AuthGuardError as exc:
            return error_response(exc)

        body = _as_dict(request.data)
        if body is None:
            return no_store_response(
                {
                    "error": "invalid_payload",
                    "detail": "Request body must be a JSON object.",
                    "contract_id": CONTRACT_ID,
                },
                status=400,
            )

        target_id = record_id or _as_optional_str(body.get("id"))
        if target_id is None:
            return no_store_response(
                {
                    "error": "missing_record_id",
                    "detail": "record_id is required for PATCH.",
                    "contract_id": CONTRACT_ID,
                },
                status=400,
            )

        idem_key = _extract_idempotency_key(request)
        if idem_key:
            try:
                cached = check_idempotency(principal.tenant_id, FEATURE_KEY, idem_key, body)
            except AuthGuardError as exc:
                return error_response(exc)
            if cached is not None:
                cached_status, cached_body = cached
                return no_store_response(cached_body, status=cached_status)

        raw_version = body.get("expected_version") if "expected_version" in body else body.get("version")
        if raw_version is None:
            if_match = request.headers.get("If-Match")
            if isinstance(if_match, str):
                raw_version = if_match.strip().strip('"')

        expected_version = _parse_int(raw_version)
        if expected_version is None or expected_version < 1:
            return no_store_response(
                {
                    "error": "missing_version",
                    "detail": "Positive integer version or expected_version is required.",
                    "contract_id": CONTRACT_ID,
                },
                status=400,
            )

        existing = repo.get_for_tenant(principal.tenant_id, target_id)
        if existing is None:
            return no_store_response(
                {
                    "error": "not_found",
                    "record_id": target_id,
                    "contract_id": CONTRACT_ID,
                },
                status=404,
            )

        current_version = _record_version(existing)
        if expected_version != current_version:
            return no_store_response(
                {
                    "error": "version_conflict",
                    "detail": "Optimistic locking version mismatch.",
                    "record_id": target_id,
                    "expected_version": expected_version,
                    "current_version": current_version,
                    "contract_id": CONTRACT_ID,
                },
                status=409,
            )

        existing_serialized = _serialize_record(existing)
        existing_payload = _as_dict(existing_serialized.get("payload")) or {}

        document_text = _as_optional_str(body.get("document_text")) or ""
        raw_query_entities = body.get("query_entities")
        if raw_query_entities is not None:
            query_entities = _parse_string_list(raw_query_entities)
            if query_entities is None:
                return no_store_response(
                    {
                        "error": "invalid_query_entities",
                        "detail": "query_entities must be a list of strings.",
                        "contract_id": CONTRACT_ID,
                    },
                    status=400,
                )
        else:
            query_entities = _parse_string_list(existing_payload.get("seed_entities"))

        raw_existing_edges = body.get("existing_edges")
        if raw_existing_edges is not None:
            existing_edges = _parse_edge_list(raw_existing_edges)
            if existing_edges is None:
                return no_store_response(
                    {
                        "error": "invalid_existing_edges",
                        "detail": ("existing_edges must be a list of {source, target, relation} objects."),
                        "contract_id": CONTRACT_ID,
                    },
                    status=400,
                )
        else:
            existing_edges = _parse_edge_list(existing_payload.get("edges"))

        raw_max_hops = body.get(
            "max_hops",
            existing_payload.get("max_hops", DEFAULT_MAX_HOPS),
        )
        parsed_hops = _parse_int(raw_max_hops)
        if parsed_hops is None or parsed_hops < 0 or parsed_hops > MAX_ALLOWED_HOPS:
            return no_store_response(
                {
                    "error": "invalid_max_hops",
                    "detail": f"max_hops must be an integer between 0 and {MAX_ALLOWED_HOPS}.",
                    "contract_id": CONTRACT_ID,
                },
                status=400,
            )

        raw_fallback = body.get(
            "fallback_used",
            existing_payload.get("fallback_used", cb_state != "closed"),
        )
        if not isinstance(raw_fallback, bool):
            return no_store_response(
                {
                    "error": "invalid_fallback_used",
                    "detail": "fallback_used must be a boolean.",
                    "contract_id": CONTRACT_ID,
                },
                status=400,
            )

        plan, checksum_sha256 = build_lightrag_enrichment_plan(
            tenant_id=principal.tenant_id,
            document_text=document_text,
            query_entities=query_entities,
            existing_edges=existing_edges,
            max_hops=parsed_hops,
            fallback_used=raw_fallback,
        )

        updated = repo.update_record(
            tenant_id=principal.tenant_id,
            record_id=target_id,
            expected_version=expected_version,
            status="active",
            payload_json=plan,
            audit_checksum=checksum_sha256,
            latency_ms=0.0,
        )

        append_usage_ledger(
            tenant_id=principal.tenant_id,
            feature_id=FEATURE_ID,
            actor_id=principal.actor_id,
            resource_id=target_id,
            units_consumed=1,
            cost_usd_micros=100,
        )

        response_body: dict[str, Any] = {
            "event_type": EVENT_TYPE,
            "contract_id": CONTRACT_ID,
            "schema_version": SCHEMA_VERSION,
            "circuit_breaker_state": cb_state,
            "record": _serialize_record(updated),
            "enrichment_plan": plan,
            "checksum_sha256": checksum_sha256,
        }
        if idem_key:
            save_idempotency(
                principal.tenant_id,
                FEATURE_KEY,
                idem_key,
                body,
                200,
                response_body,
            )
        return no_store_response(response_body, status=200)

    def delete(self, request: Request, record_id: str | None = None) -> Response:
        try:
            principal, cb_state = self._guard_write(request)
        except AuthGuardError as exc:
            return error_response(exc)

        body = _as_dict(request.data) or {}
        target_id = record_id or _as_optional_str(request.query_params.get("id")) or _as_optional_str(body.get("id"))
        if target_id is None:
            return no_store_response(
                {
                    "error": "missing_record_id",
                    "detail": "record_id is required for DELETE.",
                    "contract_id": CONTRACT_ID,
                },
                status=400,
            )

        existing = repo.get_for_tenant(principal.tenant_id, target_id)
        if existing is None:
            return no_store_response(
                {
                    "error": "not_found",
                    "record_id": target_id,
                    "contract_id": CONTRACT_ID,
                },
                status=404,
            )

        repo.soft_delete(principal.tenant_id, target_id)

        return no_store_response(
            {
                "event_type": EVENT_TYPE,
                "contract_id": CONTRACT_ID,
                "schema_version": SCHEMA_VERSION,
                "circuit_breaker_state": cb_state,
                "record_id": target_id,
                "deleted": True,
                "soft_deleted": True,
                "ledger_refunded": False,
            },
            status=200,
        )
