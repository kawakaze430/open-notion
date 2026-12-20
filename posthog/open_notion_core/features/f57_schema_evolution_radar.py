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
from posthog.open_notion_core.feature_models.f57_models import OpenNotionF57SchemaEvolutionRadar

FEATURE_ID = "R07-F57"
FEATURE_KEY = "f57_schema_evolution_radar"
EVENT_TYPE = "com.strataiq.r07.schema_evolution_breaking_property_radar.v1"

_NON_BREAKING_TYPE_WIDENINGS: frozenset[tuple[str, str]] = frozenset(
    {
        ("int", "float"),
        ("int", "int64"),
        ("int", "number"),
        ("int32", "int64"),
        ("integer", "float"),
        ("integer", "number"),
        ("float", "number"),
        ("float32", "float64"),
    }
)


def _validate_schema_map(schema: object, field_name: str) -> dict[str, str]:
    if not isinstance(schema, dict):
        raise ValueError(f"{field_name} must be a dict mapping property_name to type_str")
    normalized: dict[str, str] = {}
    for key, value in schema.items():
        if not isinstance(key, str) or not key.strip():
            raise ValueError(f"{field_name} keys must be non-empty strings")
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{field_name}[{key!r}] must be a non-empty type string")
        normalized[key.strip()] = value.strip().lower()
    return normalized


def _compile_allowlist_regex(pattern: str | None) -> re.Pattern[str] | None:
    if pattern is None:
        return None
    if not isinstance(pattern, str):
        raise ValueError("dynamic_key_allowlist_regex must be a string or None")
    if not pattern:
        return None
    try:
        return re.compile(pattern)
    except re.error as exc:
        raise ValueError(f"invalid dynamic_key_allowlist_regex: {exc}") from exc


def _normalize_queries(downstream_queries: list[dict[str, Any]] | None) -> list[dict[str, str]]:
    if downstream_queries is None:
        return []
    if not isinstance(downstream_queries, list):
        raise ValueError("downstream_queries must be a list of dicts or None")
    normalized: list[dict[str, str]] = []
    for idx, query in enumerate(downstream_queries):
        if not isinstance(query, dict):
            raise ValueError(f"downstream_queries[{idx}] must be a dict")
        q_id = query.get("id")
        q_name = query.get("name")
        q_hogql = query.get("hogql")
        if not isinstance(q_id, str) or not q_id.strip():
            raise ValueError(f"downstream_queries[{idx}].id must be a non-empty string")
        if not isinstance(q_name, str) or not q_name.strip():
            raise ValueError(f"downstream_queries[{idx}].name must be a non-empty string")
        if not isinstance(q_hogql, str):
            raise ValueError(f"downstream_queries[{idx}].hogql must be a string")
        normalized.append({"id": q_id.strip(), "name": q_name.strip(), "hogql": q_hogql})
    return normalized


def scan_schema_evolution(
    event_name: str,
    previous_schema: dict[str, str],
    proposed_schema: dict[str, str],
    downstream_queries: list[dict[str, Any]] | None = None,
    *,
    dynamic_key_allowlist_regex: str | None = None,
) -> dict[str, Any]:
    """Perform a metadata-only schema diff and HogQL downstream impact scan for CI merge gating."""
    if not isinstance(event_name, str) or not event_name.strip():
        raise ValueError("event_name must be a non-empty string")
    clean_event_name = event_name.strip()

    prev = _validate_schema_map(previous_schema, "previous_schema")
    prop = _validate_schema_map(proposed_schema, "proposed_schema")
    allowlist_re = _compile_allowlist_regex(dynamic_key_allowlist_regex)
    queries = _normalize_queries(downstream_queries)

    allowlisted_set: set[str] = set()
    removed_properties: list[str] = []
    type_changes: list[dict[str, Any]] = []
    added_properties: list[str] = []
    breaking_type_props: list[str] = []

    for key in sorted(prev.keys() - prop.keys()):
        if allowlist_re is not None and allowlist_re.search(key):
            allowlisted_set.add(key)
            continue
        removed_properties.append(key)

    for key in sorted(prop.keys() - prev.keys()):
        added_properties.append(key)

    for key in sorted(prev.keys() & prop.keys()):
        from_type = prev[key]
        to_type = prop[key]
        if from_type != to_type:
            if allowlist_re is not None and allowlist_re.search(key):
                allowlisted_set.add(key)
                continue
            breaking = (from_type, to_type) not in _NON_BREAKING_TYPE_WIDENINGS
            type_changes.append(
                {
                    "property": key,
                    "from_type": from_type,
                    "to_type": to_type,
                    "breaking": breaking,
                }
            )
            if breaking:
                breaking_type_props.append(key)

    breaking_props = sorted(set(removed_properties) | set(breaking_type_props))
    prop_patterns: list[tuple[str, re.Pattern[str]]] = [
        (p, re.compile(rf"(?<![A-Za-z0-9_]){re.escape(p)}(?![A-Za-z0-9_])")) for p in breaking_props
    ]

    impacted_charts: list[dict[str, Any]] = []
    for query in queries:
        matched = [p for p, pat in prop_patterns if pat.search(query["hogql"])]
        if matched:
            impacted_charts.append(
                {
                    "id": query["id"],
                    "name": query["name"],
                    "matched_properties": matched,
                }
            )

    ci_gate_decision = "block_merge" if (removed_properties or impacted_charts) else "allow_merge"
    raw_risk = (0.25 * len(removed_properties)) + (0.2 * len(breaking_type_props)) + (0.3 * len(impacted_charts))
    risk_score = round(min(1.0, max(0.0, raw_risk)), 4)

    return {
        "feature_id": FEATURE_ID,
        "event_name": clean_event_name,
        "metadata_only_scan": True,
        "removed_properties": removed_properties,
        "type_changes": type_changes,
        "added_properties": added_properties,
        "allowlisted_dynamic_keys": sorted(allowlisted_set),
        "impacted_charts": impacted_charts,
        "ci_gate_decision": ci_gate_decision,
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


class SchemaEvolutionRadarView(APIView):
    """DRF API view for R07-F57 Schema Evolution & Breaking-Property Radar."""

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

        repo = Batch1Repository(OpenNotionF57SchemaEvolutionRadar)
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
            event_name = payload.get("event_name")
            previous_schema = payload.get("previous_schema")
            proposed_schema = payload.get("proposed_schema")
            downstream_queries = payload.get("downstream_queries")
            allowlist_regex = payload.get("dynamic_key_allowlist_regex")
            result = scan_schema_evolution(
                event_name,  # type: ignore[arg-type]
                previous_schema,  # type: ignore[arg-type]
                proposed_schema,  # type: ignore[arg-type]
                downstream_queries,
                dynamic_key_allowlist_regex=allowlist_regex,
            )
            checksum = sha256_hex(json.dumps(result, sort_keys=True, separators=(",", ":")))
        except (TypeError, ValueError) as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 3)
        repo = Batch1Repository(OpenNotionF57SchemaEvolutionRadar)
        rec = repo.create_record(
            tenant_id=auth.tenant_id,
            idempotency_key=idem_key or "",
            status="active",
            payload_json=result,
            audit_checksum=checksum,
            latency_ms=latency_ms,
            extra_fields={
                "actor_id": auth.actor_id,
                "domain_ref": result["event_name"],
                "risk_score": result["risk_score"],
            },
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
            cb_state = check_circuit_breaker(auth.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

        if cb_state == "open":
            return no_store_response({"error": "circuit_breaker_open", "feature_id": FEATURE_ID}, status=503)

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
            event_name = payload.get("event_name")
            previous_schema = payload.get("previous_schema")
            proposed_schema = payload.get("proposed_schema")
            downstream_queries = payload.get("downstream_queries")
            allowlist_regex = payload.get("dynamic_key_allowlist_regex")
            result = scan_schema_evolution(
                event_name,  # type: ignore[arg-type]
                previous_schema,  # type: ignore[arg-type]
                proposed_schema,  # type: ignore[arg-type]
                downstream_queries,
                dynamic_key_allowlist_regex=allowlist_regex,
            )
            checksum = sha256_hex(json.dumps(result, sort_keys=True, separators=(",", ":")))
        except (TypeError, ValueError) as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 3)
        repo = Batch1Repository(OpenNotionF57SchemaEvolutionRadar)
        try:
            updated = repo.update_record(
                tenant_id=auth.tenant_id,
                record_id=target_id,
                expected_version=expected_version,
                status="active",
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

        repo = Batch1Repository(OpenNotionF57SchemaEvolutionRadar)
        if not repo.soft_delete(auth.tenant_id, target_id):
            return no_store_response({"error": "not_found", "feature_id": FEATURE_ID}, status=404)
        return no_store_response({"deleted": True, "id": target_id, "ledger_refunded": False}, status=200)
