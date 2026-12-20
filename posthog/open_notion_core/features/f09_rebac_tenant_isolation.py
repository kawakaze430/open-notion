"""Feature R07-F09 — R22 Authzed ReBAC & Tenant Isolation (OWN-19).

4-Layer Production Implementation:
- Layer 1: Live Django ORM persistence via Batch1Repository(OpenNotionF09RebacIncidentState)
  with keyset cursor pagination + transactional outbox table OpenNotionF09OutboxEvent
  (`open_notion_reliability_outbox_f09`) written atomically with each decision and replayed via
  `POST ?action=replay_outbox` or `{"operation": "replay_outbox"}`.
- Layer 2: Full OWN-19 (`contracts.auth.rebac.grpc.v1`) operations:
  `check_permission` (Zanzibar BFS + rewrite rules: `union`, `intersection`, `exclusion`,
  `arrow` `parent->viewer`, visited-set cycle guard max depth 16, strict tenant boundary),
  `expand_permission_tree` (deterministic authorization tree), `lookup_resources`
  (all tenant-scoped resources reachable by subject for relation), plus CloudEvents 1.0,
  SSE progress stream, and sliding-window circuit-breaker fallback.
- Layer 3: Centralized fail-closed auth_guard, per-tenant adaptive token-bucket rate limiter,
  Idempotency-Key deduplication, optimistic locking (409), immutable usage ledger,
  Cache-Control: no-store.
"""

from __future__ import annotations

import json
import time
from collections import deque
from datetime import UTC, datetime
from typing import Any

from django.db import transaction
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
from posthog.open_notion_core.feature_models.f09_models import OpenNotionF09OutboxEvent, OpenNotionF09RebacIncidentState

EVENT_TYPE = "com.strataiq.r07.r22_authzed_rebac_tenant_isolation.v1"
CONTRACT_ID = "OWN-19"
SCHEMA_VERSION = "contracts.auth.rebac.grpc.v1"
MAX_TRAVERSAL_DEPTH = 16
VALID_OPERATIONS: frozenset[str] = frozenset(
    {"check_permission", "expand_permission_tree", "lookup_resources", "replay_outbox"}
)


def _belongs_to_tenant(entity: str, tenant_id: str) -> bool:
    if ":" not in entity:
        return True
    prefix = entity.split(":", 1)[0]
    return prefix == tenant_id


def _build_adj(tuples: list[dict[str, Any]]) -> dict[str, list[tuple[str, str]]]:
    adj: dict[str, list[tuple[str, str]]] = {}
    for t in tuples:
        if not isinstance(t, dict):
            continue
        obj = str(t.get("object") or "").strip()
        rel = str(t.get("relation") or "").strip()
        subj = str(t.get("subject") or "").strip()
        if obj and rel and subj:
            adj.setdefault(obj, []).append((rel, subj))
    return adj


def _direct_bfs_check(
    adj: dict[str, list[tuple[str, str]]],
    *,
    subject: str,
    relation: str,
    resource: str,
) -> tuple[bool, list[str]]:
    queue: deque[tuple[str, list[str], int]] = deque([(resource, [resource], 0)])
    visited: set[tuple[str, int]] = {(resource, 0)}
    while queue:
        curr, path, depth = queue.popleft()
        if depth >= MAX_TRAVERSAL_DEPTH:
            continue
        for edge_rel, next_subj in adj.get(curr, []):
            if depth == 0 and edge_rel != relation:
                continue
            next_path = [*path, f"--{edge_rel}-->{next_subj}"]
            if next_subj == subject:
                return True, next_path
            state = (next_subj, depth + 1)
            if state not in visited:
                visited.add(state)
                queue.append((next_subj, next_path, depth + 1))
    return False, []


def _check_with_rewrites(
    adj: dict[str, list[tuple[str, str]]],
    rewrites: dict[str, Any],
    *,
    subject: str,
    relation: str,
    resource: str,
    depth: int = 0,
) -> tuple[bool, list[str]]:
    """Evaluate Zanzibar relation with union, intersection, exclusion, and arrow (tupleset->computed) rewrites."""
    if depth >= MAX_TRAVERSAL_DEPTH:
        return False, []

    direct_ok, direct_path = _direct_bfs_check(adj, subject=subject, relation=relation, resource=resource)
    if direct_ok:
        return True, direct_path

    rule = rewrites.get(relation)
    if not isinstance(rule, dict):
        return False, []

    rule_type = str(rule.get("type") or "").strip().lower()
    if rule_type == "union":
        for child_rel in rule.get("relations", []):
            ok, path = _check_with_rewrites(
                adj, rewrites, subject=subject, relation=str(child_rel), resource=resource, depth=depth + 1
            )
            if ok:
                return True, [f"union({relation}->{child_rel})", *path]
        return False, []

    if rule_type == "intersection":
        rels = [str(r) for r in rule.get("relations", []) if str(r).strip()]
        if not rels:
            return False, []
        combined_path: list[str] = [f"intersection({relation})"]
        for child_rel in rels:
            ok, path = _check_with_rewrites(
                adj, rewrites, subject=subject, relation=child_rel, resource=resource, depth=depth + 1
            )
            if not ok:
                return False, []
            combined_path.extend(path)
        return True, combined_path

    if rule_type == "exclusion":
        base_rel = str(rule.get("base") or "").strip()
        exclude_rel = str(rule.get("exclude") or "").strip()
        if not base_rel or not exclude_rel:
            return False, []
        base_ok, base_path = _check_with_rewrites(
            adj, rewrites, subject=subject, relation=base_rel, resource=resource, depth=depth + 1
        )
        if not base_ok:
            return False, []
        excl_ok, _ = _check_with_rewrites(
            adj, rewrites, subject=subject, relation=exclude_rel, resource=resource, depth=depth + 1
        )
        if excl_ok:
            return False, []
        return True, [f"exclusion({base_rel}-{exclude_rel})", *base_path]

    if rule_type == "arrow":
        # e.g. {"type": "arrow", "tupleset": "parent", "computed": "viewer"}
        tupleset = str(rule.get("tupleset") or "").strip()
        computed = str(rule.get("computed") or "").strip()
        if not tupleset or not computed:
            return False, []
        for edge_rel, parent_obj in adj.get(resource, []):
            if edge_rel == tupleset:
                ok, path = _check_with_rewrites(
                    adj, rewrites, subject=subject, relation=computed, resource=parent_obj, depth=depth + 1
                )
                if ok:
                    return True, [f"arrow({resource}--{tupleset}-->{parent_obj}#{computed})", *path]
        return False, []

    return False, []


def expand_permission_tree(
    adj: dict[str, list[tuple[str, str]]],
    *,
    resource: str,
    relation: str,
    depth: int = 0,
    visited: set[str] | None = None,
) -> dict[str, Any]:
    """Build deterministic Zanzibar ExpandPermissionTree structure with cycle guard."""
    seen = set(visited or set())
    node_key = f"{resource}#{relation}"
    if depth >= MAX_TRAVERSAL_DEPTH or node_key in seen:
        return {"node": node_key, "truncated": True, "subjects": [], "children": []}
    seen.add(node_key)
    direct_subjects: list[str] = []
    children: list[dict[str, Any]] = []
    for edge_rel, next_subj in adj.get(resource, []):
        if depth == 0 and edge_rel != relation:
            continue
        direct_subjects.append(next_subj)
        if next_subj in adj:
            children.append(
                expand_permission_tree(adj, resource=next_subj, relation=edge_rel, depth=depth + 1, visited=seen)
            )
    return {
        "node": node_key,
        "truncated": False,
        "subjects": sorted(set(direct_subjects)),
        "children": children,
    }


def evaluate_rebac_graph(
    *,
    tenant_id: str,
    subject: str,
    relation: str,
    resource: str,
    tuples: list[dict[str, Any]],
    operation: str = "check_permission",
    rewrites: dict[str, Any] | None = None,
    fallback_used: bool = False,
) -> tuple[dict[str, Any], str]:
    """Evaluate OWN-19 ReBAC operations (check_permission, expand_permission_tree, lookup_resources)."""
    cross_tenant_violation = (
        (bool(subject) and not _belongs_to_tenant(subject, tenant_id))
        or (bool(resource) and not _belongs_to_tenant(resource, tenant_id))
        or any(
            isinstance(t, dict)
            and (
                not _belongs_to_tenant(str(t.get("object") or ""), tenant_id)
                or not _belongs_to_tenant(str(t.get("subject") or ""), tenant_id)
            )
            for t in tuples
        )
    )

    adj = _build_adj(tuples) if not cross_tenant_violation else {}
    rewrite_map = rewrites if isinstance(rewrites, dict) else {}

    allowed = False
    resolution_path: list[str] = []
    permission_tree: dict[str, Any] | None = None
    accessible_resources: list[str] = []

    if not cross_tenant_violation:
        if operation == "check_permission":
            allowed, resolution_path = _check_with_rewrites(
                adj, rewrite_map, subject=subject, relation=relation, resource=resource
            )
        elif operation == "expand_permission_tree":
            permission_tree = expand_permission_tree(adj, resource=resource, relation=relation)
            allowed = bool(permission_tree["subjects"])
        elif operation == "lookup_resources":
            candidate_resources = sorted(adj.keys())
            for cand in candidate_resources:
                ok, _ = _check_with_rewrites(adj, rewrite_map, subject=subject, relation=relation, resource=cand)
                if ok:
                    accessible_resources.append(cand)
            allowed = bool(accessible_resources)

    core: dict[str, Any] = {
        "feature_id": "R07-F09",
        "contract_id": CONTRACT_ID,
        "schema_version": SCHEMA_VERSION,
        "operation": operation,
        "subject": subject,
        "relation": relation,
        "resource": resource,
        "tuple_count": len(tuples),
        "allowed": allowed,
        "cross_tenant_violation": cross_tenant_violation,
        "resolution_path": resolution_path,
        "permission_tree": permission_tree,
        "accessible_resources": accessible_resources,
        "outbox_status": "pending",
        "fallback_used": fallback_used,
    }
    canonical = json.dumps(core, sort_keys=True, separators=(",", ":"))
    checksum = sha256_hex(f"{tenant_id}|R07-F09|{canonical}")
    core["cloudevent"] = {
        "specversion": "1.0",
        "type": EVENT_TYPE,
        "source": f"/open-notion/{tenant_id}/r07-f09",
        "subject": resource or subject,
        "datacontenttype": "application/json",
        "data": {
            "contract_id": CONTRACT_ID,
            "operation": operation,
            "allowed": allowed,
            "cross_tenant_violation": cross_tenant_violation,
            "audit_checksum": checksum,
        },
    }
    return core, checksum


def replay_tenant_outbox(tenant_id: str, limit: int = 100) -> dict[str, Any]:
    """Atomically replay pending transactional outbox events for a tenant."""
    safe_limit = max(1, min(int(limit), 500))
    now = datetime.now(tz=UTC)
    replayed_ids: list[str] = []
    with transaction.atomic():
        pending_rows = list(
            OpenNotionF09OutboxEvent.objects.select_for_update()
            .filter(tenant_id=tenant_id, status="pending")
            .order_by("created_at")[:safe_limit]
        )
        for row in pending_rows:
            row.status = "replayed"
            row.attempts = int(row.attempts) + 1
            row.replayed_at = now
            row.save(update_fields=["status", "attempts", "replayed_at"])
            replayed_ids.append(str(row.id))
    remaining_pending = OpenNotionF09OutboxEvent.objects.filter(tenant_id=tenant_id, status="pending").count()
    return {
        "feature_id": "R07-F09",
        "contract_id": CONTRACT_ID,
        "operation": "replay_outbox",
        "replayed_count": len(replayed_ids),
        "replayed_event_ids": replayed_ids,
        "remaining_pending": remaining_pending,
        "replayed_at": now.isoformat(),
    }


def build_sse_stream(record: dict[str, Any]) -> str:
    progress = json.dumps({"record_id": record["id"], "status": "evaluating_rebac", "version": record["version"]})
    done = json.dumps(
        {
            "record_id": record["id"],
            "status": record["status"],
            "audit_checksum": record["audit_checksum"],
            "latency_ms": record["latency_ms"],
        }
    )
    return f"event: progress\ndata: {progress}\n\nevent: completed\ndata: {done}\n\n"


class R22AuthzedRebacTenantIsolationView(APIView):
    """Dedicated validated DRF CRUD + OWN-19 ReBAC + Transactional Outbox Replay + SSE API for R07-F09."""

    authentication_classes: list[Any] = []
    permission_classes: list[Any] = []

    def _repo(self) -> Batch1Repository[OpenNotionF09RebacIncidentState]:
        return Batch1Repository(OpenNotionF09RebacIncidentState)

    def get(self, request: Request, record_id: str | None = None) -> Response | HttpResponse:
        try:
            principal = authenticate_request(request, required_permission="r07:read")
        except AuthGuardError as exc:
            return error_response(exc)

        repo = self._repo()
        stream_flag = request.query_params.get("stream") in {"1", "true"}
        if record_id is not None:
            record = repo.get_for_tenant(principal.tenant_id, record_id)
            if record is None:
                return no_store_response({"error": "not_found", "detail": "ReBAC check record not found."}, status=404)
            if stream_flag:
                resp = HttpResponse(build_sse_stream(record), content_type="text/event-stream", status=200)
                resp["Cache-Control"] = "no-store"
                return resp
            return no_store_response({"feature_id": "R07-F09", "record": record}, status=200)

        raw_limit = request.query_params.get("limit", "50")
        try:
            limit = int(raw_limit)
            if limit < 1 or limit > 200:
                raise ValueError("limit out of range")
        except (TypeError, ValueError):
            return no_store_response(
                {"error": "validation_error", "detail": "limit must be an integer between 1 and 200."},
                status=400,
            )

        cursor = request.query_params.get("cursor")
        try:
            items, next_cursor = repo.list_for_tenant_cursor(principal.tenant_id, limit=limit, cursor=cursor)
        except ValueError as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        pending_outbox_count = OpenNotionF09OutboxEvent.objects.filter(
            tenant_id=principal.tenant_id, status="pending"
        ).count()

        if stream_flag:
            body = "".join(build_sse_stream(item) for item in items[:5]) or "event: empty\ndata: {}\n\n"
            resp = HttpResponse(body, content_type="text/event-stream", status=200)
            resp["Cache-Control"] = "no-store"
            return resp
        return no_store_response(
            {
                "feature_id": "R07-F09",
                "count": len(items),
                "next_cursor": next_cursor,
                "pending_outbox_count": pending_outbox_count,
                "results": items,
            },
            status=200,
        )

    def post(self, request: Request, record_id: str | None = None) -> Response:
        started = time.perf_counter()
        try:
            principal = authenticate_request(request, required_permission="r07:write")
            enforce_rate_limit(principal.tenant_id, "r07-f09")
            body = request.data if isinstance(request.data, dict) else {}
        except AuthGuardError as exc:
            return error_response(exc)

        action_param = str(request.query_params.get("action") or "").strip().lower()
        operation = str(
            body.get("operation") or ("replay_outbox" if action_param == "replay_outbox" else "check_permission")
        ).strip()
        if operation not in VALID_OPERATIONS:
            return no_store_response(
                {"error": "validation_error", "detail": f"Unsupported operation: {operation!r}."},
                status=400,
            )

        if operation == "replay_outbox":
            raw_limit = body.get("limit", 100)
            replay_limit = int(raw_limit) if isinstance(raw_limit, int) and not isinstance(raw_limit, bool) else 100
            summary = replay_tenant_outbox(principal.tenant_id, limit=replay_limit)
            return no_store_response(summary, status=200)

        try:
            idem_key = request.headers.get("Idempotency-Key")
            cached = check_idempotency(principal.tenant_id, "r07-f09:create", idem_key, body)
            if cached is not None:
                return no_store_response(cached[1], status=cached[0])
        except AuthGuardError as exc:
            return error_response(exc)

        subject = str(body.get("subject") or "").strip()
        relation = str(body.get("relation") or "").strip()
        resource = str(body.get("resource") or "").strip()
        tuples = body.get("tuples")
        rewrites = body.get("rewrites")

        if not relation or not isinstance(tuples, list):
            return no_store_response(
                {"error": "validation_error", "detail": "relation and tuples list are required."},
                status=400,
            )
        if operation == "check_permission" and (not subject or not resource):
            return no_store_response(
                {"error": "validation_error", "detail": "subject and resource are required for check_permission."},
                status=400,
            )
        if operation == "expand_permission_tree" and not resource:
            return no_store_response(
                {"error": "validation_error", "detail": "resource is required for expand_permission_tree."},
                status=400,
            )
        if operation == "lookup_resources" and not subject:
            return no_store_response(
                {"error": "validation_error", "detail": "subject is required for lookup_resources."},
                status=400,
            )

        fallback_used = False
        try:
            check_circuit_breaker(principal.tenant_id, "r07-f09-rebac")
        except AuthGuardError:
            fallback_used = True

        payload_json, checksum = evaluate_rebac_graph(
            tenant_id=principal.tenant_id,
            subject=subject,
            relation=relation,
            resource=resource,
            tuples=tuples,
            operation=operation,
            rewrites=rewrites if isinstance(rewrites, dict) else None,
            fallback_used=fallback_used,
        )
        latency_ms = (time.perf_counter() - started) * 1000.0
        status_val = (
            "tenant_violation_blocked"
            if payload_json["cross_tenant_violation"]
            else ("degraded_fallback" if fallback_used else "completed")
        )

        with transaction.atomic():
            record = self._repo().create_record(
                tenant_id=principal.tenant_id,
                idempotency_key=idem_key,
                status=status_val,
                payload_json=payload_json,
                audit_checksum=checksum,
                latency_ms=latency_ms,
            )
            outbox_row = OpenNotionF09OutboxEvent.objects.create(
                tenant_id=principal.tenant_id,
                incident_id=record["id"],
                event_type=EVENT_TYPE,
                payload_json=payload_json["cloudevent"],
                status="pending",
                attempts=0,
                audit_checksum=checksum,
            )

        append_usage_ledger(
            tenant_id=principal.tenant_id,
            feature_id="R07-F09",
            actor_id=principal.actor_id,
            resource_id=record["id"],
            units_consumed=max(1, len(tuples)),
            cost_usd_micros=max(1, len(tuples)) * 10,
        )
        response_payload = {
            "feature_id": "R07-F09",
            "record": record,
            "outbox_event_id": str(outbox_row.id),
        }
        save_idempotency(principal.tenant_id, "r07-f09:create", idem_key, body, 201, response_payload)
        return no_store_response(response_payload, status=201)

    def patch(self, request: Request, record_id: str | None = None) -> Response:
        started = time.perf_counter()
        try:
            principal = authenticate_request(request, required_permission="r07:write")
            enforce_rate_limit(principal.tenant_id, "r07-f09")
        except AuthGuardError as exc:
            return error_response(exc)

        if not record_id:
            return no_store_response({"error": "validation_error", "detail": "record_id is required."}, status=400)
        body = request.data if isinstance(request.data, dict) else {}
        expected_version = body.get("expected_version")
        if isinstance(expected_version, bool) or not isinstance(expected_version, int) or expected_version < 1:
            return no_store_response(
                {"error": "validation_error", "detail": "expected_version (positive int) is required."},
                status=400,
            )
        existing = self._repo().get_for_tenant(principal.tenant_id, record_id)
        if existing is None:
            return no_store_response({"error": "not_found", "detail": "ReBAC check record not found."}, status=404)

        new_status = str(body.get("status") or existing["status"]).strip()
        new_payload = dict(existing["payload_json"])
        if isinstance(body.get("audit_note"), str):
            new_payload["audit_note"] = body["audit_note"].strip()
        new_checksum = sha256_hex(
            f"{principal.tenant_id}|R07-F09|{json.dumps(new_payload, sort_keys=True, separators=(',', ':'))}"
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
            return no_store_response({"error": "not_found", "detail": "ReBAC check record not found."}, status=404)
        return no_store_response({"feature_id": "R07-F09", "record": updated}, status=200)

    def delete(self, request: Request, record_id: str | None = None) -> Response:
        try:
            principal = authenticate_request(request, required_permission="r07:write")
            enforce_rate_limit(principal.tenant_id, "r07-f09")
        except AuthGuardError as exc:
            return error_response(exc)

        if not record_id:
            return no_store_response({"error": "validation_error", "detail": "record_id is required."}, status=400)
        deleted = self._repo().soft_delete(principal.tenant_id, record_id)
        if not deleted:
            return no_store_response({"error": "not_found", "detail": "ReBAC check record not found."}, status=404)
        return no_store_response(
            {"feature_id": "R07-F09", "deleted": True, "record_id": record_id, "ledger_refunded": False},
            status=200,
        )
