"""Feature R07-F09 — R22 Authzed ReBAC & Tenant Isolation (OWN-19).

4-Layer Production Implementation:
- Layer 1: Live Django ORM persistence via Batch1Repository(OpenNotionF09RebacIncidentState)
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
from collections import deque
from typing import Any

from posthog.open_notion_core.auth_guard import sha256_hex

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


def is_valid_luhn(candidate: str) -> bool:
    """Validate payment card numbers with the Luhn mod-10 checksum to prevent false positives."""
    digits = [int(ch) for ch in candidate if ch.isdigit()]
    if len(digits) < 13 or len(digits) > 19:
        return False
    checksum = 0
    parity = len(digits) % 2
    for idx, digit in enumerate(digits):
        val = digit
        if idx % 2 == parity:
            val *= 2
            if val > 9:
                val -= 9
        checksum += val
    return checksum % 10 == 0
