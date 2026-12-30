"""Evaluate tenant-scoped relationship tuples and identify card number candidates."""

from __future__ import annotations

import json
from collections import deque
from collections.abc import Callable, Sequence
from typing import Any, TypeGuard

from posthog.dataclasses import frozen
from posthog.open_notion_core.auth_guard import sha256_hex

EVENT_TYPE = "com.strataiq.r07.r22_authzed_rebac_tenant_isolation.v1"
CONTRACT_ID = "OWN-19"
SCHEMA_VERSION = "contracts.auth.rebac.grpc.v1"
MAX_TRAVERSAL_DEPTH = 16
VALID_OPERATIONS: frozenset[str] = frozenset(
    {"check_permission", "expand_permission_tree", "lookup_resources", "replay_outbox"}
)


@frozen
class RelationEdge:
    relation: str
    subject: str


def _belongs_to_tenant(entity: str, tenant_id: str) -> bool:
    if ":" not in entity or not tenant_id:
        return False
    prefix = entity.split(":", 1)[0]
    return prefix == tenant_id


def _valid_edge_field(value: object) -> TypeGuard[str]:
    return isinstance(value, str) and bool(value) and value == value.strip()


def _build_adj(tuples: Sequence[object]) -> dict[str, list[RelationEdge]] | None:
    """Reject the entire graph if a malformed edge could hide a denial."""
    adj: dict[str, list[RelationEdge]] = {}
    for t in tuples:
        if not isinstance(t, dict):
            return None
        obj, rel, subj = t.get("object"), t.get("relation"), t.get("subject")
        if not (_valid_edge_field(obj) and _valid_edge_field(rel) and _valid_edge_field(subj)):
            return None
        adj.setdefault(obj, []).append(RelationEdge(relation=rel, subject=subj))
    return adj


def _direct_bfs_check(
    adj: dict[str, list[RelationEdge]],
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
        for edge in adj.get(curr, []):
            edge_rel, next_subj = edge.relation, edge.subject
            if edge_rel != relation:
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
    adj: dict[str, list[RelationEdge]],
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

    if relation not in rewrites:
        return _direct_bfs_check(adj, subject=subject, relation=relation, resource=resource)
    rule = rewrites[relation]
    if not isinstance(rule, dict):
        return False, []

    def resolve(child: str, target: str = resource) -> tuple[bool, list[str]]:
        return _check_with_rewrites(adj, rewrites, subject=subject, relation=child, resource=target, depth=depth + 1)

    rule_type = rule.get("type")
    if rule_type in ("union", "intersection"):
        return _combine_relations(rule, relation, resolve)
    if rule_type == "exclusion":
        base = rule.get("base")
        exclude = rule.get("exclude")
        if not _valid_relation(base) or not _valid_relation(exclude):
            return False, []
        allowed, path = resolve(str(base))
        if allowed and not resolve(str(exclude))[0]:
            return True, [f"exclusion({base}-{exclude})", *path]
    if rule_type == "arrow":
        return _resolve_arrow(rule, adj.get(resource, []), resource, resolve)
    return False, []


def _valid_relation(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _combine_relations(
    rule: dict[str, Any], relation: str, resolve: Callable[[str], tuple[bool, list[str]]]
) -> tuple[bool, list[str]]:
    children = rule.get("relations")
    if not isinstance(children, list) or not children or not all(_valid_relation(child) for child in children):
        return False, []
    union = rule["type"] == "union"
    combined = [f"intersection({relation})"]
    for child in children:
        allowed, path = resolve(child)
        if union and allowed:
            return True, [f"union({relation}->{child})", *path]
        if not union and not allowed:
            return False, []
        combined.extend(path)
    return (False, []) if union else (True, combined)


def _resolve_arrow(
    rule: dict[str, Any],
    edges: list[RelationEdge],
    resource: str,
    resolve: Callable[[str, str], tuple[bool, list[str]]],
) -> tuple[bool, list[str]]:
    tupleset = rule.get("tupleset")
    computed = rule.get("computed")
    if not _valid_relation(tupleset) or not _valid_relation(computed):
        return False, []
    for edge in edges:
        if edge.relation == tupleset:
            allowed, path = resolve(str(computed), edge.subject)
            if allowed:
                return True, [f"arrow({resource}--{tupleset}-->{edge.subject}#{computed})", *path]
    return False, []


def expand_permission_tree(
    adj: dict[str, list[RelationEdge]],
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
    for edge in adj.get(resource, []):
        edge_rel, next_subj = edge.relation, edge.subject
        if edge_rel != relation:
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
    tuples: Sequence[object],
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

    adj = _build_adj(tuples) if not cross_tenant_violation else None
    rewrite_map = rewrites if isinstance(rewrites, dict) else {}

    allowed = False
    resolution_path: list[str] = []
    permission_tree: dict[str, Any] | None = None
    accessible_resources: list[str] = []

    if adj is not None:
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
    if any(ch not in "0123456789- " for ch in candidate):
        return False
    digits = [int(ch) for ch in candidate if ch.isdecimal()]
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
