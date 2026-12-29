"""Bounded DAG compilation and version-bound trace checkpoints."""

from __future__ import annotations

import os
import json
import base64
import hashlib
from collections import deque
from collections.abc import Iterator
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from posthog.open_notion_core.feature_results import Result


class TraceKeyUnavailable(Exception):
    """The dedicated trace key is unavailable or invalid."""


MAX_SPANS_PER_TRACE = 256
EVENT_TYPE = "com.strataiq.r07.llm_trace_agentic_span_explorer.v1"


def validate_span_dag(spans: list[dict[str, Any]]) -> list[str]:
    """Validate bounded-complexity span DAG via Kahn's topological sort; raises ValueError on cycles."""
    if not isinstance(spans, list) or not spans or len(spans) > MAX_SPANS_PER_TRACE:
        raise ValueError(f"spans must contain between 1 and {MAX_SPANS_PER_TRACE} entries.")
    span_ids: set[str] = set()
    adjacency: dict[str, list[str]] = {}
    in_degree: dict[str, int] = {}
    for sp in spans:
        if not isinstance(sp, dict):
            raise ValueError("Each span must be an object.")
        sid = sp.get("span_id")
        if not isinstance(sid, str) or not sid.strip() or sid != sid.strip() or len(sid) > 128:
            raise ValueError("Every span must include a non-empty string span_id.")
        if sid in span_ids:
            raise ValueError(f"Duplicate span_id '{sid}'.")
        span_ids.add(sid)
        adjacency[sid] = []
        in_degree[sid] = 0

    for sp in spans:
        sid = sp["span_id"]
        parent = sp.get("parent_span_id")
        if parent is not None:
            if not isinstance(parent, str) or parent not in span_ids:
                raise ValueError("Unknown parent_span_id.")
            pid = parent
            if pid == sid:
                raise ValueError(f"Cycle detected: span '{sid}' cannot be its own parent.")
            adjacency[pid].append(sid)
            in_degree[sid] += 1

    queue: deque[str] = deque(sorted(sid for sid, deg in in_degree.items() if deg == 0))
    order: list[str] = []
    while queue:
        node = queue.popleft()
        order.append(node)
        for nxt in sorted(adjacency[node]):
            in_degree[nxt] -= 1
            if in_degree[nxt] == 0:
                queue.append(nxt)

    if len(order) != len(span_ids):
        raise ValueError("Cycle detected in agentic span DAG.")
    return order


def seal_sensitive_payload_aes256gcm(payload: dict[str, Any], *, tenant_id: str) -> dict[str, str]:
    """Encrypt sensitive span metadata using real AES-256-GCM keyed from validated env secret."""
    raw = os.environ.get("OPEN_NOTION_TRACE_ENCRYPTION_KEY", "")
    try:
        key = base64.b64decode(raw, validate=True)
    except ValueError as exc:
        raise TraceKeyUnavailable from exc
    if len(key) != 32 or raw == os.environ.get("OPEN_NOTION_SIGNING_SECRET"):
        raise TraceKeyUnavailable
    nonce = os.urandom(12)
    plaintext = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, f"open-notion-r07-f01:{tenant_id}".encode())
    return {
        "alg": "AES-256-GCM",
        "nonce_b64": base64.urlsafe_b64encode(nonce).decode("ascii"),
        "ciphertext_b64": base64.urlsafe_b64encode(ciphertext).decode("ascii"),
    }


def compile_trace_payload(
    *,
    tenant_id: str,
    trace_name: str,
    spans: list[dict[str, Any]],
    encrypt_metadata: bool = False,
    fallback_used: bool = False,
) -> Result:
    """Compile deterministic span DAG state, SHA-256 audit checksum, and CloudEvents 1.0 envelope."""
    if not isinstance(trace_name, str) or not trace_name.strip() or len(trace_name) > 128:
        raise ValueError("Invalid trace name.")
    if type(encrypt_metadata) is not bool:
        raise ValueError("encrypt_metadata must be a boolean.")
    topo_order = validate_span_dag(spans)
    by_id = {span["span_id"]: span for span in spans}
    checkpoints: list[dict[str, Any]] = []
    digest = hashlib.sha256(json.dumps([tenant_id, trace_name, EVENT_TYPE]).encode())
    for index, sid in enumerate(topo_order, start=1):
        span = by_id[sid]
        for field in ("tokens", "cost_usd_micros"):
            value = span.get(field, 0)
            if type(value) is not int or not 0 <= value < 2**63:
                raise ValueError(f"Invalid {field}.")
        duration = span.get("duration_ms", 0)
        if type(duration) not in (int, float) or not 0 <= duration <= 1e12:
            raise ValueError("Invalid duration_ms.")
        digest.update(json.dumps(span, sort_keys=True, separators=(",", ":"), allow_nan=False).encode())
        checkpoints.append({"position": index, "checksum": digest.hexdigest()})
    total_tokens = sum(max(0, int(sp.get("tokens", 0))) for sp in spans)
    total_cost_micros = sum(max(0, int(sp.get("cost_usd_micros", 0))) for sp in spans)
    total_duration_ms = round(sum(max(0.0, float(sp.get("duration_ms", 0.0))) for sp in spans), 3)

    if max(total_tokens, total_cost_micros) >= 2**63:
        raise ValueError("Trace exceeds accounting limits.")
    core_state: dict[str, Any] = {
        "checkpoints": checkpoints,
        "schema_version": 1,
        "feature_id": "R07-F01",
        "trace_name": trace_name,
        "topological_span_order": topo_order,
        "span_count": len(spans),
        "total_tokens": total_tokens,
        "total_cost_usd_micros": total_cost_micros,
        "total_duration_ms": total_duration_ms,
        "fallback_used": fallback_used,
    }
    if encrypt_metadata:
        core_state["sealed_envelope"] = seal_sensitive_payload_aes256gcm({"spans": spans}, tenant_id=tenant_id)
    else:
        core_state["spans"] = spans

    # Keep replay identity independent of the fresh AEAD nonce used for each envelope.
    digest.update(json.dumps([encrypt_metadata, fallback_used]).encode())
    checksum = digest.hexdigest()
    core_state["cloudevent"] = {
        "specversion": "1.0",
        "id": checksum,
        "type": EVENT_TYPE,
        "source": f"/open-notion/{tenant_id}/r07-f01",
        "subject": trace_name,
        "datacontenttype": "application/json",
        "data": {"span_count": len(spans), "total_tokens": total_tokens, "audit_checksum": checksum},
    }
    return Result(core_state, checksum, total_tokens, total_cost_micros)


def resume_progress(record: dict[str, Any], last_event_id: str = "") -> Iterator[dict[str, Any]]:
    """Only resume a persisted checkpoint from this record and version."""
    steps = record["payload_json"]["checkpoints"]
    start = 0
    if last_event_id:
        for step in steps:
            if last_event_id == event_id(record, step):
                start = step["position"]
                break
        else:
            raise ValueError("Checkpoint is stale or belongs to another trace.")
    yield from steps[start:]


def event_id(record: dict[str, Any], step: dict[str, Any]) -> str:
    return f"{record['id']}:{record['version']}:{step['position']}:{step['checksum']}"
