"""Bounded telemetry sampling and OTLP conversion with independent usage totals."""

import json
import math
import hashlib
from typing import Any

from posthog.open_notion_core.feature_results import Result, Row

EVENT_TYPE = "com.strataiq.r07.r07_telemetry_error_usage_metering_hook.v1"
MAX_PENDING = 4096


def _natural(value: Any, maximum: int = 2**63 - 1) -> int:
    if type(value) is not int or not 0 <= value <= maximum:
        raise ValueError("Invalid nonnegative integer.")
    return value


def _trace(trace: Row, latency: float, anomaly: int) -> Row:
    if not isinstance(trace, dict) or not isinstance(trace.get("trace_id"), str):
        raise ValueError("Expected a trace ID.")
    name = trace["trace_id"]
    duration = trace.get("duration_ms", 0)
    error = trace.get("is_error", False)
    cost = _natural(trace.get("cost_usd_micros", 0))
    if not 1 <= len(name) <= 128 or type(error) is not bool or type(duration) not in (int, float):
        raise ValueError("Invalid trace fields.")
    if not math.isfinite(duration) or not 0 <= duration <= 86400000:
        raise ValueError("Invalid trace duration.")
    reason = "head_baseline"
    if error:
        reason = "tail_error"
    elif duration >= latency:
        reason = "tail_high_latency"
    elif cost >= anomaly:
        reason = "tail_cost_anomaly"
    return {"trace_id": name, "duration_ms": duration, "reason": reason, "cost_usd_micros": cost}


def sample_telemetry_window(
    *,
    tenant_id: str,
    service_name: str,
    traces: list[Row],
    baseline_sample_bps: int = 1000,
    high_latency_ms: float = 500.0,
    cost_anomaly_micros: int = 50_000,
    fallback_used: bool = False,
    capacity: int = MAX_PENDING,
    identity: str = "",
) -> Result:
    if not isinstance(service_name, str) or not 0 < len(service_name.strip()) <= 128:
        raise ValueError("Invalid service name.")
    if not isinstance(traces, list) or not 0 < len(traces) <= MAX_PENDING:
        raise ValueError("Invalid trace window.")
    _natural(baseline_sample_bps, 10000)
    _natural(cost_anomaly_micros)
    _natural(capacity, MAX_PENDING)
    if type(high_latency_ms) not in (int, float) or not 0 <= high_latency_ms <= 86400000:
        raise ValueError("Invalid latency threshold.")
    critical: list[Row] = []
    normal: list[Row] = []
    total = 0
    seen: set[str] = set()
    for raw in traces:
        trace = _trace(raw, high_latency_ms, cost_anomaly_micros)
        name = trace["trace_id"]
        if name in seen:
            raise ValueError("Duplicate trace.")
        seen.add(name)
        total = _natural(total + trace["cost_usd_micros"])
        if trace["reason"] != "head_baseline":
            critical.append(trace)
        else:
            seed = hashlib.sha256(f"{tenant_id}:{name}".encode()).digest()
            if int.from_bytes(seed[:4], "big") % 10000 < baseline_sample_bps:
                normal.append(trace)
    if len(critical) > capacity:
        raise BufferError("Critical traces need more capacity. Retry the original batch.")
    kept = critical + normal[: capacity - len(critical)]
    payload: Row = {
        "contract_id": "OWN-14",
        "schema_version": "contracts.telemetry.otel.v1",
        "service_name": service_name,
        "total_traces": len(traces),
        "total_cost_usd_micros": total,
        "kept_count": len(kept),
        "dropped_count": len(traces) - len(kept),
        "overflow_count": len(critical) + len(normal) - len(kept),
        "error_traces_preserved": sum(t["reason"] == "tail_error" for t in kept),
        "kept_traces": kept,
        "fallback_used": fallback_used,
        "export_state": "pending" if kept else "empty",
    }
    raw_digest = json.dumps([tenant_id, identity, traces, payload], sort_keys=True, allow_nan=False)
    digest = hashlib.sha256(raw_digest.encode()).hexdigest()
    payload["cloudevent"] = {
        "id": digest,
        "specversion": "1.0",
        "type": EVENT_TYPE,
        "source": f"/open-notion/{tenant_id}/r07-f11",
        "subject": service_name,
        "data": {"audit_checksum": digest, "total_traces": len(traces), "kept_count": len(kept)},
    }
    return Result(payload, digest, len(traces), total)


def otlp_window(tenant: str, payload: Row, start_ns: int) -> Row:
    spans = []
    for trace in payload["kept_traces"]:
        identity = hashlib.sha256(f"{tenant}:{trace['trace_id']}".encode()).hexdigest()
        spans.append(
            {
                "traceId": identity[:32],
                "spanId": identity[32:48],
                "name": payload["service_name"],
                "kind": 1,
                "startTimeUnixNano": str(start_ns),
                "endTimeUnixNano": str(start_ns + int(trace["duration_ms"] * 1000000)),
                "status": {"code": 2 if trace["reason"] == "tail_error" else 1},
                "attributes": [{"key": "sampling.reason", "value": {"stringValue": trace["reason"]}}],
            }
        )
    attributes = [
        {"key": "service.name", "value": {"stringValue": payload["service_name"]}},
        {"key": "tenant.id", "value": {"stringValue": tenant}},
    ]
    return {"resourceSpans": [{"resource": {"attributes": attributes}, "scopeSpans": [{"spans": spans}]}]}
