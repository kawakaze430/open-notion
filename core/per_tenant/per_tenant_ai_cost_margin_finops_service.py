from __future__ import annotations

import os
import json
import time
import uuid
import asyncio
import hashlib
import threading
from collections import OrderedDict, deque
from collections.abc import AsyncIterator, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any, Protocol

from core.per_tenant.per_tenant_ai_cost_margin_finops_schema import (
    ALLOWED_STATE_TRANSITIONS,
    DEFAULT_COMPACTION_THRESHOLD,
    DOMAIN_EVENT_TYPE,
    GENESIS_AUDIT_CHECKSUM,
    MAX_PAYLOAD_BYTES,
    OTEL_BUFFER_CAPACITY,
    BinaryFrameEnvelope,
    BinaryFrameType,
    ChecksumVerificationError,
    DomainEventEnvelope,
    FinOpsCompactedSnapshot,
    FinOpsDeltaEntry,
    FinOpsError,
    FinOpsSyncRequest,
    FinOpsSyncResponse,
    FlagEvalRequestV1,
    FlagEvalResultV1,
    IdempotencyConflictError,
    InvalidStateTransitionError,
    ModelCostBreakdown,
    OpenNotionCoreF03StateRecord,
    OTelTelemetrySpanV1,
    ReconnectCatchupRequest,
    ReconnectCatchupResponse,
    RecordNotFoundError,
    SSEProgressEvent,
    StateStatus,
    StateTransitionRecord,
    TenantAuthorizationError,
)

MAX_IDEMPOTENCY_LOCKS = 4096
DEFAULT_TAIL_CAPACITY = 2000


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


def compute_payload_sha256(payload: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def compute_audit_checksum(
    prev_checksum: str,
    tenant_id: str,
    record_id: str,
    status: StateStatus,
    payload_sha256: str,
    version: int,
) -> str:
    material = f"{prev_checksum}|{tenant_id}|{record_id}|{status.value}|{payload_sha256}|{version}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def compute_snapshot_checksum(snapshot_dict: Mapping[str, Any]) -> str:
    filtered = {k: v for k, v in snapshot_dict.items() if k != "snapshot_checksum"}
    return hashlib.sha256(canonical_json(filtered).encode("utf-8")).hexdigest()


def verify_audit_chain(record: OpenNotionCoreF03StateRecord) -> None:
    if not record.transitions:
        raise ChecksumVerificationError(
            "Audit transition chain is empty",
            correlation_id=record.correlation_id,
            details={"record_id": record.id},
        )

    request_payload = record.payload_json.get("request")
    if not isinstance(request_payload, Mapping):
        raise ChecksumVerificationError(
            "State record payload_json is missing 'request' mapping",
            correlation_id=record.correlation_id,
            details={"record_id": record.id},
        )

    recomputed_payload_sha = compute_payload_sha256(request_payload)
    if recomputed_payload_sha != record.payload_sha256:
        raise ChecksumVerificationError(
            "State record payload_sha256 does not match request payload",
            correlation_id=record.correlation_id,
            details={
                "record_id": record.id,
                "expected": recomputed_payload_sha,
                "actual": record.payload_sha256,
            },
        )

    expected_prev = GENESIS_AUDIT_CHECKSUM
    previous_status: StateStatus | None = None
    for idx, transition in enumerate(record.transitions, start=1):
        if transition.from_status != previous_status:
            raise ChecksumVerificationError(
                f"Transition {idx} from_status mismatch",
                correlation_id=record.correlation_id,
                details={
                    "record_id": record.id,
                    "step": idx,
                    "expected_from": previous_status.value if previous_status else None,
                    "actual_from": transition.from_status.value if transition.from_status else None,
                },
            )
        if previous_status is not None and transition.to_status not in ALLOWED_STATE_TRANSITIONS[previous_status]:
            raise ChecksumVerificationError(
                f"Transition {idx} from {previous_status.value} to {transition.to_status.value} is illegal",
                correlation_id=record.correlation_id,
                details={"record_id": record.id, "step": idx},
            )
        if transition.previous_audit_checksum != expected_prev:
            raise ChecksumVerificationError(
                f"Transition {idx} previous_audit_checksum mismatch",
                correlation_id=record.correlation_id,
                details={
                    "record_id": record.id,
                    "step": idx,
                    "expected": expected_prev,
                    "actual": transition.previous_audit_checksum,
                },
            )
        expected_checksum = compute_audit_checksum(
            expected_prev,
            record.tenant_id,
            record.id,
            transition.to_status,
            record.payload_sha256,
            idx,
        )
        if transition.audit_checksum != expected_checksum:
            raise ChecksumVerificationError(
                f"Transition {idx} audit_checksum mismatch",
                correlation_id=record.correlation_id,
                details={
                    "record_id": record.id,
                    "step": idx,
                    "expected": expected_checksum,
                    "actual": transition.audit_checksum,
                },
            )
        expected_prev = transition.audit_checksum
        previous_status = transition.to_status

    last_transition = record.transitions[-1]
    if record.version != len(record.transitions):
        raise ChecksumVerificationError(
            "Record version does not match transition count",
            correlation_id=record.correlation_id,
            details={"record_id": record.id, "version": record.version, "transitions": len(record.transitions)},
        )
    if record.status != last_transition.to_status:
        raise ChecksumVerificationError(
            "Record status does not match final transition status",
            correlation_id=record.correlation_id,
            details={"record_id": record.id, "status": record.status.value},
        )
    if record.audit_checksum != last_transition.audit_checksum:
        raise ChecksumVerificationError(
            "Record audit_checksum does not match final transition checksum",
            correlation_id=record.correlation_id,
            details={"record_id": record.id},
        )
    if record.previous_audit_checksum != last_transition.previous_audit_checksum:
        raise ChecksumVerificationError(
            "Record previous_audit_checksum does not match final transition",
            correlation_id=record.correlation_id,
            details={"record_id": record.id},
        )

    snapshot_data = record.payload_json.get("snapshot")
    if not isinstance(snapshot_data, Mapping):
        raise ChecksumVerificationError(
            "State record payload_json is missing 'snapshot' mapping",
            correlation_id=record.correlation_id,
            details={"record_id": record.id},
        )
    expected_snapshot_checksum = compute_snapshot_checksum(snapshot_data)
    snapshot_checksum = snapshot_data.get("snapshot_checksum")
    if snapshot_checksum != expected_snapshot_checksum:
        raise ChecksumVerificationError(
            "Snapshot checksum verification failed",
            correlation_id=record.correlation_id,
            details={
                "record_id": record.id,
                "expected": expected_snapshot_checksum,
                "actual": snapshot_checksum,
            },
        )

    domain_event_data = record.payload_json.get("domain_event")
    if not isinstance(domain_event_data, Mapping):
        raise ChecksumVerificationError(
            "State record payload_json is missing 'domain_event' mapping",
            correlation_id=record.correlation_id,
            details={"record_id": record.id},
        )
    if domain_event_data.get("tenant_id") != record.tenant_id:
        raise ChecksumVerificationError(
            "Domain event tenant_id does not match record tenant_id",
            correlation_id=record.correlation_id,
            details={
                "record_id": record.id,
                "expected": record.tenant_id,
                "actual": domain_event_data.get("tenant_id"),
            },
        )
    if domain_event_data.get("record_id") != record.id:
        raise ChecksumVerificationError(
            "Domain event record_id does not match record id",
            correlation_id=record.correlation_id,
            details={
                "record_id": record.id,
                "expected": record.id,
                "actual": domain_event_data.get("record_id"),
            },
        )
    event_payload = domain_event_data.get("payload")
    if not isinstance(event_payload, Mapping) or event_payload.get("audit_checksum") != record.audit_checksum:
        raise ChecksumVerificationError(
            "Domain event audit_checksum does not match record audit_checksum",
            correlation_id=record.correlation_id,
            details={
                "record_id": record.id,
                "expected": record.audit_checksum,
                "actual": event_payload.get("audit_checksum") if isinstance(event_payload, Mapping) else None,
            },
        )
    event_snapshot_checksum = event_payload.get("snapshot_checksum")
    if (
        event_snapshot_checksum is not None
        and snapshot_checksum is not None
        and event_snapshot_checksum != snapshot_checksum
    ):
        raise ChecksumVerificationError(
            "Domain event snapshot_checksum does not match snapshot checksum",
            correlation_id=record.correlation_id,
            details={
                "record_id": record.id,
                "expected": snapshot_checksum,
                "actual": event_snapshot_checksum,
            },
        )


class VectorClock:
    @staticmethod
    def merge(a: Mapping[str, int], b: Mapping[str, int]) -> dict[str, int]:
        keys = sorted(set(a.keys()) | set(b.keys()))
        return {k: max(a.get(k, 0), b.get(k, 0)) for k in keys}

    @staticmethod
    def increment(vc: Mapping[str, int], node_id: str) -> dict[str, int]:
        merged = {k: vc[k] for k in sorted(vc.keys())}
        merged[node_id] = merged.get(node_id, 0) + 1
        return {k: merged[k] for k in sorted(merged.keys())}

    @staticmethod
    def happens_before(a: Mapping[str, int], b: Mapping[str, int]) -> bool:
        keys = set(a.keys()) | set(b.keys())
        strictly_less = False
        for key in keys:
            a_val = a.get(key, 0)
            b_val = b.get(key, 0)
            if a_val > b_val:
                return False
            if a_val < b_val:
                strictly_less = True
        return strictly_less

    @staticmethod
    def is_concurrent(a: Mapping[str, int], b: Mapping[str, int]) -> bool:
        keys = set(a.keys()) | set(b.keys())
        equal = all(a.get(k, 0) == b.get(k, 0) for k in keys)
        if equal:
            return False
        return not VectorClock.happens_before(a, b) and not VectorClock.happens_before(b, a)

    @staticmethod
    def tick_lamport(local: int, incoming: int) -> int:
        return max(local, incoming) + 1


@dataclass
class _ModelAccumulator:
    delta_count: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: Decimal = field(default_factory=lambda: Decimal("0"))
    revenue_usd: Decimal = field(default_factory=lambda: Decimal("0"))

    def add(self, delta: FinOpsDeltaEntry) -> None:
        self.delta_count += 1
        self.input_tokens += delta.input_tokens
        self.output_tokens += delta.output_tokens
        self.cost_usd += Decimal(str(delta.cost_usd))
        self.revenue_usd += Decimal(str(delta.revenue_usd))

    def copy(self) -> _ModelAccumulator:
        return _ModelAccumulator(
            delta_count=self.delta_count,
            input_tokens=self.input_tokens,
            output_tokens=self.output_tokens,
            cost_usd=self.cost_usd,
            revenue_usd=self.revenue_usd,
        )


@dataclass
class _TenantClockState:
    lamport_clock: int = 0
    vector_clock: dict[str, int] = field(default_factory=dict)

    def copy(self) -> _TenantClockState:
        return _TenantClockState(
            lamport_clock=self.lamport_clock,
            vector_clock=dict(self.vector_clock),
        )


@dataclass
class _CompactedBaseState:
    total_deltas: int = 0
    total_input_tokens: int = 0
    total_output_tokens: int = 0
    total_cost_usd: Decimal = field(default_factory=lambda: Decimal("0"))
    total_revenue_usd: Decimal = field(default_factory=lambda: Decimal("0"))
    per_model: dict[tuple[str, str], _ModelAccumulator] = field(default_factory=dict)

    def fold(self, delta: FinOpsDeltaEntry) -> None:
        self.total_deltas += 1
        self.total_input_tokens += delta.input_tokens
        self.total_output_tokens += delta.output_tokens
        self.total_cost_usd += Decimal(str(delta.cost_usd))
        self.total_revenue_usd += Decimal(str(delta.revenue_usd))
        model_key = (delta.model_id, delta.provider)
        acc = self.per_model.get(model_key)
        if acc is None:
            acc = _ModelAccumulator()
            self.per_model[model_key] = acc
        acc.add(delta)

    def copy(self) -> _CompactedBaseState:
        return _CompactedBaseState(
            total_deltas=self.total_deltas,
            total_input_tokens=self.total_input_tokens,
            total_output_tokens=self.total_output_tokens,
            total_cost_usd=self.total_cost_usd,
            total_revenue_usd=self.total_revenue_usd,
            per_model={k: v.copy() for k, v in self.per_model.items()},
        )


@dataclass
class _TenantReconcilerBackup:
    deltas: dict[str, FinOpsDeltaEntry] | None
    seen_ids: set[str] | None
    clock_state: _TenantClockState | None
    compacted_count: int | None
    compacted_base: _CompactedBaseState | None
    tail: list[FinOpsDeltaEntry] | None


def _causal_sort_key(delta: FinOpsDeltaEntry) -> tuple[int, str, str]:
    return (delta.lamport_clock, delta.node_id, delta.delta_id)


def _round_usd(value: Decimal) -> float:
    return round(float(value), 6)


def _compute_margin_pct(margin_usd: float, revenue_usd: float) -> float:
    if revenue_usd <= 0.0:
        return 0.0
    return round((margin_usd / revenue_usd) * 100.0, 4)


class ConflictFreeDeltaReconciler:
    """Thread-safe per-tenant CRDT G-Set reconciler with deterministic snapshot compaction."""

    def __init__(
        self,
        *,
        compaction_threshold: int = DEFAULT_COMPACTION_THRESHOLD,
        tail_capacity: int = DEFAULT_TAIL_CAPACITY,
    ) -> None:
        self._lock = threading.RLock()
        self._compaction_threshold = max(1, compaction_threshold)
        self._tail_capacity = max(self._compaction_threshold, tail_capacity)
        self._tenant_deltas: dict[str, dict[str, FinOpsDeltaEntry]] = {}
        self._tenant_seen_ids: dict[str, set[str]] = {}
        self._tenant_clocks: dict[str, _TenantClockState] = {}
        self._tenant_compacted_counts: dict[str, int] = {}
        self._tenant_compacted_base: dict[str, _CompactedBaseState] = {}
        self._tenant_tail: dict[str, list[FinOpsDeltaEntry]] = {}

    def snapshot_tenant_state(self, tenant_id: str) -> _TenantReconcilerBackup:
        with self._lock:
            deltas = self._tenant_deltas.get(tenant_id)
            seen_ids = self._tenant_seen_ids.get(tenant_id)
            clock_state = self._tenant_clocks.get(tenant_id)
            compacted_count = self._tenant_compacted_counts.get(tenant_id)
            compacted_base = self._tenant_compacted_base.get(tenant_id)
            tail = self._tenant_tail.get(tenant_id)
            return _TenantReconcilerBackup(
                deltas=dict(deltas) if deltas is not None else None,
                seen_ids=set(seen_ids) if seen_ids is not None else None,
                clock_state=clock_state.copy() if clock_state is not None else None,
                compacted_count=compacted_count,
                compacted_base=compacted_base.copy() if compacted_base is not None else None,
                tail=list(tail) if tail is not None else None,
            )

    def restore_tenant_state(self, tenant_id: str, backup: _TenantReconcilerBackup) -> None:
        with self._lock:
            if backup.deltas is None:
                self._tenant_deltas.pop(tenant_id, None)
            else:
                self._tenant_deltas[tenant_id] = dict(backup.deltas)
            if backup.seen_ids is None:
                self._tenant_seen_ids.pop(tenant_id, None)
            else:
                self._tenant_seen_ids[tenant_id] = set(backup.seen_ids)
            if backup.clock_state is None:
                self._tenant_clocks.pop(tenant_id, None)
            else:
                self._tenant_clocks[tenant_id] = backup.clock_state.copy()
            if backup.compacted_count is None:
                self._tenant_compacted_counts.pop(tenant_id, None)
            else:
                self._tenant_compacted_counts[tenant_id] = backup.compacted_count
            if backup.compacted_base is None:
                self._tenant_compacted_base.pop(tenant_id, None)
            else:
                self._tenant_compacted_base[tenant_id] = backup.compacted_base.copy()
            if backup.tail is None:
                self._tenant_tail.pop(tenant_id, None)
            else:
                self._tenant_tail[tenant_id] = list(backup.tail)

    def apply_deltas(
        self,
        tenant_id: str,
        deltas: Sequence[FinOpsDeltaEntry],
        *,
        force_compact: bool = False,
        enable_compaction: bool = True,
    ) -> tuple[FinOpsCompactedSnapshot, list[FinOpsDeltaEntry]]:
        with self._lock:
            active_deltas = self._tenant_deltas.setdefault(tenant_id, {})
            seen_ids = self._tenant_seen_ids.setdefault(tenant_id, set())
            clock_state = self._tenant_clocks.setdefault(tenant_id, _TenantClockState())
            tail = self._tenant_tail.setdefault(tenant_id, [])

            newly_applied: list[FinOpsDeltaEntry] = []
            for delta in deltas:
                if delta.delta_id in seen_ids:
                    continue
                seen_ids.add(delta.delta_id)
                active_deltas[delta.delta_id] = delta
                newly_applied.append(delta)
                tail.append(delta)

                if delta.lamport_clock > clock_state.lamport_clock:
                    clock_state.lamport_clock = delta.lamport_clock
                merged_vc = VectorClock.merge(clock_state.vector_clock, delta.vector_clock)
                node_clock = max(
                    merged_vc.get(delta.node_id, 0),
                    delta.vector_clock.get(delta.node_id, delta.lamport_clock),
                )
                merged_vc[delta.node_id] = node_clock
                clock_state.vector_clock = {k: merged_vc[k] for k in sorted(merged_vc.keys())}

            if newly_applied:
                tail.sort(key=_causal_sort_key)
                if len(tail) > self._tail_capacity:
                    del tail[: len(tail) - self._tail_capacity]

            should_compact = (
                enable_compaction
                and bool(active_deltas)
                and (force_compact or len(active_deltas) >= self._compaction_threshold)
            )
            if should_compact:
                self._compact_locked(tenant_id)

            snapshot = self._build_snapshot_locked(tenant_id)
            newly_applied.sort(key=_causal_sort_key)
            return snapshot, newly_applied

    def _compact_locked(self, tenant_id: str) -> None:
        active_deltas = self._tenant_deltas.get(tenant_id)
        if not active_deltas:
            return
        base = self._tenant_compacted_base.setdefault(tenant_id, _CompactedBaseState())
        ordered = sorted(active_deltas.values(), key=_causal_sort_key)
        for delta in ordered:
            base.fold(delta)
        self._tenant_compacted_counts[tenant_id] = self._tenant_compacted_counts.get(tenant_id, 0) + len(ordered)
        active_deltas.clear()

    def _build_snapshot_locked(self, tenant_id: str) -> FinOpsCompactedSnapshot:
        active_deltas = self._tenant_deltas.get(tenant_id, {})
        base = self._tenant_compacted_base.get(tenant_id, _CompactedBaseState())
        clock_state = self._tenant_clocks.get(tenant_id, _TenantClockState())
        compacted_count = self._tenant_compacted_counts.get(tenant_id, 0)

        total_deltas_applied = base.total_deltas
        total_input_tokens = base.total_input_tokens
        total_output_tokens = base.total_output_tokens
        total_cost_dec = base.total_cost_usd
        total_revenue_dec = base.total_revenue_usd

        per_model: dict[tuple[str, str], _ModelAccumulator] = {k: v.copy() for k, v in base.per_model.items()}

        for delta in sorted(active_deltas.values(), key=_causal_sort_key):
            total_deltas_applied += 1
            total_input_tokens += delta.input_tokens
            total_output_tokens += delta.output_tokens
            total_cost_dec += Decimal(str(delta.cost_usd))
            total_revenue_dec += Decimal(str(delta.revenue_usd))
            model_key = (delta.model_id, delta.provider)
            acc = per_model.get(model_key)
            if acc is None:
                acc = _ModelAccumulator()
                per_model[model_key] = acc
            acc.add(delta)

        total_cost_usd = _round_usd(total_cost_dec)
        total_revenue_usd = _round_usd(total_revenue_dec)
        gross_margin_usd = round(total_revenue_usd - total_cost_usd, 6)
        gross_margin_pct = _compute_margin_pct(gross_margin_usd, total_revenue_usd)

        breakdown: list[ModelCostBreakdown] = []
        for (model_id, provider), acc in sorted(per_model.items()):
            model_cost = _round_usd(acc.cost_usd)
            model_revenue = _round_usd(acc.revenue_usd)
            model_margin = round(model_revenue - model_cost, 6)
            model_margin_pct = _compute_margin_pct(model_margin, model_revenue)
            breakdown.append(
                ModelCostBreakdown(
                    model_id=model_id,
                    provider=provider,
                    delta_count=acc.delta_count,
                    input_tokens=acc.input_tokens,
                    output_tokens=acc.output_tokens,
                    cost_usd=model_cost,
                    revenue_usd=model_revenue,
                    gross_margin_usd=model_margin,
                    gross_margin_pct=model_margin_pct,
                )
            )

        snapshot_body: dict[str, Any] = {
            "tenant_id": tenant_id,
            "lamport_clock": clock_state.lamport_clock,
            "vector_clock": {k: clock_state.vector_clock[k] for k in sorted(clock_state.vector_clock.keys())},
            "total_deltas_applied": total_deltas_applied,
            "compacted_delta_count": compacted_count,
            "total_input_tokens": total_input_tokens,
            "total_output_tokens": total_output_tokens,
            "total_cost_usd": total_cost_usd,
            "total_revenue_usd": total_revenue_usd,
            "gross_margin_usd": gross_margin_usd,
            "gross_margin_pct": gross_margin_pct,
            "per_model_breakdown": [item.model_dump(mode="json") for item in breakdown],
        }
        snapshot_checksum = compute_snapshot_checksum(snapshot_body)
        return FinOpsCompactedSnapshot(
            tenant_id=tenant_id,
            lamport_clock=clock_state.lamport_clock,
            vector_clock=dict(snapshot_body["vector_clock"]),
            total_deltas_applied=total_deltas_applied,
            compacted_delta_count=compacted_count,
            total_input_tokens=total_input_tokens,
            total_output_tokens=total_output_tokens,
            total_cost_usd=total_cost_usd,
            total_revenue_usd=total_revenue_usd,
            gross_margin_usd=gross_margin_usd,
            gross_margin_pct=gross_margin_pct,
            per_model_breakdown=breakdown,
            snapshot_checksum=snapshot_checksum,
        )

    def get_snapshot(self, tenant_id: str) -> FinOpsCompactedSnapshot:
        with self._lock:
            return self._build_snapshot_locked(tenant_id)

    def get_reconnect_catchup(
        self,
        tenant_id: str,
        since_lamport: int = 0,
        client_vector_clock: Mapping[str, int] | None = None,
        limit: int = 500,
    ) -> ReconnectCatchupResponse:
        client_vc = dict(client_vector_clock) if client_vector_clock is not None else {}
        with self._lock:
            snapshot = self._build_snapshot_locked(tenant_id)
            tail = self._tenant_tail.get(tenant_id, [])
            active_deltas = self._tenant_deltas.get(tenant_id, {})

            candidates_by_id: dict[str, FinOpsDeltaEntry] = {d.delta_id: d for d in tail}
            for delta_id, delta in active_deltas.items():
                candidates_by_id[delta_id] = delta

            ordered_candidates = sorted(candidates_by_id.values(), key=_causal_sort_key)
            if client_vc:
                matching: list[FinOpsDeltaEntry] = [
                    d
                    for d in ordered_candidates
                    if d.vector_clock.get(d.node_id, d.lamport_clock) > client_vc.get(d.node_id, 0)
                ]
            else:
                matching = [d for d in ordered_candidates if d.lamport_clock > since_lamport]
            missed = matching[:limit]
            catchup_complete = len(matching) <= limit
            return ReconnectCatchupResponse(
                tenant_id=tenant_id,
                from_lamport=since_lamport,
                current_lamport=snapshot.lamport_clock,
                vector_clock=dict(snapshot.vector_clock),
                missed_deltas=missed,
                snapshot=snapshot,
                catchup_complete=catchup_complete,
            )


class BoundedOTelSpanBuffer:
    """Thread-safe bounded ring buffer for OpenTelemetry v1 spans."""

    def __init__(self, capacity: int = OTEL_BUFFER_CAPACITY) -> None:
        self._capacity = max(1, capacity)
        self._lock = threading.Lock()
        self._spans: deque[OTelTelemetrySpanV1] = deque(maxlen=self._capacity)

    @property
    def capacity(self) -> int:
        return self._capacity

    def record(self, span: OTelTelemetrySpanV1) -> None:
        with self._lock:
            self._spans.append(span)

    def emit(
        self,
        name: str,
        *,
        trace_id: str | None = None,
        parent_span_id: str | None = None,
        attributes: dict[str, Any] | None = None,
        status: str = "OK",
        start_time_unix_nano: int | None = None,
        end_time_unix_nano: int | None = None,
    ) -> OTelTelemetrySpanV1:
        now_ns = time.time_ns()
        span = OTelTelemetrySpanV1(
            trace_id=trace_id or uuid.uuid4().hex,
            span_id=uuid.uuid4().hex[:16],
            parent_span_id=parent_span_id,
            name=name,
            start_time_unix_nano=start_time_unix_nano if start_time_unix_nano is not None else now_ns,
            end_time_unix_nano=end_time_unix_nano if end_time_unix_nano is not None else now_ns,
            attributes=dict(attributes) if attributes is not None else {},
            status=status,
        )
        self.record(span)
        return span

    def list_spans(self, limit: int | None = None) -> list[OTelTelemetrySpanV1]:
        with self._lock:
            spans = list(self._spans)
        if limit is not None and limit >= 0:
            return spans[-limit:] if limit > 0 else []
        return spans

    def snapshot(self) -> list[OTelTelemetrySpanV1]:
        return self.list_spans()

    def clear(self) -> None:
        with self._lock:
            self._spans.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._spans)


class LocalFeatureFlagEvaluator:
    """Thread-safe local feature flag evaluator for R07-F03 runtime controls."""

    DEFAULT_FLAGS: dict[str, bool] = {
        "r07_f03_enable_ws_binary_sync": True,
        "r07_f03_enable_snapshot_compaction": True,
        "r07_f03_enable_sse_streaming": True,
        "r07_f03_enable_degraded_fallback": True,
    }

    def __init__(self, overrides: Mapping[str, bool] | None = None) -> None:
        self._lock = threading.RLock()
        self._global_overrides: dict[str, bool] = dict(overrides) if overrides is not None else {}
        self._tenant_overrides: dict[tuple[str, str], bool] = {}

    def set_override(self, flag_key: str, enabled: bool, *, tenant_id: str | None = None) -> None:
        with self._lock:
            if tenant_id is not None:
                self._tenant_overrides[(tenant_id, flag_key)] = enabled
            else:
                self._global_overrides[flag_key] = enabled

    def clear_override(self, flag_key: str, *, tenant_id: str | None = None) -> None:
        with self._lock:
            if tenant_id is not None:
                self._tenant_overrides.pop((tenant_id, flag_key), None)
            else:
                self._global_overrides.pop(flag_key, None)

    def evaluate(self, request: FlagEvalRequestV1) -> FlagEvalResultV1:
        with self._lock:
            tenant_key = (request.tenant_id, request.flag_key)
            if tenant_key in self._tenant_overrides:
                return FlagEvalResultV1(
                    flag_key=request.flag_key,
                    enabled=self._tenant_overrides[tenant_key],
                    source="tenant_override",
                    reason="matched_tenant_override",
                )
            if request.flag_key in self._global_overrides:
                return FlagEvalResultV1(
                    flag_key=request.flag_key,
                    enabled=self._global_overrides[request.flag_key],
                    source="global_override",
                    reason="matched_global_override",
                )

        env_name = request.flag_key.upper()
        env_raw = os.environ.get(env_name)
        if env_raw is not None:
            normalized = env_raw.strip().lower()
            if normalized in {"1", "true", "yes", "on"}:
                return FlagEvalResultV1(
                    flag_key=request.flag_key,
                    enabled=True,
                    source="environment",
                    reason=f"env:{env_name}",
                )
            if normalized in {"0", "false", "no", "off"}:
                return FlagEvalResultV1(
                    flag_key=request.flag_key,
                    enabled=False,
                    source="environment",
                    reason=f"env:{env_name}",
                )

        if request.flag_key in self.DEFAULT_FLAGS:
            return FlagEvalResultV1(
                flag_key=request.flag_key,
                enabled=self.DEFAULT_FLAGS[request.flag_key],
                source="default",
                reason="default_flag_value",
            )

        return FlagEvalResultV1(
            flag_key=request.flag_key,
            enabled=False,
            source="default",
            reason="unknown_flag",
        )

    def is_enabled(
        self,
        flag_key: str,
        tenant_id: str = "global",
        context: dict[str, Any] | None = None,
    ) -> bool:
        req = FlagEvalRequestV1(
            flag_key=flag_key,
            tenant_id=tenant_id,
            context=dict(context) if context is not None else {},
        )
        return self.evaluate(req).enabled

    def get_all_flags(self, tenant_id: str = "global") -> dict[str, bool]:
        with self._lock:
            keys = set(self.DEFAULT_FLAGS.keys()) | set(self._global_overrides.keys())
            keys |= {fk for tid, fk in self._tenant_overrides if tid == tenant_id}
        return {k: self.is_enabled(k, tenant_id=tenant_id) for k in sorted(keys)}


class StatePersistenceProtocol(Protocol):
    def save_record(
        self,
        record: OpenNotionCoreF03StateRecord,
        *,
        allow_fallback: bool | None = None,
    ) -> Any: ...

    def get_by_idempotency_key(
        self,
        tenant_id: str,
        idempotency_key: str,
        *,
        allow_fallback: bool | None = None,
    ) -> Any: ...

    def get_by_id(
        self,
        tenant_id: str,
        record_id: str,
        *,
        allow_fallback: bool | None = None,
    ) -> Any: ...

    def list_by_tenant(
        self,
        tenant_id: str,
        *,
        limit: int = 50,
        offset: int = 0,
        allow_fallback: bool | None = None,
    ) -> Any: ...

    def publish_domain_event(
        self,
        event: DomainEventEnvelope,
        *,
        allow_fallback: bool | None = None,
    ) -> Any: ...

    def healthz_probe(self) -> dict[str, Any]: ...


class _RefCountedLock:
    __slots__ = ("lock", "ref_count")

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.ref_count = 0


def _unwrap_save_result(
    result: Any,
    fallback_record: OpenNotionCoreF03StateRecord,
) -> tuple[OpenNotionCoreF03StateRecord, bool]:
    if isinstance(result, tuple) and len(result) == 2 and isinstance(result[0], OpenNotionCoreF03StateRecord):
        return result[0], bool(result[1])
    if isinstance(result, OpenNotionCoreF03StateRecord):
        return result, bool(result.degraded_fallback_used)
    if isinstance(result, bool):
        return fallback_record, result
    return fallback_record, False


def _unwrap_record_result(result: Any) -> tuple[OpenNotionCoreF03StateRecord | None, bool]:
    if isinstance(result, tuple) and len(result) == 2:
        rec = result[0]
        if rec is None or isinstance(rec, OpenNotionCoreF03StateRecord):
            return rec, bool(result[1])
    if isinstance(result, OpenNotionCoreF03StateRecord):
        return result, bool(result.degraded_fallback_used)
    return None, False


def _unwrap_list_result(result: Any) -> list[OpenNotionCoreF03StateRecord]:
    if isinstance(result, tuple) and len(result) == 2 and isinstance(result[0], list):
        return [r for r in result[0] if isinstance(r, OpenNotionCoreF03StateRecord)]
    if isinstance(result, list):
        return [r for r in result if isinstance(r, OpenNotionCoreF03StateRecord)]
    return []


class PerTenantFinOpsService:
    """Core service coordinating CRDT reconciliation, idempotent sync, audit chaining, and streaming."""

    def __init__(
        self,
        persistence: StatePersistenceProtocol,
        *,
        reconciler: ConflictFreeDeltaReconciler | None = None,
        otel_buffer: BoundedOTelSpanBuffer | None = None,
        flag_evaluator: LocalFeatureFlagEvaluator | None = None,
        session_hub: Any | None = None,
    ) -> None:
        self._persistence = persistence
        self._reconciler = reconciler if reconciler is not None else ConflictFreeDeltaReconciler()
        self._otel_buffer = otel_buffer if otel_buffer is not None else BoundedOTelSpanBuffer()
        self._flag_evaluator = flag_evaluator if flag_evaluator is not None else LocalFeatureFlagEvaluator()
        self._session_hub = session_hub
        self._idempotency_locks_guard = threading.Lock()
        self._idempotency_locks: OrderedDict[tuple[str, str], _RefCountedLock] = OrderedDict()
        self._max_idempotency_locks = MAX_IDEMPOTENCY_LOCKS

    @property
    def reconciler(self) -> ConflictFreeDeltaReconciler:
        return self._reconciler

    @property
    def otel_buffer(self) -> BoundedOTelSpanBuffer:
        return self._otel_buffer

    @property
    def flag_evaluator(self) -> LocalFeatureFlagEvaluator:
        return self._flag_evaluator

    @contextmanager
    def _acquire_idempotency_lock(self, tenant_id: str, idempotency_key: str) -> Iterator[None]:
        key = (tenant_id, idempotency_key)
        with self._idempotency_locks_guard:
            entry = self._idempotency_locks.get(key)
            if entry is None:
                entry = _RefCountedLock()
                self._idempotency_locks[key] = entry
            else:
                self._idempotency_locks.move_to_end(key)
            entry.ref_count += 1
            if len(self._idempotency_locks) > self._max_idempotency_locks:
                excess = len(self._idempotency_locks) - self._max_idempotency_locks
                evict_keys = [k for k, v in self._idempotency_locks.items() if v.ref_count == 0 and k != key]
                for evict_key in evict_keys[:excess]:
                    self._idempotency_locks.pop(evict_key, None)
        try:
            with entry.lock:
                yield
        finally:
            with self._idempotency_locks_guard:
                entry.ref_count -= 1
                if len(self._idempotency_locks) > self._max_idempotency_locks and entry.ref_count == 0:
                    self._idempotency_locks.pop(key, None)

    def _build_initial_transitions(
        self,
        *,
        tenant_id: str,
        record_id: str,
        payload_sha256: str,
        final_status: StateStatus,
        timestamp: str,
    ) -> list[StateTransitionRecord]:
        steps: list[tuple[StateStatus, str]] = [
            (StateStatus.PENDING, "sync_request_accepted"),
            (StateStatus.VALIDATED, "schema_and_idempotency_validated"),
            (StateStatus.RECONCILING, "crdt_delta_reconciliation_started"),
            (StateStatus.COMPACTED, "snapshot_compacted_and_checksummed"),
            (
                final_status,
                "sync_completed_degraded_fallback"
                if final_status == StateStatus.DEGRADED_COMPLETED
                else "sync_completed",
            ),
        ]
        transitions: list[StateTransitionRecord] = []
        prev_checksum = GENESIS_AUDIT_CHECKSUM
        prev_status: StateStatus | None = None
        for version, (to_status, reason) in enumerate(steps, start=1):
            checksum = compute_audit_checksum(
                prev_checksum,
                tenant_id,
                record_id,
                to_status,
                payload_sha256,
                version,
            )
            transitions.append(
                StateTransitionRecord(
                    from_status=prev_status,
                    to_status=to_status,
                    timestamp=timestamp,
                    previous_audit_checksum=prev_checksum,
                    audit_checksum=checksum,
                    reason=reason,
                )
            )
            prev_checksum = checksum
            prev_status = to_status
        return transitions

    def _build_domain_event(
        self,
        *,
        tenant_id: str,
        record_id: str,
        correlation_id: str,
        status: StateStatus,
        audit_checksum: str,
        payload_sha256: str,
        snapshot: FinOpsCompactedSnapshot,
        applied_delta_count: int,
        occurred_at: str,
    ) -> DomainEventEnvelope:
        return DomainEventEnvelope(
            event_id=f"evt-{uuid.uuid4().hex}",
            event_type=DOMAIN_EVENT_TYPE,
            spec_version="1.0.0",
            tenant_id=tenant_id,
            record_id=record_id,
            correlation_id=correlation_id,
            occurred_at=occurred_at,
            payload={
                "status": status.value,
                "audit_checksum": audit_checksum,
                "payload_sha256": payload_sha256,
                "lamport_clock": snapshot.lamport_clock,
                "vector_clock": snapshot.vector_clock,
                "snapshot_checksum": snapshot.snapshot_checksum,
                "applied_delta_count": applied_delta_count,
                "total_cost_usd": snapshot.total_cost_usd,
                "total_revenue_usd": snapshot.total_revenue_usd,
                "gross_margin_usd": snapshot.gross_margin_usd,
                "gross_margin_pct": snapshot.gross_margin_pct,
            },
        )

    def _record_to_response(
        self,
        record: OpenNotionCoreF03StateRecord,
        *,
        idempotent_replay: bool,
    ) -> FinOpsSyncResponse:
        snapshot = FinOpsCompactedSnapshot.model_validate(record.payload_json["snapshot"])
        domain_event = DomainEventEnvelope.model_validate(record.payload_json["domain_event"])
        return FinOpsSyncResponse(
            id=record.id,
            tenant_id=record.tenant_id,
            idempotency_key=record.idempotency_key,
            status=record.status,
            audit_checksum=record.audit_checksum,
            previous_audit_checksum=record.previous_audit_checksum,
            version=record.version,
            lamport_clock=record.lamport_clock,
            vector_clock=dict(record.vector_clock),
            idempotent_replay=idempotent_replay,
            degraded_fallback_used=record.degraded_fallback_used,
            correlation_id=record.correlation_id,
            snapshot=snapshot,
            transitions=list(record.transitions),
            domain_event=domain_event,
        )

    def _broadcast_binary_snapshot(
        self,
        *,
        tenant_id: str,
        record_id: str,
        snapshot: FinOpsCompactedSnapshot,
        applied_deltas: Sequence[FinOpsDeltaEntry],
    ) -> None:
        if self._session_hub is None:
            return
        frame = BinaryFrameEnvelope(
            frame_type=BinaryFrameType.SNAPSHOT_SYNC,
            tenant_id=tenant_id,
            session_id=record_id,
            lamport_clock=snapshot.lamport_clock,
            vector_clock=dict(snapshot.vector_clock),
            payload={
                "record_id": record_id,
                "snapshot": snapshot.model_dump(mode="json"),
                "applied_delta_ids": [d.delta_id for d in applied_deltas],
            },
        )
        for method_name in ("broadcast_frame", "broadcast", "publish"):
            handler = getattr(self._session_hub, method_name, None)
            if callable(handler):
                try:
                    maybe_awaitable = handler(tenant_id, frame)
                except TypeError:
                    maybe_awaitable = handler(frame)
                if asyncio.iscoroutine(maybe_awaitable):
                    try:
                        loop = asyncio.get_running_loop()
                        loop.create_task(maybe_awaitable)
                    except RuntimeError:
                        asyncio.run(maybe_awaitable)
                break

    def execute_sync(
        self,
        tenant_id: str,
        idempotency_key: str,
        request: FinOpsSyncRequest,
        correlation_id: str = "",
    ) -> FinOpsSyncResponse:
        start_ns = time.time_ns()
        corr_id = correlation_id or uuid.uuid4().hex
        request_dict = request.model_dump(mode="json")
        serialized_size = len(canonical_json(request_dict).encode("utf-8"))
        if serialized_size > MAX_PAYLOAD_BYTES:
            raise FinOpsError(
                f"Sync request payload exceeds maximum size of {MAX_PAYLOAD_BYTES} bytes",
                code="OWN14_PAYLOAD_TOO_LARGE",
                http_status=413,
                retryable=False,
                correlation_id=corr_id,
                details={"payload_bytes": serialized_size, "max_payload_bytes": MAX_PAYLOAD_BYTES},
            )

        payload_sha256 = compute_payload_sha256(request_dict)
        compaction_enabled = self._flag_evaluator.is_enabled(
            "r07_f03_enable_snapshot_compaction",
            tenant_id=tenant_id,
        )
        degraded_allowed = self._flag_evaluator.is_enabled(
            "r07_f03_enable_degraded_fallback",
            tenant_id=tenant_id,
        )
        ws_binary_enabled = self._flag_evaluator.is_enabled(
            "r07_f03_enable_ws_binary_sync",
            tenant_id=tenant_id,
        )

        with self._acquire_idempotency_lock(tenant_id, idempotency_key):
            existing_raw = self._persistence.get_by_idempotency_key(
                tenant_id,
                idempotency_key,
                allow_fallback=degraded_allowed,
            )
            existing, _ = _unwrap_record_result(existing_raw)
            if existing is not None:
                if existing.payload_sha256 != payload_sha256:
                    raise IdempotencyConflictError(
                        "Idempotency key already exists with a different payload",
                        correlation_id=corr_id,
                        details={
                            "tenant_id": tenant_id,
                            "idempotency_key": idempotency_key,
                        },
                    )
                verify_audit_chain(existing)
                self._otel_buffer.emit(
                    "finops.sync.idempotent_replay",
                    trace_id=corr_id,
                    start_time_unix_nano=start_ns,
                    end_time_unix_nano=time.time_ns(),
                    attributes={
                        "tenant_id": tenant_id,
                        "record_id": existing.id,
                        "idempotency_key": idempotency_key,
                        "status": existing.status.value,
                    },
                )
                return self._record_to_response(existing, idempotent_replay=True)

            reconciler_backup = self._reconciler.snapshot_tenant_state(tenant_id)
            try:
                snapshot, applied_deltas = self._reconciler.apply_deltas(
                    tenant_id,
                    request.deltas,
                    force_compact=request.force_compact,
                    enable_compaction=compaction_enabled,
                )

                record_id = f"finops-{uuid.uuid4().hex}"
                now_iso = _utc_now_iso()
                transitions = self._build_initial_transitions(
                    tenant_id=tenant_id,
                    record_id=record_id,
                    payload_sha256=payload_sha256,
                    final_status=StateStatus.COMPLETED,
                    timestamp=now_iso,
                )
                last_transition = transitions[-1]
                domain_event = self._build_domain_event(
                    tenant_id=tenant_id,
                    record_id=record_id,
                    correlation_id=corr_id,
                    status=StateStatus.COMPLETED,
                    audit_checksum=last_transition.audit_checksum,
                    payload_sha256=payload_sha256,
                    snapshot=snapshot,
                    applied_delta_count=len(applied_deltas),
                    occurred_at=now_iso,
                )

                record = OpenNotionCoreF03StateRecord(
                    id=record_id,
                    tenant_id=tenant_id,
                    idempotency_key=idempotency_key,
                    status=StateStatus.COMPLETED,
                    payload_json={
                        "request": request_dict,
                        "snapshot": snapshot.model_dump(mode="json"),
                        "domain_event": domain_event.model_dump(mode="json"),
                    },
                    payload_sha256=payload_sha256,
                    audit_checksum=last_transition.audit_checksum,
                    previous_audit_checksum=last_transition.previous_audit_checksum,
                    version=len(transitions),
                    lamport_clock=snapshot.lamport_clock,
                    vector_clock=dict(snapshot.vector_clock),
                    degraded_fallback_used=False,
                    correlation_id=corr_id,
                    transitions=transitions,
                    created_at=now_iso,
                    updated_at=now_iso,
                )

                save_result = self._persistence.save_record(record, allow_fallback=degraded_allowed)
                saved_record, degraded_used = _unwrap_save_result(save_result, record)

                if degraded_used and saved_record.status != StateStatus.DEGRADED_COMPLETED:
                    degraded_transitions = self._build_initial_transitions(
                        tenant_id=tenant_id,
                        record_id=record_id,
                        payload_sha256=payload_sha256,
                        final_status=StateStatus.DEGRADED_COMPLETED,
                        timestamp=now_iso,
                    )
                    degraded_last = degraded_transitions[-1]
                    domain_event = self._build_domain_event(
                        tenant_id=tenant_id,
                        record_id=record_id,
                        correlation_id=corr_id,
                        status=StateStatus.DEGRADED_COMPLETED,
                        audit_checksum=degraded_last.audit_checksum,
                        payload_sha256=payload_sha256,
                        snapshot=snapshot,
                        applied_delta_count=len(applied_deltas),
                        occurred_at=now_iso,
                    )
                    saved_record = saved_record.model_copy(
                        update={
                            "status": StateStatus.DEGRADED_COMPLETED,
                            "audit_checksum": degraded_last.audit_checksum,
                            "previous_audit_checksum": degraded_last.previous_audit_checksum,
                            "version": len(degraded_transitions),
                            "degraded_fallback_used": True,
                            "transitions": degraded_transitions,
                            "payload_json": {
                                "request": request_dict,
                                "snapshot": snapshot.model_dump(mode="json"),
                                "domain_event": domain_event.model_dump(mode="json"),
                            },
                            "updated_at": _utc_now_iso(),
                        }
                    )
                    self._persistence.save_record(saved_record, allow_fallback=degraded_allowed)

                self._persistence.publish_domain_event(domain_event, allow_fallback=degraded_allowed)
                verify_audit_chain(saved_record)
            except Exception:
                self._reconciler.restore_tenant_state(tenant_id, reconciler_backup)
                raise

            self._otel_buffer.emit(
                "finops.sync.execute",
                trace_id=corr_id,
                start_time_unix_nano=start_ns,
                end_time_unix_nano=time.time_ns(),
                attributes={
                    "tenant_id": tenant_id,
                    "record_id": saved_record.id,
                    "idempotency_key": idempotency_key,
                    "status": saved_record.status.value,
                    "applied_deltas": len(applied_deltas),
                    "lamport_clock": snapshot.lamport_clock,
                    "degraded_fallback_used": saved_record.degraded_fallback_used,
                    "compaction_enabled": compaction_enabled,
                },
            )

            if ws_binary_enabled:
                self._broadcast_binary_snapshot(
                    tenant_id=tenant_id,
                    record_id=saved_record.id,
                    snapshot=snapshot,
                    applied_deltas=applied_deltas,
                )

            return self._record_to_response(saved_record, idempotent_replay=False)

    def _build_sse_events(self, response: FinOpsSyncResponse) -> list[SSEProgressEvent]:
        events: list[SSEProgressEvent] = []
        seq = 1
        for transition in response.transitions:
            events.append(
                SSEProgressEvent(
                    event="state_transition",
                    id=f"{response.id}-{seq}",
                    data={
                        "record_id": response.id,
                        "tenant_id": response.tenant_id,
                        "from_status": transition.from_status.value if transition.from_status else None,
                        "to_status": transition.to_status.value,
                        "audit_checksum": transition.audit_checksum,
                        "timestamp": transition.timestamp,
                        "reason": transition.reason,
                    },
                )
            )
            seq += 1

        events.append(
            SSEProgressEvent(
                event="delta_reconciled",
                id=f"{response.id}-{seq}",
                data={
                    "record_id": response.id,
                    "tenant_id": response.tenant_id,
                    "lamport_clock": response.lamport_clock,
                    "vector_clock": response.vector_clock,
                    "snapshot": response.snapshot.model_dump(mode="json"),
                },
            )
        )
        seq += 1

        events.append(
            SSEProgressEvent(
                event="domain_event",
                id=f"{response.id}-{seq}",
                data=response.domain_event.model_dump(mode="json"),
            )
        )
        seq += 1

        events.append(
            SSEProgressEvent(
                event="completed",
                id=f"{response.id}-{seq}",
                data=response.model_dump(mode="json"),
            )
        )
        return events

    def stream_sync(
        self,
        tenant_id: str,
        idempotency_key: str,
        request: FinOpsSyncRequest,
        correlation_id: str = "",
    ) -> Iterator[SSEProgressEvent]:
        corr_id = correlation_id or uuid.uuid4().hex
        if not self._flag_evaluator.is_enabled("r07_f03_enable_sse_streaming", tenant_id=tenant_id):
            raise FinOpsError(
                "SSE streaming is disabled by feature flag",
                code="OWN14_SSE_DISABLED",
                http_status=403,
                retryable=False,
                correlation_id=corr_id,
                details={"flag_key": "r07_f03_enable_sse_streaming"},
            )
        response = self.execute_sync(tenant_id, idempotency_key, request, correlation_id=corr_id)
        yield from self._build_sse_events(response)

    async def astream_sync(
        self,
        tenant_id: str,
        idempotency_key: str,
        request: FinOpsSyncRequest,
        correlation_id: str = "",
    ) -> AsyncIterator[SSEProgressEvent]:
        corr_id = correlation_id or uuid.uuid4().hex
        if not self._flag_evaluator.is_enabled("r07_f03_enable_sse_streaming", tenant_id=tenant_id):
            raise FinOpsError(
                "SSE streaming is disabled by feature flag",
                code="OWN14_SSE_DISABLED",
                http_status=403,
                retryable=False,
                correlation_id=corr_id,
                details={"flag_key": "r07_f03_enable_sse_streaming"},
            )
        response = await asyncio.to_thread(
            self.execute_sync,
            tenant_id,
            idempotency_key,
            request,
            corr_id,
        )
        for event in self._build_sse_events(response):
            yield event

    def get_snapshot(self, tenant_id: str) -> FinOpsCompactedSnapshot:
        return self._reconciler.get_snapshot(tenant_id)

    def reconnect_catchup(
        self,
        tenant_id: str,
        request: ReconnectCatchupRequest,
    ) -> ReconnectCatchupResponse:
        start_ns = time.time_ns()
        response = self._reconciler.get_reconnect_catchup(
            tenant_id,
            since_lamport=request.since_lamport,
            client_vector_clock=request.client_vector_clock,
            limit=request.limit,
        )
        self._otel_buffer.emit(
            "finops.reconnect.catchup",
            start_time_unix_nano=start_ns,
            end_time_unix_nano=time.time_ns(),
            attributes={
                "tenant_id": tenant_id,
                "from_lamport": request.since_lamport,
                "current_lamport": response.current_lamport,
                "missed_count": len(response.missed_deltas),
                "catchup_complete": response.catchup_complete,
            },
        )
        return response

    def get_record(
        self,
        tenant_id: str,
        record_id: str,
        correlation_id: str = "",
    ) -> FinOpsSyncResponse:
        corr_id = correlation_id or uuid.uuid4().hex
        degraded_allowed = self._flag_evaluator.is_enabled(
            "r07_f03_enable_degraded_fallback",
            tenant_id=tenant_id,
        )
        raw = self._persistence.get_by_id(tenant_id, record_id, allow_fallback=degraded_allowed)
        record, _ = _unwrap_record_result(raw)
        if record is None:
            raise RecordNotFoundError(
                f"FinOps record '{record_id}' was not found",
                correlation_id=corr_id,
                details={"tenant_id": tenant_id, "record_id": record_id},
            )
        if record.tenant_id != tenant_id:
            raise TenantAuthorizationError(
                "Cross-tenant access to FinOps record is forbidden",
                correlation_id=corr_id,
                details={"tenant_id": tenant_id, "record_id": record_id},
            )
        verify_audit_chain(record)
        return self._record_to_response(record, idempotent_replay=False)

    def list_records(
        self,
        tenant_id: str,
        limit: int = 50,
        offset: int = 0,
        correlation_id: str = "",
    ) -> list[FinOpsSyncResponse]:
        corr_id = correlation_id or uuid.uuid4().hex
        degraded_allowed = self._flag_evaluator.is_enabled(
            "r07_f03_enable_degraded_fallback",
            tenant_id=tenant_id,
        )
        raw = self._persistence.list_by_tenant(
            tenant_id,
            limit=limit,
            offset=offset,
            allow_fallback=degraded_allowed,
        )
        records = _unwrap_list_result(raw)
        responses: list[FinOpsSyncResponse] = []
        for record in records:
            if record.tenant_id != tenant_id:
                raise TenantAuthorizationError(
                    "Cross-tenant record detected in tenant listing",
                    correlation_id=corr_id,
                    details={"tenant_id": tenant_id, "record_id": record.id},
                )
            verify_audit_chain(record)
            responses.append(self._record_to_response(record, idempotent_replay=False))
        return responses

    def transition_record(
        self,
        tenant_id: str,
        record_id: str,
        target_status: StateStatus,
        reason: str = "",
        correlation_id: str = "",
    ) -> FinOpsSyncResponse:
        start_ns = time.time_ns()
        corr_id = correlation_id or uuid.uuid4().hex
        degraded_allowed = self._flag_evaluator.is_enabled(
            "r07_f03_enable_degraded_fallback",
            tenant_id=tenant_id,
        )
        raw = self._persistence.get_by_id(tenant_id, record_id, allow_fallback=degraded_allowed)
        record, _ = _unwrap_record_result(raw)
        if record is None:
            raise RecordNotFoundError(
                f"FinOps record '{record_id}' was not found",
                correlation_id=corr_id,
                details={"tenant_id": tenant_id, "record_id": record_id},
            )
        if record.tenant_id != tenant_id:
            raise TenantAuthorizationError(
                "Cross-tenant transition on FinOps record is forbidden",
                correlation_id=corr_id,
                details={"tenant_id": tenant_id, "record_id": record_id},
            )
        verify_audit_chain(record)

        allowed_targets = ALLOWED_STATE_TRANSITIONS[record.status]
        if target_status not in allowed_targets:
            raise InvalidStateTransitionError(
                f"Transition from '{record.status.value}' to '{target_status.value}' is not allowed",
                correlation_id=corr_id,
                details={
                    "record_id": record_id,
                    "from_status": record.status.value,
                    "target_status": target_status.value,
                    "allowed_targets": sorted(s.value for s in allowed_targets),
                },
            )

        now_iso = _utc_now_iso()
        new_version = record.version + 1
        new_checksum = compute_audit_checksum(
            record.audit_checksum,
            record.tenant_id,
            record.id,
            target_status,
            record.payload_sha256,
            new_version,
        )
        new_transition = StateTransitionRecord(
            from_status=record.status,
            to_status=target_status,
            timestamp=now_iso,
            previous_audit_checksum=record.audit_checksum,
            audit_checksum=new_checksum,
            reason=reason,
        )

        snapshot = FinOpsCompactedSnapshot.model_validate(record.payload_json["snapshot"])
        domain_event = self._build_domain_event(
            tenant_id=record.tenant_id,
            record_id=record.id,
            correlation_id=corr_id,
            status=target_status,
            audit_checksum=new_checksum,
            payload_sha256=record.payload_sha256,
            snapshot=snapshot,
            applied_delta_count=0,
            occurred_at=now_iso,
        )

        updated_payload = dict(record.payload_json)
        updated_payload["domain_event"] = domain_event.model_dump(mode="json")

        updated_record = record.model_copy(
            update={
                "status": target_status,
                "audit_checksum": new_checksum,
                "previous_audit_checksum": record.audit_checksum,
                "version": new_version,
                "degraded_fallback_used": (
                    record.degraded_fallback_used or target_status == StateStatus.DEGRADED_COMPLETED
                ),
                "transitions": [*record.transitions, new_transition],
                "payload_json": updated_payload,
                "updated_at": now_iso,
            }
        )

        save_result = self._persistence.save_record(updated_record, allow_fallback=degraded_allowed)
        saved_record, _ = _unwrap_save_result(save_result, updated_record)
        self._persistence.publish_domain_event(domain_event, allow_fallback=degraded_allowed)
        verify_audit_chain(saved_record)

        self._otel_buffer.emit(
            "finops.record.transition",
            trace_id=corr_id,
            start_time_unix_nano=start_ns,
            end_time_unix_nano=time.time_ns(),
            attributes={
                "tenant_id": tenant_id,
                "record_id": record_id,
                "from_status": record.status.value,
                "to_status": target_status.value,
                "version": new_version,
            },
        )
        return self._record_to_response(saved_record, idempotent_replay=False)

    def stream_record_events(
        self,
        tenant_id: str,
        record_id: str,
        correlation_id: str = "",
    ) -> Iterator[SSEProgressEvent]:
        corr_id = correlation_id or uuid.uuid4().hex
        if not self._flag_evaluator.is_enabled("r07_f03_enable_sse_streaming", tenant_id=tenant_id):
            raise FinOpsError(
                "SSE streaming is disabled by feature flag",
                code="OWN14_SSE_DISABLED",
                http_status=403,
                retryable=False,
                correlation_id=corr_id,
                details={"flag_key": "r07_f03_enable_sse_streaming"},
            )
        response = self.get_record(tenant_id, record_id, correlation_id=corr_id)
        yield from self._build_sse_events(response)


__all__ = [
    "DEFAULT_TAIL_CAPACITY",
    "MAX_IDEMPOTENCY_LOCKS",
    "BoundedOTelSpanBuffer",
    "ConflictFreeDeltaReconciler",
    "LocalFeatureFlagEvaluator",
    "PerTenantFinOpsService",
    "StatePersistenceProtocol",
    "VectorClock",
    "canonical_json",
    "compute_audit_checksum",
    "compute_payload_sha256",
    "compute_snapshot_checksum",
    "verify_audit_chain",
]
