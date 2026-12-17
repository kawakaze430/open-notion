"""Core R07-F11 adaptive telemetry sampler, SLO burn-rate tracker, and metering service."""

from __future__ import annotations

import json
import math
import time
import uuid
import threading
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

from .auth import LocalRBACPolicy, Permission, Principal
from .contracts import (
    CLOUDEVENT_SOURCE,
    CLOUDEVENT_TYPE,
    CONTRACT_ID,
    CONTRACT_VERSION,
    CPU_OVERHEAD_BUDGET_PCT,
    FEATURE_ID,
)
from .r07_telemetry_error_usage_metering_hook_adapter import OtlpTelemetryAdapter, SQLiteFallbackStateStore
from .r07_telemetry_error_usage_metering_hook_schema import (
    GENESIS_AUDIT_HASH,
    AuditVerificationResult,
    BurnRateSeverity,
    CloudEventEnvelope,
    ExporterMode,
    HealthStatusResponse,
    IdempotencyConflictError,
    RecordNotFoundError,
    SampledSpanRecord,
    SamplingDecision,
    SamplingPolicyConfig,
    SloBurnRateSummary,
    SloWindowRecord,
    SpanStatus,
    TelemetryIngestRequest,
    TelemetryIngestResponse,
    TelemetrySpanInput,
    UsageMeteringSummary,
    compute_audit_hash,
    hash_payload,
    sha256_hex,
)


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return round(ordered[index], 3)


class AdaptiveTelemetrySampler:
    """Deterministic head sampler with 100% tail-based retention for errors, latency, and cost anomalies."""

    @staticmethod
    def _head_ratio(tenant_id: str, trace_id: str) -> float:
        digest = sha256_hex(f"{tenant_id}:{trace_id}")
        bucket = int(digest[:8], 16)
        return bucket / 0xFFFFFFFF

    def evaluate_span(
        self,
        tenant_id: str,
        span: TelemetrySpanInput,
        policy: SamplingPolicyConfig,
    ) -> SampledSpanRecord:
        """Apply tail-based anomaly preservation first, then deterministic head sampling."""
        is_error = span.status == SpanStatus.ERROR or span.error_type is not None
        is_high_latency = span.latency_ms > policy.latency_slo_ms
        is_cost_anomaly = (
            span.compute_cost_usd > policy.cost_anomaly_usd or span.tokens_used > policy.cost_anomaly_tokens
        )

        if is_error:
            decision = SamplingDecision.TAIL_ERROR
            retained = True
        elif is_high_latency:
            decision = SamplingDecision.TAIL_HIGH_LATENCY
            retained = True
        elif is_cost_anomaly:
            decision = SamplingDecision.TAIL_COST_ANOMALY
            retained = True
        elif policy.head_sample_rate > 0.0 and self._head_ratio(tenant_id, span.trace_id) < policy.head_sample_rate:
            decision = SamplingDecision.HEAD_SAMPLED
            retained = True
        else:
            decision = SamplingDecision.DROPPED
            retained = False

        return SampledSpanRecord(
            span_id=span.span_id,
            trace_id=span.trace_id,
            operation=span.operation,
            status=span.status,
            latency_ms=span.latency_ms,
            tokens_used=span.tokens_used,
            compute_cost_usd=span.compute_cost_usd,
            decision=decision,
            retained=retained,
            error_type=span.error_type,
        )

    def sample_batch(
        self,
        tenant_id: str,
        spans: list[TelemetrySpanInput],
        policy: SamplingPolicyConfig,
    ) -> list[SampledSpanRecord]:
        """Evaluate all spans in a telemetry batch."""
        return [self.evaluate_span(tenant_id, span, policy) for span in spans]


class TelemetryMeteringService:
    """Domain service implementing R07-F11 adaptive sampling, SLO burn-rate tracking, and auditability."""

    def __init__(
        self,
        store: SQLiteFallbackStateStore | None = None,
        exporter: OtlpTelemetryAdapter | None = None,
        rbac: LocalRBACPolicy | None = None,
        sampler: AdaptiveTelemetrySampler | None = None,
    ) -> None:
        self._store = store if store is not None else SQLiteFallbackStateStore()
        self._exporter = exporter if exporter is not None else OtlpTelemetryAdapter()
        self._rbac = rbac if rbac is not None else LocalRBACPolicy()
        self._sampler = sampler if sampler is not None else AdaptiveTelemetrySampler()
        self._metrics_lock = threading.RLock()
        self._counters: dict[str, int] = {
            "windows_created": 0,
            "spans_ingested": 0,
            "spans_retained": 0,
            "spans_dropped": 0,
            "tail_errors_retained": 0,
            "tail_latency_retained": 0,
            "tail_cost_retained": 0,
            "idempotent_replays": 0,
            "degraded_exports": 0,
        }
        self._total_processing_ms: float = 0.0
        self._total_span_latency_ms: float = 0.0

    @property
    def store(self) -> SQLiteFallbackStateStore:
        """Expose underlying state store."""
        return self._store

    @property
    def exporter(self) -> OtlpTelemetryAdapter:
        """Expose underlying OTLP adapter."""
        return self._exporter

    def _compute_summaries(
        self,
        evaluated: list[SampledSpanRecord],
        policy: SamplingPolicyConfig,
    ) -> tuple[UsageMeteringSummary, SloBurnRateSummary]:
        total_spans = len(evaluated)
        head_sampled = sum(1 for s in evaluated if s.decision == SamplingDecision.HEAD_SAMPLED)
        tail_errors = sum(1 for s in evaluated if s.decision == SamplingDecision.TAIL_ERROR)
        tail_latency = sum(1 for s in evaluated if s.decision == SamplingDecision.TAIL_HIGH_LATENCY)
        tail_cost = sum(1 for s in evaluated if s.decision == SamplingDecision.TAIL_COST_ANOMALY)
        retained_spans = sum(1 for s in evaluated if s.retained)
        dropped_spans = total_spans - retained_spans

        error_spans = sum(1 for s in evaluated if s.status == SpanStatus.ERROR or s.error_type is not None)
        latency_breaches = sum(1 for s in evaluated if s.latency_ms > policy.latency_slo_ms)
        cost_anomalies = sum(
            1
            for s in evaluated
            if s.compute_cost_usd > policy.cost_anomaly_usd or s.tokens_used > policy.cost_anomaly_tokens
        )
        total_tokens = sum(s.tokens_used for s in evaluated)
        total_cost = round(sum(s.compute_cost_usd for s in evaluated), 6)
        latencies = [s.latency_ms for s in evaluated]
        avg_latency = round(sum(latencies) / total_spans, 3) if total_spans else 0.0
        p95_latency = _percentile(latencies, 95.0)

        usage = UsageMeteringSummary(
            total_spans=total_spans,
            retained_spans=retained_spans,
            dropped_spans=dropped_spans,
            head_sampled_spans=head_sampled,
            tail_error_spans=tail_errors,
            tail_high_latency_spans=tail_latency,
            tail_cost_anomaly_spans=tail_cost,
            error_spans=error_spans,
            total_tokens=total_tokens,
            total_compute_cost_usd=total_cost,
            p95_latency_ms=p95_latency,
            avg_latency_ms=avg_latency,
        )

        error_rate = round(error_spans / total_spans, 6) if total_spans else 0.0
        burn_rate = round(error_rate / policy.error_budget_rate, 4)
        remaining_budget_pct = max(0.0, round((1.0 - min(burn_rate, 1.0)) * 100.0, 2))
        if burn_rate >= 10.0 or error_rate >= min(1.0, policy.error_budget_rate * 10.0):
            severity = BurnRateSeverity.EXHAUSTED
        elif burn_rate >= 2.0:
            severity = BurnRateSeverity.CRITICAL
        elif burn_rate >= 1.0:
            severity = BurnRateSeverity.WARNING
        else:
            severity = BurnRateSeverity.HEALTHY

        slo = SloBurnRateSummary(
            error_rate=error_rate,
            error_budget_rate=policy.error_budget_rate,
            burn_rate=burn_rate,
            remaining_budget_pct=remaining_budget_pct,
            severity=severity,
            slo_latency_breaches=latency_breaches,
            cost_anomalies=cost_anomalies,
        )
        return (usage, slo)

    def _observed_overhead_pct(self) -> float:
        with self._metrics_lock:
            if self._total_span_latency_ms <= 0.0:
                return 0.0
            return round((self._total_processing_ms / self._total_span_latency_ms) * 100.0, 4)

    def ingest_telemetry(
        self,
        principal: Principal,
        request: TelemetryIngestRequest,
        idempotency_key: str | None = None,
    ) -> TelemetryIngestResponse:
        """Ingest a telemetry span batch with adaptive sampling, SLO metering, and tamper-evident audit."""
        self._rbac.authorize(principal, Permission.TELEMETRY_INGEST, target_tenant_id=request.tenant_id)

        request_hash = hash_payload(request.model_dump(mode="json"))
        if idempotency_key:
            cached = self._store.get_idempotency_entry(request.tenant_id, idempotency_key)
            if cached is not None:
                stored_hash, response_json = cached
                if stored_hash != request_hash:
                    raise IdempotencyConflictError(idempotency_key)
                with self._metrics_lock:
                    self._counters["idempotent_replays"] += 1
                replayed = TelemetryIngestResponse.model_validate_json(response_json)
                return replayed.model_copy(update={"idempotent_replay": True})

        started_ns = time.perf_counter_ns()
        evaluated = self._sampler.sample_batch(request.tenant_id, request.spans, request.policy)
        usage, slo = self._compute_summaries(evaluated, request.policy)
        elapsed_ms = round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 4)

        now_iso = _utc_now_iso()
        record_id = request.window_id or f"slo-{uuid.uuid4().hex[:16]}"
        window_start = request.window_start or now_iso
        window_end = request.window_end or now_iso

        retained_payloads = [s.model_dump(mode="json") for s in evaluated if s.retained]
        exporter_mode, degraded_reason = self._exporter.export_spans(
            tenant_id=request.tenant_id,
            record_id=record_id,
            spans=retained_payloads,
        )

        existing_events = self._store.list_audit_events(record_id)
        prev_hash = existing_events[-1].entry_hash if existing_events else GENESIS_AUDIT_HASH
        audit_payload_hash = hash_payload(
            {
                "record_id": record_id,
                "tenant_id": request.tenant_id,
                "service_name": request.service_name,
                "usage": usage.model_dump(mode="json"),
                "slo": slo.model_dump(mode="json"),
                "exporter_mode": exporter_mode.value,
            }
        )
        audit_body: dict[str, Any] = {
            "record_id": record_id,
            "tenant_id": request.tenant_id,
            "action": "telemetry_window_ingested",
            "actor": principal.subject,
            "timestamp": now_iso,
            "payload_hash": audit_payload_hash,
        }
        entry_hash = compute_audit_hash(prev_hash, audit_body)
        self._store.append_audit_event(
            record_id=record_id,
            tenant_id=request.tenant_id,
            action="telemetry_window_ingested",
            actor=principal.subject,
            timestamp=now_iso,
            payload_hash=audit_payload_hash,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )

        record = SloWindowRecord(
            record_id=record_id,
            tenant_id=request.tenant_id,
            service_name=request.service_name,
            window_start=window_start,
            window_end=window_end,
            created_at=now_iso,
            policy=request.policy,
            usage=usage,
            slo=slo,
            sampled_spans=evaluated,
            exporter_mode=exporter_mode,
            degraded_reason=degraded_reason,
            audit_head_hash=entry_hash,
        )
        self._store.save_window(record)

        cloudevent = CloudEventEnvelope(
            id=f"ce-{uuid.uuid4().hex[:16]}",
            source=CLOUDEVENT_SOURCE,
            type=CLOUDEVENT_TYPE,
            subject=f"tenant/{request.tenant_id}/window/{record_id}",
            time=now_iso,
            data={
                "record_id": record_id,
                "tenant_id": request.tenant_id,
                "service_name": request.service_name,
                "usage": usage.model_dump(mode="json"),
                "slo": slo.model_dump(mode="json"),
                "exporter_mode": exporter_mode.value,
                "audit_head_hash": entry_hash,
            },
        )
        response = TelemetryIngestResponse(
            record=record,
            cloudevent=cloudevent,
            idempotent_replay=False,
            processing_overhead_ms=elapsed_ms,
        )

        if idempotency_key:
            self._store.save_idempotency_entry(
                tenant_id=request.tenant_id,
                idempotency_key=idempotency_key,
                request_hash=request_hash,
                response_json=response.model_dump_json(),
                created_at=now_iso,
            )

        with self._metrics_lock:
            self._counters["windows_created"] += 1
            self._counters["spans_ingested"] += usage.total_spans
            self._counters["spans_retained"] += usage.retained_spans
            self._counters["spans_dropped"] += usage.dropped_spans
            self._counters["tail_errors_retained"] += usage.tail_error_spans
            self._counters["tail_latency_retained"] += usage.tail_high_latency_spans
            self._counters["tail_cost_retained"] += usage.tail_cost_anomaly_spans
            if exporter_mode == ExporterMode.SQLITE_DEGRADED:
                self._counters["degraded_exports"] += 1
            self._total_processing_ms += elapsed_ms
            self._total_span_latency_ms += sum(s.latency_ms for s in evaluated)

        return response

    def get_window(self, principal: Principal, record_id: str) -> SloWindowRecord:
        """Retrieve a single SLO window record after enforcing tenant isolation."""
        self._rbac.authorize(principal, Permission.TELEMETRY_READ)
        record = self._store.get_window(record_id)
        if record is None:
            raise RecordNotFoundError(record_id)
        self._rbac.authorize(principal, Permission.TELEMETRY_READ, target_tenant_id=record.tenant_id)
        return record

    def list_windows(self, principal: Principal, limit: int = 50) -> list[SloWindowRecord]:
        """List recent SLO windows belonging to the authenticated caller's tenant."""
        self._rbac.authorize(principal, Permission.TELEMETRY_READ)
        return self._store.list_windows(tenant_id=principal.tenant_id, limit=limit)

    def verify_window_audit(self, principal: Principal, record_id: str) -> AuditVerificationResult:
        """Recompute and verify the SHA-256 hash chain for a persisted SLO window."""
        self._rbac.authorize(principal, Permission.TELEMETRY_VERIFY)
        record = self._store.get_window(record_id)
        if record is None:
            raise RecordNotFoundError(record_id)
        self._rbac.authorize(principal, Permission.TELEMETRY_VERIFY, target_tenant_id=record.tenant_id)

        events = self._store.list_audit_events(record_id)
        if not events:
            return AuditVerificationResult(
                record_id=record_id,
                tenant_id=record.tenant_id,
                valid=False,
                checked_events=0,
                head_hash="",
                expected_head_hash=record.audit_head_hash,
                broken_at_seq=None,
                detail="Audit trail is empty for persisted record",
            )

        expected_prev = GENESIS_AUDIT_HASH
        for event in events:
            if event.prev_hash != expected_prev:
                return AuditVerificationResult(
                    record_id=record_id,
                    tenant_id=record.tenant_id,
                    valid=False,
                    checked_events=len(events),
                    head_hash=events[-1].entry_hash,
                    expected_head_hash=record.audit_head_hash,
                    broken_at_seq=event.seq,
                    detail=f"Broken prev_hash link at seq={event.seq}",
                )
            body: dict[str, Any] = {
                "record_id": event.record_id,
                "tenant_id": event.tenant_id,
                "action": event.action,
                "actor": event.actor,
                "timestamp": event.timestamp,
                "payload_hash": event.payload_hash,
            }
            recomputed = compute_audit_hash(event.prev_hash, body)
            if recomputed != event.entry_hash:
                return AuditVerificationResult(
                    record_id=record_id,
                    tenant_id=record.tenant_id,
                    valid=False,
                    checked_events=len(events),
                    head_hash=events[-1].entry_hash,
                    expected_head_hash=record.audit_head_hash,
                    broken_at_seq=event.seq,
                    detail=f"Tampered audit payload or hash mismatch at seq={event.seq}",
                )
            expected_prev = event.entry_hash

        if events[-1].entry_hash != record.audit_head_hash:
            return AuditVerificationResult(
                record_id=record_id,
                tenant_id=record.tenant_id,
                valid=False,
                checked_events=len(events),
                head_hash=events[-1].entry_hash,
                expected_head_hash=record.audit_head_hash,
                broken_at_seq=events[-1].seq,
                detail="Audit chain head hash does not match SLO window record audit_head_hash",
            )

        return AuditVerificationResult(
            record_id=record_id,
            tenant_id=record.tenant_id,
            valid=True,
            checked_events=len(events),
            head_hash=events[-1].entry_hash,
            expected_head_hash=record.audit_head_hash,
            broken_at_seq=None,
            detail="Audit hash chain verified intact",
        )

    def metrics_snapshot(self, principal: Principal) -> dict[str, Any]:
        """Return an OpenTelemetry-compatible metrics snapshot."""
        self._rbac.authorize(principal, Permission.TELEMETRY_READ)
        with self._metrics_lock:
            counters = dict(self._counters)
            observed_overhead = self._observed_overhead_pct()
        return {
            "scope": {
                "name": CONTRACT_ID,
                "version": CONTRACT_VERSION,
                "feature_id": FEATURE_ID,
            },
            "tenant_id": principal.tenant_id,
            "exporter_mode": self._exporter.mode().value,
            "cpu_overhead_budget_pct": CPU_OVERHEAD_BUDGET_PCT,
            "observed_overhead_pct": observed_overhead,
            "counters": counters,
            "degraded_buffer_depth": len(self._exporter.degraded_buffer),
        }

    def healthz(self) -> HealthStatusResponse:
        """Return service health, storage readiness, exporter mode, and CPU overhead status."""
        storage_ok = self._store.health_check()
        mode = self._exporter.mode()
        if not storage_ok:
            status = "unhealthy"
        elif mode == ExporterMode.SQLITE_DEGRADED:
            status = "degraded"
        else:
            status = "ok"
        return HealthStatusResponse(
            status=status,
            exporter_mode=mode,
            storage_ok=storage_ok,
            cpu_overhead_budget_pct=CPU_OVERHEAD_BUDGET_PCT,
            observed_overhead_pct=self._observed_overhead_pct(),
        )

    def stream_events(self, principal: Principal, limit: int = 20) -> Iterator[str]:
        """Yield CloudEvents 1.0 frames formatted for Server-Sent Events (text/event-stream)."""
        windows = self.list_windows(principal, limit=limit)
        if not windows:
            heartbeat = {
                "specversion": "1.0",
                "type": CLOUDEVENT_TYPE,
                "source": CLOUDEVENT_SOURCE,
                "subject": f"tenant/{principal.tenant_id}/heartbeat",
                "time": _utc_now_iso(),
                "data": {"tenant_id": principal.tenant_id, "status": "idle"},
            }
            yield f"event: {CLOUDEVENT_TYPE}\ndata: {json.dumps(heartbeat)}\n\n"
            return

        for window in windows:
            envelope = {
                "specversion": "1.0",
                "id": f"sse-{window.record_id}",
                "source": CLOUDEVENT_SOURCE,
                "type": CLOUDEVENT_TYPE,
                "subject": f"tenant/{window.tenant_id}/window/{window.record_id}",
                "time": window.created_at,
                "datacontenttype": "application/json",
                "data": {
                    "record_id": window.record_id,
                    "tenant_id": window.tenant_id,
                    "usage": window.usage.model_dump(mode="json"),
                    "slo": window.slo.model_dump(mode="json"),
                    "exporter_mode": window.exporter_mode.value,
                    "audit_head_hash": window.audit_head_hash,
                },
            }
            yield f"event: {CLOUDEVENT_TYPE}\nid: {window.record_id}\ndata: {json.dumps(envelope)}\n\n"
