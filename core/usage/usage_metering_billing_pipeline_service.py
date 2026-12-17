from __future__ import annotations

import json
import time
import uuid
import threading
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

from pydantic import ValidationError

from .auth import DEFAULT_SIGNING_SECRET, LocalRBACPolicy, Permission, Principal
from .contracts import (
    CANONICAL_ABI_VERSION,
    CANONICAL_OWNER,
    CLOUDEVENT_TYPE,
    ENDPOINT_PATH,
    FEATURE_ID,
    ISOLATE_COLD_START_SLA_MS,
    QUOTA_ENFORCEMENT_SLA_MS,
    SQLITE_TABLE_NAME,
    SemVer,
    check_abi_compatibility,
)
from .usage_metering_billing_pipeline_adapter import BillingMeteringAdapter
from .usage_metering_billing_pipeline_schema import (
    GENESIS_HASH,
    ABICompatibilityError,
    AuditEvent,
    AuditVerificationResult,
    CloudEventEnvelope,
    HealthSnapshot,
    IdempotencyConflictError,
    IsolateHookStage,
    IsolateHookTrace,
    MeteringRequest,
    PipelineStatus,
    QuotaDecision,
    QuotaEvaluation,
    QuotaExceededError,
    QuotaPolicy,
    RecordNotFoundError,
    UsageMetrics,
    UsagePipelineError,
    UsagePipelineRecord,
    compute_audit_chain_hash,
    compute_payload_hash,
)


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


class ABILensRegistry:
    """Versioned ABI lenses for v1/v2 schema evolution with SemVer compatibility checks."""

    def normalize_to_canonical(self, raw_payload: dict[str, Any]) -> tuple[dict[str, Any], str, list[str]]:
        """Validate SemVer compatibility and apply v1->v2 lens when needed."""
        abi_version = str(raw_payload.get("abi_version", CANONICAL_ABI_VERSION))
        compatible, reason = check_abi_compatibility(abi_version, CANONICAL_ABI_VERSION)
        if not compatible:
            raise ABICompatibilityError(
                f"Unsupported ABI version {abi_version!r}: {reason}",
                details={"abi_version": abi_version, "reason": reason},
            )

        parsed = SemVer.parse(abi_version)
        applied_lenses: list[str] = []
        normalized = dict(raw_payload)

        if parsed.major == 1:
            normalized = self._upgrade_v1_to_v2(normalized)
            applied_lenses.append("1.0.0->2.0.0")

        metadata = dict(normalized.get("metadata") or {})
        if applied_lenses:
            metadata["applied_abi_lenses"] = applied_lenses
        normalized["metadata"] = metadata
        normalized["abi_version"] = str(parsed)
        return normalized, str(parsed), applied_lenses

    def _upgrade_v1_to_v2(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Lens transforming legacy v1 usage payloads into canonical v2 MeteringRequest shape."""
        upgraded = dict(payload)
        if "service_name" in upgraded and "workload_id" not in upgraded:
            upgraded["workload_id"] = upgraded.pop("service_name")

        raw_metrics = upgraded.get("metrics")
        metrics_dict: dict[str, Any] = dict(raw_metrics) if isinstance(raw_metrics, dict) else {}

        legacy_map: tuple[tuple[str, str], ...] = (
            ("token_count", "tokens"),
            ("request_count", "api_calls"),
            ("gb_hours", "storage_gb_hours"),
            ("cpu_ms", "compute_ms"),
        )
        for old_key, new_key in legacy_map:
            if old_key in upgraded:
                metrics_dict.setdefault(new_key, upgraded.pop(old_key))
            if old_key in metrics_dict:
                metrics_dict.setdefault(new_key, metrics_dict.pop(old_key))

        upgraded["metrics"] = metrics_dict
        return upgraded

    def project_to_version(self, record: UsagePipelineRecord, target_version: str) -> dict[str, Any]:
        """Project a canonical v2 record to a requested compatible ABI version."""
        compatible, reason = check_abi_compatibility(CANONICAL_ABI_VERSION, target_version)
        if not compatible:
            raise ABICompatibilityError(
                f"Cannot project canonical record to ABI version {target_version!r}: {reason}",
                details={"target_version": target_version, "reason": reason},
            )
        parsed = SemVer.parse(target_version)
        base = record.model_dump(mode="json")
        if parsed.major == 1:
            return {
                "record_id": record.record_id,
                "tenant_id": record.tenant_id,
                "service_name": record.workload_id,
                "abi_version": str(parsed),
                "status": record.status.value,
                "token_count": record.metrics.tokens,
                "request_count": record.metrics.api_calls,
                "gb_hours": record.metrics.storage_gb_hours,
                "cpu_ms": record.metrics.compute_ms,
                "quota_decision": record.quota_evaluation.decision.value,
                "total_cost_usd": record.billing.total_cost_usd,
                "audit_head_hash": record.audit_head_hash,
                "created_at": record.created_at,
            }
        return base


class CapabilityIsolate:
    """Capability-scoped metering isolate with deterministic lifecycle hooks."""

    REQUIRED_CAPABILITIES: frozenset[str] = frozenset({"init", "meter", "enforce_quota", "flush"})

    def __init__(
        self,
        tenant_id: str,
        workload_id: str,
        capabilities: frozenset[str] | None = None,
    ) -> None:
        self.isolate_id: str = f"iso-{uuid.uuid4().hex[:12]}"
        self.tenant_id: str = tenant_id
        self.workload_id: str = workload_id
        self.capabilities: frozenset[str] = capabilities or self.REQUIRED_CAPABILITIES
        self._buffer: dict[str, float] = {}
        self.initialized: bool = False

    def _require_capability(self, cap: str) -> None:
        if cap not in self.capabilities:
            raise UsagePipelineError(
                f"Isolate {self.isolate_id} missing capability {cap!r}",
                status_code=403,
                code="ISOLATE_CAPABILITY_DENIED",
            )

    def init(self, tenant_id: str, workload_id: str) -> dict[str, Any]:
        self._require_capability("init")
        self.initialized = True
        self._buffer = {"tokens": 0.0, "api_calls": 0.0, "storage_gb_hours": 0.0, "compute_ms": 0.0}
        return {"isolate_id": self.isolate_id, "tenant_id": tenant_id, "workload_id": workload_id}

    def meter(self, metrics: dict[str, float]) -> dict[str, float]:
        self._require_capability("meter")
        for key, value in metrics.items():
            self._buffer[key] = self._buffer.get(key, 0.0) + float(value)
        return dict(self._buffer)

    def enforce_quota(self, metrics: dict[str, float], policy: dict[str, Any]) -> dict[str, Any]:
        self._require_capability("enforce_quota")
        burst_ratio = float(policy.get("burst_allowance_ratio", 0.15))
        checks: tuple[tuple[str, float, float, float], ...] = (
            (
                "tokens",
                float(metrics.get("tokens", 0.0)),
                float(policy["soft_limit_tokens"]),
                float(policy["hard_limit_tokens"]),
            ),
            (
                "api_calls",
                float(metrics.get("api_calls", 0.0)),
                float(policy["soft_limit_api_calls"]),
                float(policy["hard_limit_api_calls"]),
            ),
            (
                "storage_gb_hours",
                float(metrics.get("storage_gb_hours", 0.0)),
                float(policy["soft_limit_storage_gb_hours"]),
                float(policy["hard_limit_storage_gb_hours"]),
            ),
            (
                "compute_ms",
                float(metrics.get("compute_ms", 0.0)),
                float(policy["soft_limit_compute_ms"]),
                float(policy["hard_limit_compute_ms"]),
            ),
        )

        exceeded_hard: list[str] = []
        exceeded_burst: list[str] = []
        exceeded_soft: list[str] = []
        ratios: dict[str, float] = {}

        for dim, value, soft_lim, hard_lim in checks:
            ratios[dim] = round(value / hard_lim, 6) if hard_lim > 0 else 0.0
            burst_lim = hard_lim * (1.0 + burst_ratio)
            if value > burst_lim:
                exceeded_burst.append(dim)
            elif value > hard_lim:
                exceeded_hard.append(dim)
            elif value > soft_lim:
                exceeded_soft.append(dim)

        if exceeded_burst:
            decision = QuotaDecision.HARD_LIMIT_DENIED
            exceeded = exceeded_burst
            burst_used = False
        elif exceeded_hard:
            decision = QuotaDecision.BURST_ALLOWED
            exceeded = exceeded_hard
            burst_used = True
        elif exceeded_soft:
            decision = QuotaDecision.SOFT_LIMIT_WARNING
            exceeded = exceeded_soft
            burst_used = False
        else:
            decision = QuotaDecision.ALLOWED
            exceeded = []
            burst_used = False

        return {
            "decision": decision,
            "exceeded_dimensions": exceeded,
            "burst_used": burst_used,
            "utilization_ratios": ratios,
        }

    def flush(self) -> dict[str, Any]:
        self._require_capability("flush")
        snapshot = dict(self._buffer)
        self._buffer.clear()
        return snapshot


class CapabilityIsolateScheduler:
    """Schedules tenant-scoped isolates and executes deterministic lifecycle hooks."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._isolates: dict[tuple[str, str], CapabilityIsolate] = {}

    def run_pipeline(
        self,
        tenant_id: str,
        workload_id: str,
        metrics: UsageMetrics,
        policy: QuotaPolicy,
        *,
        force_cold_start: bool = False,
    ) -> tuple[float, QuotaEvaluation, list[IsolateHookTrace]]:
        key = (tenant_id, workload_id)
        traces: list[IsolateHookTrace] = []

        t_cold_start = time.perf_counter()
        with self._lock:
            isolate = None if force_cold_start else self._isolates.get(key)
            if isolate is None:
                isolate = CapabilityIsolate(tenant_id=tenant_id, workload_id=workload_id)
                self._isolates[key] = isolate
        cold_start_ms = round((time.perf_counter() - t_cold_start) * 1000.0, 4)

        # Stage 1: init
        t0 = time.perf_counter()
        init_res = isolate.init(tenant_id, workload_id)
        traces.append(
            IsolateHookTrace(
                stage=IsolateHookStage.INIT,
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 4),
                status="ok",
                detail=f"isolate={init_res['isolate_id']}",
            )
        )

        # Stage 2: meter
        metrics_dict = {
            "tokens": float(metrics.tokens),
            "api_calls": float(metrics.api_calls),
            "storage_gb_hours": float(metrics.storage_gb_hours),
            "compute_ms": float(metrics.compute_ms),
        }
        t1 = time.perf_counter()
        isolate.meter(metrics_dict)
        traces.append(
            IsolateHookTrace(
                stage=IsolateHookStage.METER,
                duration_ms=round((time.perf_counter() - t1) * 1000.0, 4),
                status="ok",
                detail=f"tokens={metrics.tokens},api_calls={metrics.api_calls}",
            )
        )

        # Stage 3: enforce_quota
        t2 = time.perf_counter()
        quota_res = isolate.enforce_quota(metrics_dict, policy.model_dump())
        quota_ms = round((time.perf_counter() - t2) * 1000.0, 4)
        decision: QuotaDecision = quota_res["decision"]
        traces.append(
            IsolateHookTrace(
                stage=IsolateHookStage.ENFORCE_QUOTA,
                duration_ms=quota_ms,
                status="denied" if decision == QuotaDecision.HARD_LIMIT_DENIED else "ok",
                detail=f"decision={decision.value}",
            )
        )

        # Stage 4: flush
        t3 = time.perf_counter()
        isolate.flush()
        traces.append(
            IsolateHookTrace(
                stage=IsolateHookStage.FLUSH,
                duration_ms=round((time.perf_counter() - t3) * 1000.0, 4),
                status="ok",
                detail="flushed",
            )
        )

        evaluation = QuotaEvaluation(
            decision=decision,
            evaluation_ms=quota_ms,
            exceeded_dimensions=list(quota_res["exceeded_dimensions"]),
            burst_used=bool(quota_res["burst_used"]),
            utilization_ratios=dict(quota_res["utilization_ratios"]),
        )
        return cold_start_ms, evaluation, traces


class OTelMetricsCollector:
    """OpenTelemetry-compatible in-process telemetry collector."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._counters: dict[str, int] = {
            "usage_pipeline_requests_total": 0,
            "usage_pipeline_quota_denials_total": 0,
            "usage_pipeline_idempotency_replays_total": 0,
            "usage_pipeline_degraded_fallbacks_total": 0,
            "usage_pipeline_tokens_total": 0,
            "usage_pipeline_api_calls_total": 0,
        }
        self._cold_start_samples: list[float] = []
        self._quota_eval_samples: list[float] = []

    def inc(self, metric_name: str, amount: int = 1) -> None:
        with self._lock:
            self._counters[metric_name] = self._counters.get(metric_name, 0) + amount

    def observe_cold_start(self, duration_ms: float) -> None:
        with self._lock:
            self._cold_start_samples.append(duration_ms)

    def observe_quota_eval(self, duration_ms: float) -> None:
        with self._lock:
            self._quota_eval_samples.append(duration_ms)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            cold_max = max(self._cold_start_samples) if self._cold_start_samples else 0.0
            cold_avg = (
                round(sum(self._cold_start_samples) / len(self._cold_start_samples), 4)
                if self._cold_start_samples
                else 0.0
            )
            quota_max = max(self._quota_eval_samples) if self._quota_eval_samples else 0.0
            quota_avg = (
                round(sum(self._quota_eval_samples) / len(self._quota_eval_samples), 4)
                if self._quota_eval_samples
                else 0.0
            )
            return {
                "instrumentation_scope": f"{FEATURE_ID}:{CANONICAL_OWNER}",
                "counters": dict(self._counters),
                "histograms": {
                    "isolate_cold_start_ms": {
                        "count": len(self._cold_start_samples),
                        "avg_ms": cold_avg,
                        "max_ms": cold_max,
                        "sla_target_ms": ISOLATE_COLD_START_SLA_MS,
                        "sla_met": cold_max < ISOLATE_COLD_START_SLA_MS,
                    },
                    "quota_enforcement_ms": {
                        "count": len(self._quota_eval_samples),
                        "avg_ms": quota_avg,
                        "max_ms": quota_max,
                        "sla_target_ms": QUOTA_ENFORCEMENT_SLA_MS,
                        "sla_met": quota_max < QUOTA_ENFORCEMENT_SLA_MS,
                    },
                },
            }


class UsageMeteringBillingPipelineService:
    """Core orchestrator for R07-F08 Usage Metering & Billing Pipeline."""

    def __init__(
        self,
        adapter: BillingMeteringAdapter | None = None,
        rbac_policy: LocalRBACPolicy | None = None,
        signing_secret: str = DEFAULT_SIGNING_SECRET,
    ) -> None:
        self.adapter: BillingMeteringAdapter = adapter or BillingMeteringAdapter()
        self.rbac: LocalRBACPolicy = rbac_policy or LocalRBACPolicy()
        self.signing_secret: str = signing_secret
        self.abi_registry: ABILensRegistry = ABILensRegistry()
        self.scheduler: CapabilityIsolateScheduler = CapabilityIsolateScheduler()
        self.metrics: OTelMetricsCollector = OTelMetricsCollector()

    def ingest_usage(
        self,
        principal: Principal,
        raw_payload: dict[str, Any],
        *,
        idempotency_key: str | None = None,
        force_cold_start: bool = False,
    ) -> tuple[UsagePipelineRecord, bool]:
        """Ingest usage metrics, enforce quotas, calculate billing, and record audit chain."""
        requested_tenant = raw_payload.get("tenant_id")
        target_tenant = str(requested_tenant) if requested_tenant is not None else principal.tenant_id
        self.rbac.authorize(principal, Permission.USAGE_WRITE, target_tenant_id=target_tenant)

        payload_hash = compute_payload_hash(raw_payload)
        if idempotency_key:
            existing = self.adapter.state_store.get_idempotency_entry(principal.tenant_id, idempotency_key)
            if existing is not None:
                stored_hash, cached_body = existing
                if stored_hash != payload_hash:
                    raise IdempotencyConflictError(
                        f"Idempotency key {idempotency_key!r} already used with a different payload",
                        details={"idempotency_key": idempotency_key},
                    )
                self.metrics.inc("usage_pipeline_idempotency_replays_total")
                return UsagePipelineRecord.model_validate(cached_body), True

        normalized_payload, source_abi, _lenses = self.abi_registry.normalize_to_canonical(raw_payload)
        try:
            req = MeteringRequest.model_validate(normalized_payload)
        except ValidationError as exc:
            raise UsagePipelineError(
                f"Invalid metering request payload: {exc.errors()}",
                status_code=400,
                code="VALIDATION_ERROR",
                details={"errors": exc.errors()},
            ) from exc

        cold_start_ms, quota_eval, hook_traces = self.scheduler.run_pipeline(
            tenant_id=principal.tenant_id,
            workload_id=req.workload_id,
            metrics=req.metrics,
            policy=req.quota_policy,
            force_cold_start=force_cold_start,
        )
        self.metrics.observe_cold_start(cold_start_ms)
        self.metrics.observe_quota_eval(quota_eval.evaluation_ms)

        if quota_eval.decision == QuotaDecision.HARD_LIMIT_DENIED and req.quota_policy.enforce_hard_limit:
            self.metrics.inc("usage_pipeline_quota_denials_total")
            raise QuotaExceededError(
                f"Hard quota limit exceeded for dimensions: {', '.join(quota_eval.exceeded_dimensions)}",
                details={
                    "decision": quota_eval.decision.value,
                    "exceeded_dimensions": quota_eval.exceeded_dimensions,
                    "evaluation_ms": quota_eval.evaluation_ms,
                },
            )

        billing = self.adapter.compute_billing(req.metrics, req.quota_policy, req.pricing_rates)
        record_id = f"umr-{uuid.uuid4().hex[:16]}"
        created_at = _utc_now_iso()

        # Build tamper-evident SHA-256 hash-chained audit trail
        audit_steps: tuple[tuple[str, dict[str, Any]], ...] = (
            (
                "usage_ingested",
                {
                    "tenant_id": principal.tenant_id,
                    "workload_id": req.workload_id,
                    "abi_version": source_abi,
                    "metrics": req.metrics.model_dump(),
                },
            ),
            (
                "quota_evaluated",
                {
                    "decision": quota_eval.decision.value,
                    "exceeded_dimensions": quota_eval.exceeded_dimensions,
                    "burst_used": quota_eval.burst_used,
                },
            ),
            (
                "billing_computed",
                {
                    "base_cost_usd": billing.base_cost_usd,
                    "overage_cost_usd": billing.overage_cost_usd,
                    "total_cost_usd": billing.total_cost_usd,
                },
            ),
        )

        prev_hash = GENESIS_HASH
        audit_events: list[AuditEvent] = []
        for seq, (action, step_payload) in enumerate(audit_steps, start=1):
            event_hash = compute_audit_chain_hash(prev_hash, step_payload)
            audit_events.append(
                AuditEvent(
                    seq=seq,
                    event_id=f"aud-{uuid.uuid4().hex[:12]}",
                    record_id=record_id,
                    tenant_id=principal.tenant_id,
                    action=action,
                    timestamp=created_at,
                    prev_hash=prev_hash,
                    event_hash=event_hash,
                    payload=step_payload,
                )
            )
            prev_hash = event_hash

        cloudevent = CloudEventEnvelope(
            id=f"ce-{uuid.uuid4().hex[:16]}",
            source=ENDPOINT_PATH,
            type=CLOUDEVENT_TYPE,
            subject=f"tenant/{principal.tenant_id}/record/{record_id}",
            time=created_at,
            data={
                "record_id": record_id,
                "tenant_id": principal.tenant_id,
                "workload_id": req.workload_id,
                "quota_decision": quota_eval.decision.value,
                "total_cost_usd": billing.total_cost_usd,
                "audit_head_hash": prev_hash,
            },
        )

        status = (
            PipelineStatus.THROTTLED
            if quota_eval.decision == QuotaDecision.HARD_LIMIT_DENIED
            else PipelineStatus.COMPLETED
        )

        record = UsagePipelineRecord(
            record_id=record_id,
            tenant_id=principal.tenant_id,
            workload_id=req.workload_id,
            abi_version=source_abi,
            canonical_abi_version=CANONICAL_ABI_VERSION,
            status=status,
            degraded_mode=False,
            metrics=req.metrics,
            quota_evaluation=quota_eval,
            billing=billing,
            isolate_cold_start_ms=cold_start_ms,
            hook_traces=hook_traces,
            audit_head_hash=prev_hash,
            cloudevent=cloudevent,
            created_at=created_at,
            idempotency_key=idempotency_key,
            metadata=req.metadata,
        )

        degraded = self.adapter.dispatch_to_primary(principal.tenant_id, record)
        if degraded:
            record = record.model_copy(
                update={
                    "degraded_mode": True,
                    "status": PipelineStatus.DEGRADED,
                }
            )
            self.metrics.inc("usage_pipeline_degraded_fallbacks_total")

        self.adapter.state_store.save_record(record)
        for event in audit_events:
            self.adapter.state_store.append_audit_event(event)

        if idempotency_key:
            self.adapter.state_store.save_idempotency_entry(
                principal.tenant_id,
                idempotency_key,
                payload_hash,
                record.model_dump(mode="json"),
            )

        self.metrics.inc("usage_pipeline_requests_total")
        self.metrics.inc("usage_pipeline_tokens_total", req.metrics.tokens)
        self.metrics.inc("usage_pipeline_api_calls_total", req.metrics.api_calls)
        return record, False

    def get_record(self, principal: Principal, record_id: str) -> UsagePipelineRecord:
        self.rbac.authorize(principal, Permission.USAGE_READ)
        record = self.adapter.state_store.get_record(record_id)
        if record is None:
            raise RecordNotFoundError(f"Usage record {record_id!r} not found")
        self.rbac.assert_tenant_access(principal, record.tenant_id)
        return record

    def list_records(self, principal: Principal, limit: int = 50, offset: int = 0) -> list[UsagePipelineRecord]:
        self.rbac.authorize(principal, Permission.USAGE_READ)
        return self.adapter.state_store.list_records(principal.tenant_id, limit=limit, offset=offset)

    def verify_audit_trail(self, principal: Principal, record_id: str) -> AuditVerificationResult:
        self.rbac.authorize(principal, Permission.USAGE_VERIFY)
        record = self.adapter.state_store.get_record(record_id)
        if record is None:
            raise RecordNotFoundError(f"Usage record {record_id!r} not found")
        self.rbac.assert_tenant_access(principal, record.tenant_id)

        events = self.adapter.state_store.list_audit_events(record_id)
        if not events:
            return AuditVerificationResult(
                record_id=record_id,
                tenant_id=record.tenant_id,
                valid=False,
                checked_events=0,
                head_hash=GENESIS_HASH,
                broken_at_seq=1,
                reason="missing_audit_events",
            )

        expected_prev = GENESIS_HASH
        for event in events:
            if event.prev_hash != expected_prev:
                return AuditVerificationResult(
                    record_id=record_id,
                    tenant_id=record.tenant_id,
                    valid=False,
                    checked_events=event.seq,
                    head_hash=event.event_hash,
                    broken_at_seq=event.seq,
                    reason="prev_hash_mismatch",
                )
            recomputed = compute_audit_chain_hash(event.prev_hash, event.payload)
            if recomputed != event.event_hash:
                return AuditVerificationResult(
                    record_id=record_id,
                    tenant_id=record.tenant_id,
                    valid=False,
                    checked_events=event.seq,
                    head_hash=event.event_hash,
                    broken_at_seq=event.seq,
                    reason="event_hash_tampered",
                )
            expected_prev = event.event_hash

        if expected_prev != record.audit_head_hash:
            return AuditVerificationResult(
                record_id=record_id,
                tenant_id=record.tenant_id,
                valid=False,
                checked_events=len(events),
                head_hash=expected_prev,
                broken_at_seq=events[-1].seq,
                reason="record_head_hash_mismatch",
            )

        return AuditVerificationResult(
            record_id=record_id,
            tenant_id=record.tenant_id,
            valid=True,
            checked_events=len(events),
            head_hash=expected_prev,
            broken_at_seq=None,
            reason="ok",
        )

    def stream_cloudevents_sse(self, principal: Principal, limit: int = 20) -> Iterator[str]:
        """Yield Server-Sent Events (SSE) frames wrapping CloudEvents 1.0 payloads."""
        self.rbac.authorize(principal, Permission.USAGE_STREAM)
        records = self.adapter.state_store.list_records(principal.tenant_id, limit=limit, offset=0)
        for record in records:
            ce = record.cloudevent.model_dump(mode="json")
            yield (f"id: {ce['id']}\nevent: {CLOUDEVENT_TYPE}\ndata: {json.dumps(ce, sort_keys=True)}\n\n")

    def project_record_abi(self, principal: Principal, record_id: str, target_version: str) -> dict[str, Any]:
        record = self.get_record(principal, record_id)
        return self.abi_registry.project_to_version(record, target_version)

    def healthz(self) -> HealthSnapshot:
        sqlite_health = self.adapter.state_store.health_check()
        degraded = self.adapter.is_degraded
        status = "degraded" if degraded else ("ok" if sqlite_health.get("ok") else "unhealthy")
        return HealthSnapshot(
            status=status,
            feature_id=FEATURE_ID,
            canonical_owner=CANONICAL_OWNER,
            degraded_mode=degraded,
            sqlite_table=SQLITE_TABLE_NAME,
            record_count=int(sqlite_health.get("record_count", 0)),
            otel_metrics=self.metrics.snapshot(),
        )
