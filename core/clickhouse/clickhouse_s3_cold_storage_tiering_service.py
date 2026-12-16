from __future__ import annotations

import re
import json
import math
import time
import uuid
import threading
from collections import OrderedDict, deque
from collections.abc import AsyncIterator, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import ROUND_HALF_UP, Decimal
from typing import Any, Protocol, runtime_checkable

from .clickhouse_s3_cold_storage_tiering_schema import (
    DOMAIN_EVENT_TYPE,
    FLAGS_CONTRACT_ID,
    OTEL_CONTRACT_ID,
    ConfidenceBand,
    DomainEventEnvelope,
    FlagEvalResult,
    IdempotencyConflictError,
    InferenceMode,
    IntegrityVerificationError,
    InvalidStateTransitionError,
    OpenNotionCoreF04StateRecord,
    OTelSpanRecord,
    PartitionTelemetryInput,
    PartitionTieringDecision,
    ProviderUnavailableError,
    RecordNotFoundError,
    SourceSpanGrounding,
    StateStatus,
    StateTransitionRecord,
    StorageTier,
    TieringAnalysisRequest,
    TieringAnalysisResult,
    TieringError,
    TieringExecutionResponse,
    TieringPolicyConfig,
    WebhookDeliveryReceipt,
    canonical_json_bytes,
    compute_audit_checksum,
    compute_sha256_hex,
)

GENESIS_AUDIT_CHECKSUM = "0" * 64
_BYTES_PER_GIB = Decimal(1024**3)
_FOUR_PLACES = Decimal("0.0001")
_UNSAFE_IDENTIFIER_CHARS_RE = re.compile(r"[^A-Za-z0-9_.-]")
_SQL_COMMENT_SEQ_RE = re.compile(r"-{2,}")

_TERMINAL_COMPLETED_STATUSES: frozenset[StateStatus] = frozenset(
    {StateStatus.COMPLETED, StateStatus.DEGRADED_COMPLETED}
)

_ALLOWED_TRANSITIONS: dict[StateStatus | None, frozenset[StateStatus]] = {
    None: frozenset({StateStatus.PENDING}),
    StateStatus.PENDING: frozenset({StateStatus.EVALUATING, StateStatus.FAILED}),
    StateStatus.EVALUATING: frozenset(
        {
            StateStatus.COMPLETED,
            StateStatus.DEGRADED_COMPLETED,
            StateStatus.FAILED,
        }
    ),
    StateStatus.COMPLETED: frozenset(),
    StateStatus.DEGRADED_COMPLETED: frozenset(),
    StateStatus.FAILED: frozenset(),
}


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _format_sse(event: str, data: dict[str, Any]) -> str:
    payload = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return f"event: {event}\ndata: {payload}\n\n"


@dataclass(frozen=True)
class PersistenceResult:
    value: Any
    degraded_fallback_used: bool = False


@runtime_checkable
class StatePersistenceProtocol(Protocol):
    def save_record(
        self,
        record: OpenNotionCoreF04StateRecord,
        *,
        allow_fallback: bool = True,
    ) -> PersistenceResult: ...

    def get_by_idempotency_key(
        self,
        tenant_id: str,
        idempotency_key: str,
        *,
        allow_fallback: bool = True,
    ) -> PersistenceResult: ...

    def get_by_id(
        self,
        tenant_id: str,
        record_id: str,
        *,
        allow_fallback: bool = True,
    ) -> PersistenceResult: ...

    def list_records(
        self,
        tenant_id: str,
        limit: int = 50,
        *,
        allow_fallback: bool = True,
    ) -> PersistenceResult: ...

    def publish_domain_event(
        self,
        event: DomainEventEnvelope,
        *,
        allow_fallback: bool = True,
    ) -> PersistenceResult: ...

    def healthz(self) -> dict[str, Any]: ...


@runtime_checkable
class R38RouterProtocol(Protocol):
    def score_partitions(
        self,
        tenant_id: str,
        request: TieringAnalysisRequest,
        correlation_id: str,
    ) -> dict[str, float]: ...


@runtime_checkable
class WebhookDispatcherProtocol(Protocol):
    def dispatch(
        self,
        webhook_url: str,
        payload: dict[str, Any],
        secret: str | None,
        correlation_id: str,
    ) -> WebhookDeliveryReceipt: ...


class BoundedOTelSpanBuffer:
    def __init__(self, maxlen: int = 1000) -> None:
        self._lock = threading.Lock()
        self._buffer: deque[OTelSpanRecord] = deque(maxlen=maxlen)

    def emit(
        self,
        *,
        name: str,
        tenant_id: str,
        correlation_id: str,
        status: str,
        duration_ms: float,
        attributes: dict[str, Any] | None = None,
        trace_id: str | None = None,
        span_id: str | None = None,
    ) -> OTelSpanRecord:
        record = OTelSpanRecord(
            contract_id=OTEL_CONTRACT_ID,
            trace_id=trace_id or uuid.uuid4().hex,
            span_id=span_id or uuid.uuid4().hex[:16],
            name=name,
            tenant_id=tenant_id,
            correlation_id=correlation_id,
            status=status,
            duration_ms=round(max(0.0, duration_ms), 3),
            attributes=dict(attributes) if attributes is not None else {},
            timestamp=_utc_now_iso(),
        )
        with self._lock:
            self._buffer.append(record)
        return record

    def snapshot(self) -> list[OTelSpanRecord]:
        with self._lock:
            return list(self._buffer)

    def clear(self) -> None:
        with self._lock:
            self._buffer.clear()

    def count(self) -> int:
        with self._lock:
            return len(self._buffer)


class LocalFeatureFlagEvaluator:
    DEFAULT_FLAGS: dict[str, bool] = {
        "r07_f04_hybrid_r38_routing": True,
        "r07_f04_deterministic_fallback": True,
        "r07_f04_webhook_callbacks": True,
        "r07_f04_strict_source_grounding": True,
    }

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._overrides: dict[str, tuple[bool, str]] = {}

    def evaluate(self, flag_key: str, tenant_id: str) -> FlagEvalResult:
        with self._lock:
            override = self._overrides.get(flag_key)
        if override is not None:
            enabled, variant = override
            reason = "local_override"
        elif flag_key in self.DEFAULT_FLAGS:
            enabled = self.DEFAULT_FLAGS[flag_key]
            variant = "default_on" if enabled else "default_off"
            reason = "static_local_default"
        else:
            enabled = False
            variant = "unknown_default_off"
            reason = "unregistered_flag"
        return FlagEvalResult(
            contract_id=FLAGS_CONTRACT_ID,
            flag_key=flag_key,
            tenant_id=tenant_id,
            enabled=enabled,
            variant=variant,
            reason=reason,
            evaluated_at=_utc_now_iso(),
        )

    def set_override(
        self,
        flag_key: str,
        enabled: bool,
        variant: str = "override",
    ) -> None:
        with self._lock:
            self._overrides[flag_key] = (enabled, variant)

    def clear_override(self, flag_key: str) -> None:
        with self._lock:
            self._overrides.pop(flag_key, None)


class _RefCountedLock:
    __slots__ = ("lock", "ref_count")

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.ref_count = 0


class _BoundedKeyLockManager:
    def __init__(self, max_entries: int = 4096) -> None:
        self._max_entries = max(1, max_entries)
        self._guard = threading.Lock()
        self._entries: OrderedDict[tuple[str, str], _RefCountedLock] = OrderedDict()

    @contextmanager
    def acquire(self, tenant_id: str, idempotency_key: str) -> Iterator[None]:
        key = (tenant_id, idempotency_key)
        with self._guard:
            entry = self._entries.get(key)
            if entry is None:
                entry = _RefCountedLock()
                self._entries[key] = entry
            else:
                self._entries.move_to_end(key)
            entry.ref_count += 1
            self._evict_unlocked()

        entry.lock.acquire()
        try:
            yield
        finally:
            entry.lock.release()
            with self._guard:
                entry.ref_count -= 1
                self._evict_unlocked()

    def _evict_unlocked(self) -> None:
        if len(self._entries) <= self._max_entries:
            return
        to_remove: list[tuple[str, str]] = []
        excess = len(self._entries) - self._max_entries
        for key, entry in self._entries.items():
            if entry.ref_count == 0:
                to_remove.append(key)
                if len(to_remove) >= excess:
                    break
        for key in to_remove:
            del self._entries[key]


class HybridTieringScoringEngine:
    @staticmethod
    def sanitize_identifier(value: str, field_name: str) -> str:
        cleaned = _UNSAFE_IDENTIFIER_CHARS_RE.sub("", value)
        cleaned = _SQL_COMMENT_SEQ_RE.sub("_", cleaned)
        cleaned = cleaned.strip(".")
        if not cleaned:
            raise TieringError(
                f"Invalid ClickHouse identifier for {field_name}: no safe characters remaining.",
                code="OWN14_INVALID_IDENTIFIER",
                http_status=422,
                retryable=False,
                details={"field": field_name},
            )
        return cleaned[:128]

    @staticmethod
    def _telemetry_summary_text(partition: PartitionTelemetryInput) -> str:
        return (
            f"db={partition.database};"
            f"table={partition.table};"
            f"size_bytes={partition.size_bytes};"
            f"rows={partition.row_count};"
            f"age_days={partition.age_days};"
            f"queries_30d={partition.queries_last_30d};"
            f"compression={partition.compression_ratio}"
        )

    def score_partition_heuristic(
        self,
        partition: PartitionTelemetryInput,
        policy: TieringPolicyConfig,
    ) -> float:
        hot_max = max(1.0, float(policy.hot_max_age_days))
        warm_max = max(hot_max + 1.0, float(policy.warm_max_age_days))
        archive_min = max(warm_max + 1.0, float(policy.archive_min_age_days))

        if partition.age_days <= hot_max:
            age_score = 0.25 * (partition.age_days / hot_max)
        elif partition.age_days <= warm_max:
            age_score = 0.25 + 0.30 * ((partition.age_days - hot_max) / (warm_max - hot_max))
        elif partition.age_days < archive_min:
            age_score = 0.55 + 0.30 * ((partition.age_days - warm_max) / (archive_min - warm_max))
        else:
            overflow = min(1.0, (partition.age_days - archive_min) / archive_min)
            age_score = 0.85 + 0.15 * overflow

        inactivity_score = 1.0 / (1.0 + math.log1p(float(partition.queries_last_30d)))

        if policy.min_size_bytes_for_s3 <= 0:
            size_score = 1.0
        else:
            size_score = min(1.0, float(partition.size_bytes) / float(policy.min_size_bytes_for_s3))

        compression_score = min(1.0, partition.compression_ratio / 8.0)

        raw = 0.45 * age_score + 0.35 * inactivity_score + 0.15 * size_score + 0.05 * compression_score
        clamped = max(0.0, min(1.0, raw))
        return round(clamped, 6)

    def calibrate_confidence(
        self,
        raw_score: float,
        has_r38_signal: bool,
        has_source_excerpt: bool,
    ) -> tuple[float, ConfidenceBand]:
        margin = abs(max(0.0, min(1.0, raw_score)) - 0.5) * 2.0
        logit = 2.4 * margin + (0.45 if has_r38_signal else 0.0) + (0.25 if has_source_excerpt else 0.0) - 0.35
        calibrated = 1.0 / (1.0 + math.exp(-logit))
        calibrated = round(max(0.05, min(0.99, calibrated)), 4)

        if calibrated >= 0.80:
            band = ConfidenceBand.HIGH
        elif calibrated >= 0.55:
            band = ConfidenceBand.MEDIUM
        else:
            band = ConfidenceBand.LOW
        return calibrated, band

    def build_source_spans(
        self,
        partition: PartitionTelemetryInput,
    ) -> list[SourceSpanGrounding]:
        spans: list[SourceSpanGrounding] = []

        pid_excerpt = partition.partition_id
        spans.append(
            SourceSpanGrounding(
                span_id=f"{partition.partition_id}:partition_id",
                partition_id=partition.partition_id,
                field_path="partition_id",
                excerpt=pid_excerpt,
                start_offset=0,
                end_offset=len(pid_excerpt),
                content_sha256=compute_sha256_hex(pid_excerpt),
            )
        )

        summary_text = self._telemetry_summary_text(partition)
        spans.append(
            SourceSpanGrounding(
                span_id=f"{partition.partition_id}:telemetry_summary",
                partition_id=partition.partition_id,
                field_path="telemetry_summary",
                excerpt=summary_text,
                start_offset=0,
                end_offset=len(summary_text),
                content_sha256=compute_sha256_hex(summary_text),
            )
        )

        if partition.source_log_excerpt:
            log_excerpt = partition.source_log_excerpt[:256]
            spans.append(
                SourceSpanGrounding(
                    span_id=f"{partition.partition_id}:source_log_excerpt",
                    partition_id=partition.partition_id,
                    field_path="source_log_excerpt",
                    excerpt=log_excerpt,
                    start_offset=0,
                    end_offset=len(log_excerpt),
                    content_sha256=compute_sha256_hex(log_excerpt),
                )
            )

        return spans

    def verify_source_span(
        self,
        span: SourceSpanGrounding,
        partition: PartitionTelemetryInput,
    ) -> bool:
        if span.partition_id != partition.partition_id:
            return False
        if span.start_offset < 0 or span.end_offset < span.start_offset:
            return False
        if (span.end_offset - span.start_offset) != len(span.excerpt):
            return False
        if compute_sha256_hex(span.excerpt) != span.content_sha256:
            return False

        if span.field_path == "partition_id":
            source_text = partition.partition_id
        elif span.field_path == "telemetry_summary":
            source_text = self._telemetry_summary_text(partition)
        elif span.field_path == "source_log_excerpt":
            source_text = partition.source_log_excerpt
        else:
            return False

        return source_text[span.start_offset : span.end_offset] == span.excerpt

    def recommend_tier(
        self,
        partition: PartitionTelemetryInput,
        raw_score: float,
        policy: TieringPolicyConfig,
    ) -> StorageTier:
        meets_size = partition.size_bytes >= policy.min_size_bytes_for_s3

        if (
            meets_size
            and partition.age_days >= policy.archive_min_age_days
            and partition.queries_last_30d <= 2
            and raw_score >= 0.80
        ):
            return StorageTier.ARCHIVE_GLACIER

        if (
            meets_size
            and (partition.age_days >= policy.cold_s3_min_age_days or raw_score >= 0.65)
            and partition.queries_last_30d <= 50
        ):
            return StorageTier.COLD_S3

        if partition.age_days >= policy.hot_max_age_days or raw_score >= 0.35:
            return StorageTier.WARM

        return StorageTier.HOT

    def build_clickhouse_ttl_sql(
        self,
        partition: PartitionTelemetryInput,
        recommended_tier: StorageTier,
        policy: TieringPolicyConfig,
    ) -> str:
        safe_db = self.sanitize_identifier(partition.database, "database")
        safe_table = self.sanitize_identifier(partition.table, "table")
        safe_partition = self.sanitize_identifier(partition.partition_id, "partition_id")

        if recommended_tier == StorageTier.COLD_S3:
            return f"ALTER TABLE {safe_db}.{safe_table} MOVE PARTITION '{safe_partition}' TO DISK 's3_cold';"
        if recommended_tier == StorageTier.ARCHIVE_GLACIER:
            return f"ALTER TABLE {safe_db}.{safe_table} MOVE PARTITION '{safe_partition}' TO DISK 's3_archive_glacier';"
        if recommended_tier == StorageTier.WARM:
            return (
                f"ALTER TABLE {safe_db}.{safe_table} "
                f"MODIFY TTL event_date + INTERVAL {policy.cold_s3_min_age_days} DAY "
                f"TO DISK 's3_cold';"
            )
        return (
            f"ALTER TABLE {safe_db}.{safe_table} "
            f"MODIFY TTL event_date + INTERVAL {policy.warm_max_age_days} DAY "
            f"TO VOLUME 'warm_volume';"
        )

    @staticmethod
    def _cost_per_gb_for_tier(
        tier: StorageTier,
        policy: TieringPolicyConfig,
    ) -> Decimal:
        if tier == StorageTier.HOT:
            return policy.hot_cost_per_gb_month_usd
        if tier == StorageTier.WARM:
            return (policy.hot_cost_per_gb_month_usd + policy.s3_cold_cost_per_gb_month_usd) / Decimal("2")
        if tier == StorageTier.COLD_S3:
            return policy.s3_cold_cost_per_gb_month_usd
        return policy.archive_cost_per_gb_month_usd

    def estimate_monthly_savings_usd(
        self,
        partition: PartitionTelemetryInput,
        recommended_tier: StorageTier,
        policy: TieringPolicyConfig,
    ) -> Decimal:
        size_gb = Decimal(partition.size_bytes) / _BYTES_PER_GIB
        current_cost = self._cost_per_gb_for_tier(partition.current_tier, policy)
        target_cost = self._cost_per_gb_for_tier(recommended_tier, policy)
        savings = (current_cost - target_cost) * size_gb
        if savings < Decimal("0"):
            savings = Decimal("0")
        return savings.quantize(_FOUR_PLACES, rounding=ROUND_HALF_UP)

    @staticmethod
    def compute_result_checksum(result_payload: dict[str, Any]) -> str:
        filtered = {k: v for k, v in result_payload.items() if k != "result_checksum"}
        return compute_sha256_hex(canonical_json_bytes(filtered))

    def evaluate_batch(
        self,
        tenant_id: str,
        request: TieringAnalysisRequest,
        correlation_id: str,
        *,
        r38_router: R38RouterProtocol | None = None,
        use_r38: bool = True,
        allow_deterministic_fallback: bool = True,
        strict_grounding: bool = True,
    ) -> tuple[TieringAnalysisResult, bool]:
        r38_scores: dict[str, float] | None = None
        inference_mode = InferenceMode.DETERMINISTIC_HEURISTIC
        degraded_fallback_used = False

        if r38_router is not None and request.prefer_r38_router and use_r38:
            try:
                raw_r38 = r38_router.score_partitions(tenant_id, request, correlation_id)
                if isinstance(raw_r38, dict) and raw_r38:
                    r38_scores = raw_r38
                    inference_mode = InferenceMode.HYBRID_R38
                else:
                    degraded_fallback_used = True
            except Exception as exc:
                if not allow_deterministic_fallback:
                    raise ProviderUnavailableError(
                        f"R38 router failed and deterministic fallback is disabled: {exc}",
                        correlation_id=correlation_id,
                        degraded_fallback_used=False,
                        details={"provider": "r38_router", "error": str(exc)},
                    ) from exc
                degraded_fallback_used = True

        decisions: list[PartitionTieringDecision] = []
        total_savings = Decimal("0.0000")
        cold_candidates = 0
        confidence_sum = 0.0

        for partition in request.partitions:
            heuristic_score = self.score_partition_heuristic(partition, request.policy)
            has_r38_signal = r38_scores is not None and partition.partition_id in r38_scores
            if has_r38_signal and r38_scores is not None:
                r38_val = max(0.0, min(1.0, float(r38_scores[partition.partition_id])))
                fused_score = round(0.6 * r38_val + 0.4 * heuristic_score, 6)
            else:
                fused_score = heuristic_score

            calibrated_conf, conf_band = self.calibrate_confidence(
                fused_score,
                has_r38_signal=has_r38_signal,
                has_source_excerpt=bool(partition.source_log_excerpt),
            )
            recommended_tier = self.recommend_tier(partition, fused_score, request.policy)
            savings = self.estimate_monthly_savings_usd(
                partition,
                recommended_tier,
                request.policy,
            )
            ttl_sql = self.build_clickhouse_ttl_sql(
                partition,
                recommended_tier,
                request.policy,
            )
            spans = self.build_source_spans(partition)
            if strict_grounding:
                for span in spans:
                    if not self.verify_source_span(span, partition):
                        raise IntegrityVerificationError(
                            f"Source span grounding verification failed for partition {partition.partition_id}.",
                            correlation_id=correlation_id,
                            degraded_fallback_used=degraded_fallback_used,
                            details={"partition_id": partition.partition_id, "span_id": span.span_id},
                        )

            rationale = (
                f"Partition {partition.partition_id} ({partition.database}.{partition.table}) "
                f"age={partition.age_days:.1f}d, queries_30d={partition.queries_last_30d}, "
                f"size_bytes={partition.size_bytes} scored {fused_score:.4f} via "
                f"{inference_mode.value}; recommended tier={recommended_tier.value}."
            )

            decision = PartitionTieringDecision(
                partition_id=partition.partition_id,
                database=partition.database,
                table=partition.table,
                current_tier=partition.current_tier,
                recommended_tier=recommended_tier,
                raw_score=fused_score,
                calibrated_confidence=calibrated_conf,
                confidence_band=conf_band,
                estimated_monthly_savings_usd=savings,
                clickhouse_ttl_sql=ttl_sql,
                rationale=rationale,
                source_spans=spans,
            )
            decisions.append(decision)
            total_savings += savings
            confidence_sum += calibrated_conf
            if recommended_tier in (StorageTier.COLD_S3, StorageTier.ARCHIVE_GLACIER):
                cold_candidates += 1

        total_evaluated = len(decisions)
        mean_confidence = round(confidence_sum / total_evaluated, 4) if total_evaluated else 0.0
        total_savings = total_savings.quantize(_FOUR_PLACES, rounding=ROUND_HALF_UP)

        preliminary_payload: dict[str, Any] = {
            "tenant_id": tenant_id,
            "request_batch_id": request.request_batch_id,
            "inference_mode": inference_mode.value,
            "decisions": [d.model_dump(mode="json") for d in decisions],
            "total_partitions_evaluated": total_evaluated,
            "cold_s3_candidates": cold_candidates,
            "total_estimated_monthly_savings_usd": format(total_savings, "f"),
            "mean_calibrated_confidence": mean_confidence,
            "schema_compliance_pct": 100.0,
        }
        result_checksum = self.compute_result_checksum(preliminary_payload)

        result = TieringAnalysisResult(
            tenant_id=tenant_id,
            request_batch_id=request.request_batch_id,
            inference_mode=inference_mode,
            decisions=decisions,
            total_partitions_evaluated=total_evaluated,
            cold_s3_candidates=cold_candidates,
            total_estimated_monthly_savings_usd=total_savings,
            mean_calibrated_confidence=mean_confidence,
            schema_compliance_pct=100.0,
            result_checksum=result_checksum,
        )
        return result, degraded_fallback_used


class ClickHouseS3TieringService:
    def __init__(
        self,
        persistence: StatePersistenceProtocol,
        *,
        r38_router: R38RouterProtocol | None = None,
        webhook_dispatcher: WebhookDispatcherProtocol | None = None,
        scoring_engine: HybridTieringScoringEngine | None = None,
        otel_buffer: BoundedOTelSpanBuffer | None = None,
        flag_evaluator: LocalFeatureFlagEvaluator | None = None,
    ) -> None:
        self.persistence = persistence
        self.r38_router = r38_router
        self.webhook_dispatcher = webhook_dispatcher
        self.scoring_engine = scoring_engine or HybridTieringScoringEngine()
        self.otel_buffer = otel_buffer or BoundedOTelSpanBuffer()
        self.flag_evaluator = flag_evaluator or LocalFeatureFlagEvaluator()
        self._lock_manager = _BoundedKeyLockManager(max_entries=4096)

    def healthz(self) -> dict[str, Any]:
        return self.persistence.healthz()

    @staticmethod
    def _validate_transition(
        from_status: StateStatus | None,
        to_status: StateStatus,
        correlation_id: str,
    ) -> None:
        allowed = _ALLOWED_TRANSITIONS.get(from_status, frozenset())
        if to_status not in allowed:
            raise InvalidStateTransitionError(
                f"Transition from {from_status} to {to_status} is not permitted.",
                correlation_id=correlation_id,
                details={
                    "from_status": from_status.value if from_status is not None else None,
                    "to_status": to_status.value,
                },
            )

    def _build_transition(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        from_status: StateStatus | None,
        to_status: StateStatus,
        payload_sha256: str,
        previous_audit_checksum: str,
        version: int,
        reason: str,
        correlation_id: str,
    ) -> StateTransitionRecord:
        self._validate_transition(from_status, to_status, correlation_id)
        checksum = compute_audit_checksum(
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            status=to_status,
            payload_sha256=payload_sha256,
            previous_audit_checksum=previous_audit_checksum,
            version=version,
        )
        return StateTransitionRecord(
            from_status=from_status,
            to_status=to_status,
            timestamp=_utc_now_iso(),
            previous_audit_checksum=previous_audit_checksum,
            audit_checksum=checksum,
            reason=reason,
        )

    def execute_tiering(
        self,
        tenant_id: str,
        idempotency_key: str,
        request: TieringAnalysisRequest,
        *,
        correlation_id: str | None = None,
    ) -> TieringExecutionResponse:
        started_perf = time.perf_counter()
        corr_id = correlation_id or f"corr-{uuid.uuid4().hex[:16]}"
        request_payload = request.model_dump(mode="json", exclude={"webhook_secret"})
        payload_sha256 = compute_sha256_hex(canonical_json_bytes(request_payload))

        with self._lock_manager.acquire(tenant_id, idempotency_key):
            existing_res = self.persistence.get_by_idempotency_key(
                tenant_id,
                idempotency_key,
                allow_fallback=True,
            )
            degraded_fallback = existing_res.degraded_fallback_used

            if existing_res.value is not None:
                existing: OpenNotionCoreF04StateRecord = existing_res.value
                if existing.tenant_id != tenant_id:
                    raise RecordNotFoundError(
                        "Record does not belong to the requesting tenant.",
                        correlation_id=corr_id,
                    )
                if existing.payload_sha256 != payload_sha256:
                    raise IdempotencyConflictError(
                        "Idempotency key already used with a different request payload.",
                        correlation_id=corr_id,
                        degraded_fallback_used=degraded_fallback,
                        details={
                            "idempotency_key": idempotency_key,
                            "existing_payload_sha256": existing.payload_sha256,
                            "incoming_payload_sha256": payload_sha256,
                        },
                    )
                if existing.status not in _TERMINAL_COMPLETED_STATUSES:
                    raise InvalidStateTransitionError(
                        (
                            f"Cannot replay idempotent record '{existing.id}' "
                            f"in non-completed status '{existing.status.value}'."
                        ),
                        correlation_id=corr_id,
                        degraded_fallback_used=degraded_fallback or existing.degraded_fallback_used,
                        details={
                            "record_id": existing.id,
                            "status": existing.status.value,
                        },
                    )
                if not self.verify_record_integrity(existing):
                    raise IntegrityVerificationError(
                        "Stored idempotent record failed integrity verification.",
                        correlation_id=corr_id,
                        degraded_fallback_used=degraded_fallback or existing.degraded_fallback_used,
                        details={"record_id": existing.id},
                    )
                if "domain_event" not in existing.payload_json:
                    raise IntegrityVerificationError(
                        "Stored idempotent record is missing required 'domain_event' payload.",
                        correlation_id=corr_id,
                        degraded_fallback_used=degraded_fallback or existing.degraded_fallback_used,
                        details={"record_id": existing.id},
                    )

                stored_result = TieringAnalysisResult.model_validate(existing.payload_json["result"])
                stored_event = DomainEventEnvelope.model_validate(existing.payload_json["domain_event"])
                stored_webhook_raw = existing.payload_json.get("webhook_receipt")
                stored_webhook = (
                    WebhookDeliveryReceipt.model_validate(stored_webhook_raw)
                    if stored_webhook_raw is not None
                    else None
                )
                elapsed_ms = round((time.perf_counter() - started_perf) * 1000.0, 3)
                self.otel_buffer.emit(
                    name="r07_f04.execute_tiering.replay",
                    tenant_id=tenant_id,
                    correlation_id=corr_id,
                    status="OK",
                    duration_ms=elapsed_ms,
                    attributes={
                        "record_id": existing.id,
                        "replayed": True,
                        "status": existing.status.value,
                    },
                )
                return TieringExecutionResponse(
                    record_id=existing.id,
                    tenant_id=existing.tenant_id,
                    idempotency_key=existing.idempotency_key,
                    status=existing.status,
                    replayed=True,
                    degraded_fallback_used=degraded_fallback or existing.degraded_fallback_used,
                    correlation_id=corr_id,
                    audit_checksum=existing.audit_checksum,
                    result=stored_result,
                    domain_event=stored_event,
                    webhook_receipt=stored_webhook,
                    latency_ms=elapsed_ms,
                )

            record_id = f"f04-{uuid.uuid4().hex[:16]}"
            created_at = _utc_now_iso()

            t_pending = self._build_transition(
                tenant_id=tenant_id,
                idempotency_key=idempotency_key,
                from_status=None,
                to_status=StateStatus.PENDING,
                payload_sha256=payload_sha256,
                previous_audit_checksum=GENESIS_AUDIT_CHECKSUM,
                version=1,
                reason="tiering_request_accepted",
                correlation_id=corr_id,
            )
            t_evaluating = self._build_transition(
                tenant_id=tenant_id,
                idempotency_key=idempotency_key,
                from_status=StateStatus.PENDING,
                to_status=StateStatus.EVALUATING,
                payload_sha256=payload_sha256,
                previous_audit_checksum=t_pending.audit_checksum,
                version=2,
                reason="hybrid_scoring_started",
                correlation_id=corr_id,
            )

            hybrid_flag = self.flag_evaluator.evaluate(
                "r07_f04_hybrid_r38_routing",
                tenant_id,
            )
            fallback_flag = self.flag_evaluator.evaluate(
                "r07_f04_deterministic_fallback",
                tenant_id,
            )
            webhook_flag = self.flag_evaluator.evaluate(
                "r07_f04_webhook_callbacks",
                tenant_id,
            )
            grounding_flag = self.flag_evaluator.evaluate(
                "r07_f04_strict_source_grounding",
                tenant_id,
            )

            result, r38_fallback = self.scoring_engine.evaluate_batch(
                tenant_id=tenant_id,
                request=request,
                correlation_id=corr_id,
                r38_router=self.r38_router,
                use_r38=hybrid_flag.enabled,
                allow_deterministic_fallback=fallback_flag.enabled,
                strict_grounding=grounding_flag.enabled,
            )
            degraded_fallback = degraded_fallback or r38_fallback

            record, domain_event = self._finalize_record(
                record_id=record_id,
                tenant_id=tenant_id,
                idempotency_key=idempotency_key,
                request_payload=request_payload,
                payload_sha256=payload_sha256,
                result=result,
                t_pending=t_pending,
                t_evaluating=t_evaluating,
                degraded_fallback=degraded_fallback,
                correlation_id=corr_id,
                created_at=created_at,
                webhook_receipt=None,
            )

            save_res = self.persistence.save_record(record, allow_fallback=True)
            if save_res.degraded_fallback_used and not degraded_fallback:
                degraded_fallback = True
                record, domain_event = self._finalize_record(
                    record_id=record_id,
                    tenant_id=tenant_id,
                    idempotency_key=idempotency_key,
                    request_payload=request_payload,
                    payload_sha256=payload_sha256,
                    result=result,
                    t_pending=t_pending,
                    t_evaluating=t_evaluating,
                    degraded_fallback=True,
                    correlation_id=corr_id,
                    created_at=created_at,
                    webhook_receipt=None,
                )
                self.persistence.save_record(record, allow_fallback=True)

            publish_res = self.persistence.publish_domain_event(
                domain_event,
                allow_fallback=True,
            )
            if publish_res.degraded_fallback_used and not degraded_fallback:
                degraded_fallback = True
                record, domain_event = self._finalize_record(
                    record_id=record_id,
                    tenant_id=tenant_id,
                    idempotency_key=idempotency_key,
                    request_payload=request_payload,
                    payload_sha256=payload_sha256,
                    result=result,
                    t_pending=t_pending,
                    t_evaluating=t_evaluating,
                    degraded_fallback=True,
                    correlation_id=corr_id,
                    created_at=created_at,
                    webhook_receipt=None,
                )
                self.persistence.save_record(record, allow_fallback=True)
                self.persistence.publish_domain_event(
                    domain_event,
                    allow_fallback=True,
                )

            webhook_receipt: WebhookDeliveryReceipt | None = None
            if request.webhook_url and webhook_flag.enabled and self.webhook_dispatcher is not None:
                try:
                    webhook_receipt = self.webhook_dispatcher.dispatch(
                        request.webhook_url,
                        domain_event.model_dump(mode="json"),
                        request.webhook_secret,
                        corr_id,
                    )
                except Exception as exc:
                    webhook_receipt = WebhookDeliveryReceipt(
                        webhook_url=request.webhook_url,
                        delivered=False,
                        status_code=None,
                        signature_sha256=compute_sha256_hex(canonical_json_bytes(domain_event.model_dump(mode="json"))),
                        attempts=1,
                        error=str(exc),
                    )
                record.payload_json["webhook_receipt"] = webhook_receipt.model_dump(mode="json")
                self.persistence.save_record(record, allow_fallback=True)

            if not self.verify_record_integrity(record):
                raise IntegrityVerificationError(
                    "Finalized ClickHouse tiering record failed integrity verification.",
                    correlation_id=corr_id,
                    degraded_fallback_used=degraded_fallback,
                    details={"record_id": record.id},
                )

            elapsed_ms = round((time.perf_counter() - started_perf) * 1000.0, 3)
            self.otel_buffer.emit(
                name="r07_f04.execute_tiering",
                tenant_id=tenant_id,
                correlation_id=corr_id,
                status="DEGRADED_OK" if degraded_fallback else "OK",
                duration_ms=elapsed_ms,
                attributes={
                    "record_id": record.id,
                    "inference_mode": result.inference_mode.value,
                    "partitions_evaluated": result.total_partitions_evaluated,
                    "cold_s3_candidates": result.cold_s3_candidates,
                    "degraded_fallback_used": degraded_fallback,
                },
            )

            return TieringExecutionResponse(
                record_id=record.id,
                tenant_id=record.tenant_id,
                idempotency_key=record.idempotency_key,
                status=record.status,
                replayed=False,
                degraded_fallback_used=degraded_fallback,
                correlation_id=corr_id,
                audit_checksum=record.audit_checksum,
                result=result,
                domain_event=domain_event,
                webhook_receipt=webhook_receipt,
                latency_ms=elapsed_ms,
            )

    def _finalize_record(
        self,
        *,
        record_id: str,
        tenant_id: str,
        idempotency_key: str,
        request_payload: dict[str, Any],
        payload_sha256: str,
        result: TieringAnalysisResult,
        t_pending: StateTransitionRecord,
        t_evaluating: StateTransitionRecord,
        degraded_fallback: bool,
        correlation_id: str,
        created_at: str,
        webhook_receipt: WebhookDeliveryReceipt | None,
    ) -> tuple[OpenNotionCoreF04StateRecord, DomainEventEnvelope]:
        final_status = StateStatus.DEGRADED_COMPLETED if degraded_fallback else StateStatus.COMPLETED
        t_final = self._build_transition(
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            from_status=StateStatus.EVALUATING,
            to_status=final_status,
            payload_sha256=payload_sha256,
            previous_audit_checksum=t_evaluating.audit_checksum,
            version=3,
            reason=("completed_with_degraded_fallback" if degraded_fallback else "completed_normally"),
            correlation_id=correlation_id,
        )
        event_time = _utc_now_iso()
        domain_event = DomainEventEnvelope(
            specversion="1.0",
            id=f"evt-{uuid.uuid4().hex[:16]}",
            source="open-notion/core/clickhouse",
            type=DOMAIN_EVENT_TYPE,
            subject=f"tenant/{tenant_id}/record/{record_id}",
            time=event_time,
            tenant_id=tenant_id,
            correlation_id=correlation_id,
            audit_checksum=t_final.audit_checksum,
            data={
                "record_id": record_id,
                "request_batch_id": result.request_batch_id,
                "status": final_status.value,
                "inference_mode": result.inference_mode.value,
                "total_partitions_evaluated": result.total_partitions_evaluated,
                "cold_s3_candidates": result.cold_s3_candidates,
                "total_estimated_monthly_savings_usd": format(
                    result.total_estimated_monthly_savings_usd,
                    "f",
                ),
                "result_checksum": result.result_checksum,
                "degraded_fallback_used": degraded_fallback,
            },
        )
        payload_json: dict[str, Any] = {
            "request": request_payload,
            "result": result.model_dump(mode="json"),
            "domain_event": domain_event.model_dump(mode="json"),
        }
        if webhook_receipt is not None:
            payload_json["webhook_receipt"] = webhook_receipt.model_dump(mode="json")

        record = OpenNotionCoreF04StateRecord(
            id=record_id,
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            status=final_status,
            payload_json=payload_json,
            payload_sha256=payload_sha256,
            audit_checksum=t_final.audit_checksum,
            previous_audit_checksum=t_evaluating.audit_checksum,
            version=3,
            degraded_fallback_used=degraded_fallback,
            correlation_id=correlation_id,
            transitions=[t_pending, t_evaluating, t_final],
            created_at=created_at,
            updated_at=event_time,
        )
        return record, domain_event

    def stream_tiering(
        self,
        tenant_id: str,
        idempotency_key: str,
        request: TieringAnalysisRequest,
        *,
        correlation_id: str | None = None,
    ) -> Iterator[str]:
        corr_id = correlation_id or f"corr-{uuid.uuid4().hex[:16]}"
        yield _format_sse(
            "started",
            {
                "tenant_id": tenant_id,
                "idempotency_key": idempotency_key,
                "correlation_id": corr_id,
                "request_batch_id": request.request_batch_id,
                "partition_count": len(request.partitions),
            },
        )
        response = self.execute_tiering(
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            request=request,
            correlation_id=corr_id,
        )
        yield _format_sse(
            "scored",
            {
                "correlation_id": corr_id,
                "inference_mode": response.result.inference_mode.value,
                "total_partitions_evaluated": response.result.total_partitions_evaluated,
                "cold_s3_candidates": response.result.cold_s3_candidates,
                "total_estimated_monthly_savings_usd": format(
                    response.result.total_estimated_monthly_savings_usd,
                    "f",
                ),
                "mean_calibrated_confidence": response.result.mean_calibrated_confidence,
            },
        )
        yield _format_sse(
            "persisted",
            {
                "record_id": response.record_id,
                "status": response.status.value,
                "audit_checksum": response.audit_checksum,
                "replayed": response.replayed,
                "degraded_fallback_used": response.degraded_fallback_used,
            },
        )
        yield _format_sse(
            "completed",
            response.model_dump(mode="json"),
        )

    async def astream_tiering(
        self,
        tenant_id: str,
        idempotency_key: str,
        request: TieringAnalysisRequest,
        *,
        correlation_id: str | None = None,
    ) -> AsyncIterator[str]:
        for frame in self.stream_tiering(
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            request=request,
            correlation_id=correlation_id,
        ):
            yield frame

    def get_record(
        self,
        tenant_id: str,
        record_id: str,
    ) -> OpenNotionCoreF04StateRecord:
        res = self.persistence.get_by_id(tenant_id, record_id, allow_fallback=True)
        record: OpenNotionCoreF04StateRecord | None = res.value
        if record is None or record.tenant_id != tenant_id:
            raise RecordNotFoundError(
                f"Tiering record '{record_id}' was not found for tenant '{tenant_id}'.",
                degraded_fallback_used=res.degraded_fallback_used,
                details={"record_id": record_id},
            )
        if not self.verify_record_integrity(record):
            raise IntegrityVerificationError(
                f"Tiering record '{record_id}' failed integrity verification.",
                correlation_id=record.correlation_id,
                degraded_fallback_used=res.degraded_fallback_used or record.degraded_fallback_used,
                details={"record_id": record_id},
            )
        return record

    def list_records(
        self,
        tenant_id: str,
        limit: int = 50,
    ) -> list[OpenNotionCoreF04StateRecord]:
        bounded_limit = max(1, min(500, limit))
        res = self.persistence.list_records(
            tenant_id,
            limit=bounded_limit,
            allow_fallback=True,
        )
        records: list[OpenNotionCoreF04StateRecord] = list(res.value or [])
        verified: list[OpenNotionCoreF04StateRecord] = []
        for record in records:
            if record.tenant_id != tenant_id:
                continue
            if not self.verify_record_integrity(record):
                raise IntegrityVerificationError(
                    f"Tiering record '{record.id}' failed integrity verification during list.",
                    correlation_id=record.correlation_id,
                    degraded_fallback_used=res.degraded_fallback_used or record.degraded_fallback_used,
                    details={"record_id": record.id},
                )
            verified.append(record)
        return verified

    def verify_record_integrity(
        self,
        record: OpenNotionCoreF04StateRecord,
    ) -> bool:
        if record.status in _TERMINAL_COMPLETED_STATUSES:
            missing_keys = [
                key
                for key in ("request", "result")
                if key not in record.payload_json or not isinstance(record.payload_json[key], dict)
            ]
            if missing_keys:
                raise IntegrityVerificationError(
                    (
                        f"Terminal tiering record '{record.id}' is missing required "
                        f"payload_json keys: {', '.join(missing_keys)}."
                    ),
                    correlation_id=record.correlation_id,
                    degraded_fallback_used=record.degraded_fallback_used,
                    details={"record_id": record.id, "missing_keys": missing_keys},
                )

        if "request" in record.payload_json:
            computed_payload_sha = compute_sha256_hex(canonical_json_bytes(record.payload_json["request"]))
            if computed_payload_sha != record.payload_sha256:
                return False

        if not record.transitions:
            return False
        if len(record.transitions) != record.version:
            return False

        prev_checksum = GENESIS_AUDIT_CHECKSUM
        prev_status: StateStatus | None = None

        for idx, transition in enumerate(record.transitions, start=1):
            if transition.from_status != prev_status:
                return False
            allowed_targets = _ALLOWED_TRANSITIONS.get(prev_status, frozenset())
            if transition.to_status not in allowed_targets:
                return False
            if transition.previous_audit_checksum != prev_checksum:
                return False
            expected_checksum = compute_audit_checksum(
                tenant_id=record.tenant_id,
                idempotency_key=record.idempotency_key,
                status=transition.to_status,
                payload_sha256=record.payload_sha256,
                previous_audit_checksum=transition.previous_audit_checksum,
                version=idx,
            )
            if transition.audit_checksum != expected_checksum:
                return False
            prev_checksum = transition.audit_checksum
            prev_status = transition.to_status

        last_transition = record.transitions[-1]
        if record.status != last_transition.to_status:
            return False
        if record.audit_checksum != last_transition.audit_checksum:
            return False
        if record.previous_audit_checksum != last_transition.previous_audit_checksum:
            return False

        if "result" in record.payload_json and isinstance(record.payload_json["result"], dict):
            stored_result = record.payload_json["result"]
            expected_result_checksum = HybridTieringScoringEngine.compute_result_checksum(stored_result)
            if stored_result.get("result_checksum") != expected_result_checksum:
                return False

        return True
