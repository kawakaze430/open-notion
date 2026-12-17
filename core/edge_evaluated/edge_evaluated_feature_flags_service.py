from __future__ import annotations

import re
import json
import time
import uuid
import base64
import asyncio
import hashlib
import threading
from collections import OrderedDict, deque
from collections.abc import AsyncIterator, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from .auth import Permission, Principal
from .edge_evaluated_feature_flags_adapter import EdgeEvaluatedFeatureFlagsAdapter
from .edge_evaluated_feature_flags_schema import (
    DOMAIN_EVENT_TYPE,
    GENESIS_AUDIT_HASH,
    RRF_K,
    AuditTransition,
    EdgeFlagQueryRequest,
    EdgeFlagQueryResponse,
    ExecutionStatus,
    FeatureFlagDefinition,
    HealthStatusResponse,
    IdempotencyConflictError,
    MemoryBudgetExceededError,
    PredicateClause,
    PredicateOperator,
    QueryExecutionPlan,
    QueryPlanStep,
    RankedFlagEvaluation,
    RecordNotFoundError,
    SSEEventEnvelope,
    StateRecord,
    ValidationDomainError,
    canonical_json_bytes,
    compute_audit_checksum,
    compute_sha256_hex,
)

_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")
_ESTIMATED_BYTES_PER_FLAG = 2048
_ESTIMATED_BASE_QUERY_BYTES = 16384


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


@dataclass(frozen=True, slots=True)
class OTelSpanRecord:
    trace_id: str
    span_id: str
    name: str
    start_time_ns: int
    end_time_ns: int
    duration_ms: float
    status: str
    attributes: dict[str, Any] = field(default_factory=dict)


class BoundedOTelSpanBuffer:
    """Thread-safe bounded OpenTelemetry span buffer (default maxlen=1000)."""

    def __init__(self, maxlen: int = 1000) -> None:
        if maxlen < 1:
            raise ValueError("maxlen must be >= 1")
        self._maxlen = maxlen
        self._lock = threading.Lock()
        self._spans: deque[OTelSpanRecord] = deque(maxlen=maxlen)

    @property
    def maxlen(self) -> int:
        return self._maxlen

    def record_span(
        self,
        *,
        name: str,
        start_time_ns: int,
        end_time_ns: int,
        status: str = "OK",
        attributes: dict[str, Any] | None = None,
        trace_id: str | None = None,
    ) -> OTelSpanRecord:
        duration_ms = max(0.0, (end_time_ns - start_time_ns) / 1_000_000.0)
        span = OTelSpanRecord(
            trace_id=trace_id or uuid.uuid4().hex,
            span_id=uuid.uuid4().hex[:16],
            name=name,
            start_time_ns=start_time_ns,
            end_time_ns=end_time_ns,
            duration_ms=round(duration_ms, 4),
            status=status,
            attributes=dict(attributes or {}),
        )
        with self._lock:
            self._spans.append(span)
        return span

    @contextmanager
    def start_span(
        self,
        name: str,
        *,
        attributes: dict[str, Any] | None = None,
        trace_id: str | None = None,
    ) -> Iterator[dict[str, Any]]:
        span_attrs: dict[str, Any] = dict(attributes or {})
        start_ns = time.time_ns()
        status = "OK"
        try:
            yield span_attrs
        except Exception as exc:
            status = f"ERROR:{type(exc).__name__}"
            raise
        finally:
            self.record_span(
                name=name,
                start_time_ns=start_ns,
                end_time_ns=time.time_ns(),
                status=status,
                attributes=span_attrs,
                trace_id=trace_id,
            )

    def snapshot(self) -> list[OTelSpanRecord]:
        with self._lock:
            return list(self._spans)

    def clear(self) -> None:
        with self._lock:
            self._spans.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._spans)


class LocalFeatureFlagEvaluator:
    """Thread-safe local evaluator with 4 static OWN-14 control-plane defaults."""

    STATIC_DEFAULTS: dict[str, bool] = {
        "r07_f06_predicate_pushdown_enabled": True,
        "r07_f06_rrf_fusion_enabled": True,
        "r07_f06_r22_bitmap_prefilter_enabled": True,
        "r07_f06_sqlite_wal_fallback_enabled": True,
    }

    def __init__(self, overrides: dict[str, bool] | None = None) -> None:
        self._lock = threading.RLock()
        self._overrides: dict[str, bool] = dict(overrides or {})

    def is_enabled(self, flag_name: str, *, default: bool = False) -> bool:
        with self._lock:
            if flag_name in self._overrides:
                return self._overrides[flag_name]
            return self.STATIC_DEFAULTS.get(flag_name, default)

    def set_override(self, flag_name: str, value: bool) -> None:
        with self._lock:
            self._overrides[flag_name] = value

    def clear_overrides(self) -> None:
        with self._lock:
            self._overrides.clear()

    def snapshot(self) -> dict[str, bool]:
        with self._lock:
            merged = dict(self.STATIC_DEFAULTS)
            merged.update(self._overrides)
            return merged


@dataclass
class _KeyLockEntry:
    lock: threading.Lock = field(default_factory=threading.Lock)
    ref_count: int = 0


class _RefCountedLRUKeyLockPool:
    """Ref-counted LRU lock pool keyed by (tenant_id, idempotency_key)."""

    def __init__(self, max_entries: int = 4096) -> None:
        self._max_entries = max(16, max_entries)
        self._guard = threading.Lock()
        self._entries: OrderedDict[tuple[str, str], _KeyLockEntry] = OrderedDict()

    @contextmanager
    def acquire(self, tenant_id: str, idempotency_key: str) -> Iterator[None]:
        key = (tenant_id, idempotency_key)
        with self._guard:
            entry = self._entries.get(key)
            if entry is None:
                entry = _KeyLockEntry()
                self._entries[key] = entry
            else:
                self._entries.move_to_end(key)
            entry.ref_count += 1
            self._evict_idle_locked()

        entry.lock.acquire()
        try:
            yield
        finally:
            entry.lock.release()
            with self._guard:
                entry.ref_count -= 1
                self._evict_idle_locked()

    def _evict_idle_locked(self) -> None:
        while len(self._entries) > self._max_entries:
            evicted = False
            for candidate_key, candidate_entry in list(self._entries.items()):
                if candidate_entry.ref_count == 0:
                    del self._entries[candidate_key]
                    evicted = True
                    break
            if not evicted:
                break


def compute_sticky_bucket(
    tenant_id: str,
    flag_key: str,
    subject_key: str,
) -> float:
    """Compute deterministic sticky rollout bucket in [0.0, 100.0) via SHA-256."""
    material = f"{tenant_id}:{flag_key}:{subject_key}".encode()
    digest = hashlib.sha256(material).digest()
    raw_int = int.from_bytes(digest[:8], byteorder="big", signed=False)
    bucket = (raw_int % 100_000) / 1000.0
    return round(bucket, 3)


def encode_cursor(offset: int, snapshot_hash: str) -> str:
    payload = canonical_json_bytes({"offset": offset, "snapshot_hash": snapshot_hash})
    return base64.urlsafe_b64encode(payload).decode("ascii")


def decode_cursor(cursor: str) -> tuple[int, str]:
    try:
        raw = base64.urlsafe_b64decode(cursor.encode("ascii"))
        parsed = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise ValidationDomainError(
            "Malformed pagination cursor",
            details={"reason": str(exc)},
        ) from exc

    if (
        not isinstance(parsed, dict)
        or not isinstance(parsed.get("offset"), int)
        or parsed["offset"] < 0
        or not isinstance(parsed.get("snapshot_hash"), str)
    ):
        raise ValidationDomainError("Invalid pagination cursor structure")
    return int(parsed["offset"]), str(parsed["snapshot_hash"])


class R22BitmapPreFilter:
    """Tenant and principal-scoped R22 bitmap pre-filter intersected BEFORE ranking."""

    @staticmethod
    def intersect(
        catalog: Sequence[FeatureFlagDefinition],
        *,
        tenant_id: str,
        principal_allowed_ids: frozenset[str] | None,
        request_allowed_ids: Sequence[str] | None,
    ) -> tuple[list[FeatureFlagDefinition], int]:
        if not catalog:
            return [], 0

        tenant_mask = 0
        principal_mask = 0
        request_mask = 0
        request_allowed_set = frozenset(request_allowed_ids) if request_allowed_ids is not None else None

        for idx, flag in enumerate(catalog):
            bit = 1 << idx
            if flag.tenant_id == tenant_id:
                tenant_mask |= bit
            if principal_allowed_ids is None or flag.flag_id in principal_allowed_ids:
                principal_mask |= bit
            if request_allowed_set is None or flag.flag_id in request_allowed_set:
                request_mask |= bit

        effective_mask = tenant_mask & principal_mask & request_mask
        authorized: list[FeatureFlagDefinition] = []
        for idx, flag in enumerate(catalog):
            if effective_mask & (1 << idx):
                authorized.append(flag)
        return authorized, effective_mask.bit_count()


class CostBasedQueryPlanner:
    """Cost-based query planner with predicate selectivity estimation and pushdown."""

    _FIELD_BASE_SELECTIVITY: dict[str, float] = {
        "tenant_id": 0.05,
        "flag_id": 0.02,
        "flag_key": 0.03,
        "environment": 0.25,
        "rollout_percentage": 0.35,
        "enabled": 0.50,
    }
    _OPERATOR_COST_FACTOR: dict[PredicateOperator, float] = {
        PredicateOperator.EQ: 1.0,
        PredicateOperator.IN: 1.4,
        PredicateOperator.GTE: 1.6,
        PredicateOperator.LTE: 1.6,
        PredicateOperator.CONTAINS: 2.2,
        PredicateOperator.NEQ: 2.5,
    }
    _OPERATOR_SELECTIVITY_DEFAULT: dict[PredicateOperator, float] = {
        PredicateOperator.EQ: 0.15,
        PredicateOperator.IN: 0.30,
        PredicateOperator.GTE: 0.40,
        PredicateOperator.LTE: 0.40,
        PredicateOperator.CONTAINS: 0.45,
        PredicateOperator.NEQ: 0.85,
    }

    def build_plan(
        self,
        *,
        tenant_id: str,
        request: EdgeFlagQueryRequest,
        candidate_count_before_filter: int,
        candidate_count_after_prefilter: int,
        prefilter_bitmap_size: int,
        pushdown_enabled: bool = True,
    ) -> tuple[QueryExecutionPlan, list[PredicateClause]]:
        estimated_memory = _ESTIMATED_BASE_QUERY_BYTES + (candidate_count_after_prefilter * _ESTIMATED_BYTES_PER_FLAG)
        if estimated_memory > request.memory_budget_bytes:
            raise MemoryBudgetExceededError(
                "Query working set exceeds configured memory budget",
                details={
                    "estimated_memory_bytes": estimated_memory,
                    "memory_budget_bytes": request.memory_budget_bytes,
                },
            )

        predicates: list[PredicateClause] = [
            PredicateClause(
                field="tenant_id",
                operator=PredicateOperator.EQ,
                value=tenant_id,
            ),
            PredicateClause(
                field="environment",
                operator=PredicateOperator.EQ,
                value=request.environment.value,
            ),
            *request.predicates,
        ]

        scored: list[tuple[float, float, str, PredicateClause]] = []
        base_rows = max(1, candidate_count_after_prefilter)
        for clause in predicates:
            selectivity = self._estimate_selectivity(clause)
            cost = round(
                base_rows * selectivity * self._OPERATOR_COST_FACTOR.get(clause.operator, 2.0),
                4,
            )
            scored.append((selectivity, cost, clause.field, clause))

        if pushdown_enabled:
            scored.sort(key=lambda item: (item[0], item[1], item[2]))

        steps: list[QueryPlanStep] = []
        ordered_clauses: list[PredicateClause] = []
        remaining_rows = float(base_rows)
        total_cost = 0.0

        for idx, (selectivity, _raw_cost, _field, clause) in enumerate(scored, start=1):
            step_cost = round(
                remaining_rows * self._OPERATOR_COST_FACTOR.get(clause.operator, 2.0),
                4,
            )
            total_cost += step_cost
            remaining_rows = max(1.0, remaining_rows * selectivity)
            steps.append(
                QueryPlanStep(
                    order=idx,
                    field=clause.field,
                    operator=clause.operator,
                    estimated_selectivity=selectivity,
                    estimated_cost=step_cost,
                    pushed_down=pushdown_enabled,
                )
            )
            ordered_clauses.append(clause)

        plan = QueryExecutionPlan(
            steps=steps,
            total_estimated_cost=round(total_cost, 4),
            prefilter_bitmap_size=prefilter_bitmap_size,
            candidate_count_before_filter=candidate_count_before_filter,
            candidate_count_after_prefilter=candidate_count_after_prefilter,
            memory_budget_bytes=request.memory_budget_bytes,
            estimated_memory_bytes=estimated_memory,
        )
        return plan, ordered_clauses

    def _estimate_selectivity(self, clause: PredicateClause) -> float:
        field_key = clause.field.lower()
        if field_key in self._FIELD_BASE_SELECTIVITY:
            base = self._FIELD_BASE_SELECTIVITY[field_key]
            if clause.operator == PredicateOperator.NEQ:
                return round(min(0.95, 1.0 - base), 4)
            return base
        return self._OPERATOR_SELECTIVITY_DEFAULT.get(clause.operator, 0.5)


def _evaluate_clause_value(actual: Any, clause: PredicateClause) -> bool:
    op = clause.operator
    target = clause.value
    if actual is None:
        return op == PredicateOperator.NEQ
    if op == PredicateOperator.EQ:
        return actual == target
    if op == PredicateOperator.NEQ:
        return actual != target
    if op == PredicateOperator.IN:
        if isinstance(target, list):
            return str(actual) in target
        return False
    if op == PredicateOperator.CONTAINS:
        if isinstance(actual, list):
            return str(target) in [str(item) for item in actual]
        return str(target).lower() in str(actual).lower()
    if op in (PredicateOperator.GTE, PredicateOperator.LTE):
        if isinstance(actual, (int, float)) and isinstance(target, (int, float)):
            if op == PredicateOperator.GTE:
                return float(actual) >= float(target)
            return float(actual) <= float(target)
        return False
    return False


def _match_flag_predicate(
    flag: FeatureFlagDefinition,
    clause: PredicateClause,
    attributes: dict[str, Any],
) -> bool:
    field_name = clause.field
    if field_name == "tenant_id":
        return _evaluate_clause_value(flag.tenant_id, clause)
    if field_name == "environment":
        return _evaluate_clause_value(flag.environment.value, clause)
    if field_name == "enabled":
        return _evaluate_clause_value(flag.enabled, clause)
    if field_name == "rollout_percentage":
        return _evaluate_clause_value(flag.rollout_percentage, clause)
    if field_name == "flag_id":
        return _evaluate_clause_value(flag.flag_id, clause)
    if field_name == "flag_key":
        return _evaluate_clause_value(flag.flag_key, clause)
    if field_name == "tags":
        return _evaluate_clause_value(flag.tags, clause)
    if field_name == "cohorts":
        return _evaluate_clause_value(flag.cohorts, clause)
    return _evaluate_clause_value(attributes.get(field_name), clause)


def _tokenize(text: str) -> set[str]:
    return {tok for tok in _TOKEN_SPLIT_RE.split(text.lower()) if tok}


class ReciprocalRankFusionRanker:
    """Multi-source RRF (k=60) ranker combining lexical, specificity, and cohort affinity."""

    def __init__(self, k: int = RRF_K) -> None:
        self._k = max(1, k)

    def rank_and_evaluate(
        self,
        flags: Sequence[FeatureFlagDefinition],
        *,
        tenant_id: str,
        request: EdgeFlagQueryRequest,
        rrf_enabled: bool = True,
    ) -> list[RankedFlagEvaluation]:
        if not flags:
            return []

        query_tokens = _tokenize(request.query_text)
        request_cohorts = set(request.cohorts)

        lexical_scores: dict[str, float] = {}
        specificity_scores: dict[str, float] = {}
        cohort_scores: dict[str, float] = {}
        matched_cohorts_map: dict[str, list[str]] = {}

        for flag in flags:
            flag_tokens = _tokenize(flag.flag_key)
            for tag in flag.tags:
                flag_tokens.update(_tokenize(tag))

            if query_tokens:
                overlap = len(query_tokens & flag_tokens)
                exact_bonus = 2.0 if request.query_text.strip().lower() == flag.flag_key.lower() else 0.0
                lexical_scores[flag.flag_id] = (overlap / len(query_tokens)) + exact_bonus
            else:
                lexical_scores[flag.flag_id] = 1.0

            matched_rules = 0
            for rule in flag.targeting_rules:
                if _evaluate_clause_value(request.attributes.get(rule.field), rule):
                    matched_rules += 1
            specificity_scores[flag.flag_id] = (
                float(matched_rules * 10)
                + (flag.priority / 1000.0)
                + (1.0 if flag.environment == request.environment else 0.0)
            )

            flag_cohorts = set(flag.cohorts)
            shared_cohorts = sorted(request_cohorts & flag_cohorts)
            matched_cohorts_map[flag.flag_id] = shared_cohorts
            union_size = len(request_cohorts | flag_cohorts)
            cohort_scores[flag.flag_id] = len(shared_cohorts) / union_size if union_size > 0 else 0.0

        lexical_order = sorted(
            flags,
            key=lambda f: (-lexical_scores[f.flag_id], f.flag_id),
        )
        specificity_order = sorted(
            flags,
            key=lambda f: (-specificity_scores[f.flag_id], f.flag_id),
        )
        cohort_order = sorted(
            flags,
            key=lambda f: (-cohort_scores[f.flag_id], f.flag_id),
        )

        lexical_rank = {f.flag_id: idx for idx, f in enumerate(lexical_order, start=1)}
        specificity_rank = {f.flag_id: idx for idx, f in enumerate(specificity_order, start=1)}
        cohort_rank = {f.flag_id: idx for idx, f in enumerate(cohort_order, start=1)}

        evaluated: list[RankedFlagEvaluation] = []
        for flag in flags:
            l_rank = lexical_rank[flag.flag_id]
            s_rank = specificity_rank[flag.flag_id]
            c_rank = cohort_rank[flag.flag_id]

            if rrf_enabled:
                rrf_score = (1.0 / (self._k + l_rank)) + (1.0 / (self._k + s_rank)) + (1.0 / (self._k + c_rank))
            else:
                rrf_score = 1.0 / (self._k + l_rank)

            bucket = compute_sticky_bucket(tenant_id, flag.flag_key, request.subject_key)
            rules_pass = all(
                _evaluate_clause_value(request.attributes.get(rule.field), rule) for rule in flag.targeting_rules
            )
            flag_active = flag.enabled and rules_pass and (bucket < flag.rollout_percentage)
            variant = flag.active_variant if flag_active else flag.default_variant

            evaluated.append(
                RankedFlagEvaluation(
                    flag_id=flag.flag_id,
                    flag_key=flag.flag_key,
                    evaluated_variant=variant,
                    enabled=flag_active,
                    bucket_value=bucket,
                    rrf_score=round(rrf_score, 8),
                    lexical_rank=l_rank,
                    specificity_rank=s_rank,
                    cohort_affinity_rank=c_rank,
                    matched_cohorts=matched_cohorts_map[flag.flag_id],
                )
            )

        evaluated.sort(key=lambda item: (-item.rrf_score, item.flag_id))
        return evaluated


class EdgeEvaluatedFeatureFlagsService:
    """Core R07-F06 service implementing FR01-FR03, SES-1..SES-3, planner, RRF, and R22."""

    def __init__(
        self,
        *,
        adapter: EdgeEvaluatedFeatureFlagsAdapter | None = None,
        otel_buffer: BoundedOTelSpanBuffer | None = None,
        flag_evaluator: LocalFeatureFlagEvaluator | None = None,
    ) -> None:
        self._adapter = adapter or EdgeEvaluatedFeatureFlagsAdapter()
        self._otel_buffer = otel_buffer or BoundedOTelSpanBuffer(maxlen=1000)
        self._flag_evaluator = flag_evaluator or LocalFeatureFlagEvaluator()
        self._planner = CostBasedQueryPlanner()
        self._ranker = ReciprocalRankFusionRanker(k=RRF_K)
        self._key_locks = _RefCountedLRUKeyLockPool(max_entries=4096)

    @property
    def adapter(self) -> EdgeEvaluatedFeatureFlagsAdapter:
        return self._adapter

    @property
    def otel_buffer(self) -> BoundedOTelSpanBuffer:
        return self._otel_buffer

    @property
    def flag_evaluator(self) -> LocalFeatureFlagEvaluator:
        return self._flag_evaluator

    def register_tenant_flags(
        self,
        tenant_id: str,
        flags: Sequence[FeatureFlagDefinition],
    ) -> None:
        self._adapter.register_flags(tenant_id, flags)

    def _compute_request_hash(
        self,
        tenant_id: str,
        request: EdgeFlagQueryRequest,
    ) -> str:
        canonical = canonical_json_bytes(
            {
                "tenant_id": tenant_id,
                "request": request.model_dump(mode="json"),
            }
        )
        return compute_sha256_hex(canonical)

    def execute_query(
        self,
        principal: Principal,
        request: EdgeFlagQueryRequest,
        *,
        idempotency_key: str,
    ) -> tuple[EdgeFlagQueryResponse, int]:
        """Execute query with FR01 idempotency, R22 bitmap pre-filter, planner, RRF, and FR03 audit chain."""
        if not idempotency_key or not idempotency_key.strip():
            raise ValidationDomainError("Idempotency-Key header is required")
        clean_key = idempotency_key.strip()
        tenant_id = principal.tenant_id

        with self._otel_buffer.start_span(
            "r07_f06.execute_query",
            attributes={"tenant_id": tenant_id, "idempotency_key": clean_key},
        ) as span_attrs:
            request_hash = self._compute_request_hash(tenant_id, request)
            with self._key_locks.acquire(tenant_id, clean_key):
                existing = self._adapter.get_record_by_idempotency_key(tenant_id, clean_key)
                if existing is not None:
                    if existing.request_hash != request_hash:
                        raise IdempotencyConflictError(
                            "Idempotency-Key already used with a different request payload",
                            details={
                                "tenant_id": tenant_id,
                                "idempotency_key": clean_key,
                            },
                        )
                    replayed = EdgeFlagQueryResponse.model_validate_json(existing.payload_json)
                    replayed_copy = replayed.model_copy(update={"replayed": True})
                    span_attrs["replayed"] = True
                    return replayed_copy, 200

                response = self._execute_new_query(
                    principal=principal,
                    request=request,
                    idempotency_key=clean_key,
                    request_hash=request_hash,
                )
                span_attrs["replayed"] = False
                span_attrs["degraded"] = response.degraded
                span_attrs["matched"] = response.total_matched
                return response, 201

    def _execute_new_query(
        self,
        *,
        principal: Principal,
        request: EdgeFlagQueryRequest,
        idempotency_key: str,
        request_hash: str,
    ) -> EdgeFlagQueryResponse:
        started_perf = time.perf_counter()
        tenant_id = principal.tenant_id
        record_id = f"efq_{uuid.uuid4().hex[:24]}"
        created_at = _utc_now_iso()

        audit_chain: list[AuditTransition] = []
        current_checksum = GENESIS_AUDIT_HASH

        # Transition 1: -> PENDING
        pending_payload = {
            "request_hash": request_hash,
            "subject_key": request.subject_key,
            "environment": request.environment.value,
        }
        current_checksum = compute_audit_checksum(
            current_checksum,
            tenant_id,
            record_id,
            ExecutionStatus.PENDING.value,
            pending_payload,
        )
        audit_chain.append(
            AuditTransition(
                from_status=None,
                to_status=ExecutionStatus.PENDING,
                timestamp=created_at,
                checksum=current_checksum,
            )
        )

        # Fetch catalog with SES-2 resilience
        allow_fallback = self._flag_evaluator.is_enabled(
            "r07_f06_sqlite_wal_fallback_enabled",
            default=True,
        )
        catalog, degraded = self._adapter.fetch_tenant_flags(
            tenant_id,
            strict_provider=request.strict_provider,
            allow_fallback=allow_fallback,
        )

        # R22 Pre-Filter Bitmap Intersection BEFORE planning/scoring/ranking
        r22_enabled = self._flag_evaluator.is_enabled(
            "r07_f06_r22_bitmap_prefilter_enabled",
            default=True,
        )
        if r22_enabled:
            authorized_flags, bitmap_size = R22BitmapPreFilter.intersect(
                catalog,
                tenant_id=tenant_id,
                principal_allowed_ids=principal.allowed_flag_ids,
                request_allowed_ids=request.allowed_flag_ids,
            )
        else:
            authorized_flags = [f for f in catalog if f.tenant_id == tenant_id]
            bitmap_size = len(authorized_flags)

        # Cost-Based Query Planner with Predicate Pushdown
        pushdown_enabled = self._flag_evaluator.is_enabled(
            "r07_f06_predicate_pushdown_enabled",
            default=True,
        )
        plan, ordered_predicates = self._planner.build_plan(
            tenant_id=tenant_id,
            request=request,
            candidate_count_before_filter=len(catalog),
            candidate_count_after_prefilter=len(authorized_flags),
            prefilter_bitmap_size=bitmap_size,
            pushdown_enabled=pushdown_enabled,
        )

        # Transition 2: PENDING -> PLANNING
        planning_payload = {
            "steps": len(plan.steps),
            "prefilter_bitmap_size": plan.prefilter_bitmap_size,
            "total_estimated_cost": plan.total_estimated_cost,
        }
        current_checksum = compute_audit_checksum(
            current_checksum,
            tenant_id,
            record_id,
            ExecutionStatus.PLANNING.value,
            planning_payload,
        )
        audit_chain.append(
            AuditTransition(
                from_status=ExecutionStatus.PENDING,
                to_status=ExecutionStatus.PLANNING,
                timestamp=_utc_now_iso(),
                checksum=current_checksum,
            )
        )

        # Execute pushed-down predicates over authorized candidates
        filtered_flags = list(authorized_flags)
        for clause in ordered_predicates:
            filtered_flags = [
                flag for flag in filtered_flags if _match_flag_predicate(flag, clause, request.attributes)
            ]
            if not filtered_flags:
                break

        # Multi-source RRF (k=60) ranking & sticky bucket evaluation
        rrf_enabled = self._flag_evaluator.is_enabled(
            "r07_f06_rrf_fusion_enabled",
            default=True,
        )
        ranked = self._ranker.rank_and_evaluate(
            filtered_flags,
            tenant_id=tenant_id,
            request=request,
            rrf_enabled=rrf_enabled,
        )

        # Deterministic cursor pagination
        snapshot_hash = compute_sha256_hex(canonical_json_bytes([item.flag_id for item in ranked]))[:16]
        offset = 0
        if request.cursor is not None:
            offset, cursor_hash = decode_cursor(request.cursor)
            if cursor_hash != snapshot_hash and ranked:
                raise ValidationDomainError("Pagination cursor does not match current result snapshot")

        page_results = ranked[offset : offset + request.page_size]
        next_offset = offset + len(page_results)
        next_cursor = encode_cursor(next_offset, snapshot_hash) if next_offset < len(ranked) else None

        final_status = ExecutionStatus.DEGRADED_COMPLETED if degraded else ExecutionStatus.COMPLETED

        # Transition 3: PLANNING -> COMPLETED / DEGRADED_COMPLETED
        completed_payload = {
            "total_matched": len(ranked),
            "result_flag_ids": [item.flag_id for item in page_results],
            "degraded": degraded,
            "next_cursor": next_cursor,
        }
        current_checksum = compute_audit_checksum(
            current_checksum,
            tenant_id,
            record_id,
            final_status.value,
            completed_payload,
        )
        audit_chain.append(
            AuditTransition(
                from_status=ExecutionStatus.PLANNING,
                to_status=final_status,
                timestamp=_utc_now_iso(),
                checksum=current_checksum,
            )
        )

        elapsed_ms = round((time.perf_counter() - started_perf) * 1000.0, 4)
        response = EdgeFlagQueryResponse(
            record_id=record_id,
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            status=final_status,
            replayed=False,
            degraded=degraded,
            event_type=DOMAIN_EVENT_TYPE,
            plan=plan,
            results=page_results,
            total_matched=len(ranked),
            next_cursor=next_cursor,
            audit_checksum=current_checksum,
            audit_chain=audit_chain,
            elapsed_ms=elapsed_ms,
            created_at=created_at,
        )

        record = StateRecord(
            id=record_id,
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            status=final_status,
            request_hash=request_hash,
            payload_json=response.model_dump_json(),
            audit_checksum=current_checksum,
            created_at=created_at,
            updated_at=_utc_now_iso(),
        )
        self._adapter.save_record(record)
        return response

    def stream_query(
        self,
        principal: Principal,
        request: EdgeFlagQueryRequest,
        *,
        idempotency_key: str,
    ) -> Iterator[SSEEventEnvelope]:
        """Yield SSE progress and completion envelopes carrying DOMAIN_EVENT_TYPE."""
        yield SSEEventEnvelope(
            event="progress",
            id=f"{idempotency_key}:1",
            event_type=DOMAIN_EVENT_TYPE,
            data={"stage": ExecutionStatus.PENDING.value, "tenant_id": principal.tenant_id},
        )
        response, http_status = self.execute_query(
            principal,
            request,
            idempotency_key=idempotency_key,
        )
        yield SSEEventEnvelope(
            event="progress",
            id=f"{idempotency_key}:2",
            event_type=DOMAIN_EVENT_TYPE,
            data={
                "stage": ExecutionStatus.PLANNING.value,
                "record_id": response.record_id,
                "steps": len(response.plan.steps),
            },
        )
        yield SSEEventEnvelope(
            event="completed",
            id=f"{idempotency_key}:3",
            event_type=DOMAIN_EVENT_TYPE,
            data={
                "http_status": http_status,
                "response": response.model_dump(mode="json"),
            },
        )

    async def astream_query(
        self,
        principal: Principal,
        request: EdgeFlagQueryRequest,
        *,
        idempotency_key: str,
    ) -> AsyncIterator[SSEEventEnvelope]:
        """Async SSE stream yielding progress and completion envelopes."""
        for envelope in self.stream_query(
            principal,
            request,
            idempotency_key=idempotency_key,
        ):
            yield envelope
            await asyncio.sleep(0)

    def get_record(
        self,
        principal: Principal,
        record_id: str,
    ) -> EdgeFlagQueryResponse:
        record = self._adapter.get_record_by_id(principal.tenant_id, record_id)
        if record is None:
            raise RecordNotFoundError(
                f"Record '{record_id}' not found for tenant '{principal.tenant_id}'",
                details={"record_id": record_id},
            )
        return EdgeFlagQueryResponse.model_validate_json(record.payload_json)

    def list_records(
        self,
        principal: Principal,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> list[EdgeFlagQueryResponse]:
        records = self._adapter.list_records(
            principal.tenant_id,
            limit=limit,
            offset=offset,
        )
        return [EdgeFlagQueryResponse.model_validate_json(record.payload_json) for record in records]

    def verify_record_integrity(
        self,
        principal: Principal,
        record_id: str,
    ) -> bool:
        """Recompute the chained SHA-256 audit checksums and detect tampering."""
        record = self._adapter.get_record_by_id(principal.tenant_id, record_id)
        if record is None:
            raise RecordNotFoundError(
                f"Record '{record_id}' not found for tenant '{principal.tenant_id}'",
                details={"record_id": record_id},
            )
        try:
            response = EdgeFlagQueryResponse.model_validate_json(record.payload_json)
        except Exception:
            return False

        if record.audit_checksum != response.audit_checksum:
            return False
        if len(response.audit_chain) != 3:
            return False

        expected_pending = response.audit_chain[0]
        expected_planning = response.audit_chain[1]
        expected_final = response.audit_chain[2]

        if (
            expected_pending.from_status is not None
            or expected_pending.to_status != ExecutionStatus.PENDING
            or expected_planning.from_status != ExecutionStatus.PENDING
            or expected_planning.to_status != ExecutionStatus.PLANNING
            or expected_final.from_status != ExecutionStatus.PLANNING
            or expected_final.to_status != response.status
        ):
            return False

        recomputed_planning = compute_audit_checksum(
            expected_pending.checksum,
            record.tenant_id,
            record.id,
            ExecutionStatus.PLANNING.value,
            {
                "steps": len(response.plan.steps),
                "prefilter_bitmap_size": response.plan.prefilter_bitmap_size,
                "total_estimated_cost": response.plan.total_estimated_cost,
            },
        )
        if recomputed_planning != expected_planning.checksum:
            return False

        recomputed_final = compute_audit_checksum(
            recomputed_planning,
            record.tenant_id,
            record.id,
            response.status.value,
            {
                "total_matched": response.total_matched,
                "result_flag_ids": [item.flag_id for item in response.results],
                "degraded": response.degraded,
                "next_cursor": response.next_cursor,
            },
        )
        return recomputed_final == expected_final.checksum and recomputed_final == record.audit_checksum

    def healthz(self) -> HealthStatusResponse:
        circuit_state, fallback_ok = self._adapter.health_check()
        overall = "ok" if fallback_ok else "degraded"
        return HealthStatusResponse(
            status=overall,
            circuit_state=circuit_state,
            fallback_store_ok=fallback_ok,
            otel_buffered_spans=len(self._otel_buffer),
            active_flags=self._flag_evaluator.snapshot(),
            timestamp=_utc_now_iso(),
        )


__all__ = [
    "BoundedOTelSpanBuffer",
    "CostBasedQueryPlanner",
    "EdgeEvaluatedFeatureFlagsService",
    "LocalFeatureFlagEvaluator",
    "OTelSpanRecord",
    "Permission",
    "R22BitmapPreFilter",
    "ReciprocalRankFusionRanker",
    "compute_sticky_bucket",
    "decode_cursor",
    "encode_cursor",
]
