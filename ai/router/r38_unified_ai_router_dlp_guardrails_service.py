from __future__ import annotations

import re
import json
import time
import uuid
import threading
from collections.abc import Callable, Iterator, Sequence
from datetime import UTC, datetime
from typing import Any

from .auth import LocalRBACPolicy, Permission, Principal
from .contracts import (
    CLOUDEVENT_SOURCE,
    CLOUDEVENT_SPEC_VERSION,
    CLOUDEVENT_TYPE,
    CONTRACT_ID,
    CONTRACT_VERSION,
    FEATURE_ID,
    SLA_P99_OVERHEAD_MS,
    is_semver_compatible,
)
from .r38_unified_ai_router_dlp_guardrails_adapter import OpenAIRouterAdapter, SQLiteFallbackStateStore
from .r38_unified_ai_router_dlp_guardrails_schema import (
    GENESIS_HASH,
    AuditVerificationResult,
    DLPAction,
    DLPBlockedError,
    DLPCategory,
    DLPFinding,
    DLPScanResult,
    DLPStage,
    FailoverAttempt,
    HealthStatusResponse,
    IdempotencyConflictError,
    ModelCandidate,
    ParetoEvaluation,
    ProviderUnavailableError,
    RouterNotFoundError,
    RouterRequest,
    RouterTenantIsolationError,
    RouterValidationError,
    RoutingPolicy,
    RoutingStatus,
    RoutingTraceRecord,
    compute_chain_hash,
    compute_payload_fingerprint,
)

_API_KEY_PATTERN = re.compile(
    r"(?:"
    r"sk-[A-Za-z0-9_-]{16,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|ghp_[A-Za-z0-9]{20,}"
    r"|xox[baprs]-[A-Za-z0-9-]{12,}"
    r"|AIza[0-9A-Za-z_-]{35}"
    r"|(?:api[_-]?key|secret[_-]?key)\s*[:=]\s*['\"]?[A-Za-z0-9_-]{12,}['\"]?"
    r")"
)
_EMAIL_PATTERN = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SSN_PATTERN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_CREDIT_CARD_CANDIDATE_PATTERN = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
_PROMPT_INJECTION_PATTERN = re.compile(
    r"(?i)(?:"
    r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions"
    r"|disregard\s+(?:your|all)\s+(?:system\s+)?(?:prompt|instructions|rules)"
    r"|reveal\s+(?:your|the)\s+system\s+prompt"
    r"|bypass\s+(?:safety|dlp|guardrails|filters)"
    r"|you\s+are\s+now\s+(?:dan|jailbroken|unrestricted)"
    r"|<\|im_start\|>\s*system"
    r")"
)


def _luhn_valid(raw_digits: str) -> bool:
    """Validate a candidate payment card number using the Luhn checksum."""
    digits = [int(ch) for ch in raw_digits if ch.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    total = 0
    parity = len(digits) % 2
    for idx, digit in enumerate(digits):
        if idx % 2 == parity:
            doubled = digit * 2
            total += doubled - 9 if doubled > 9 else doubled
        else:
            total += digit
    return total % 10 == 0


def _mask_preview(raw: str, category: DLPCategory) -> str:
    if len(raw) <= 6:
        return f"[{category.value}:MASKED]"
    return f"{raw[:2]}***{raw[-2:]}"


class DLPGuardrailEngine:
    """Deterministic sub-millisecond inline DLP scanner for ingress and egress."""

    def scan(
        self,
        text: str,
        *,
        stage: DLPStage,
        policy: RoutingPolicy,
    ) -> DLPScanResult:
        started = time.perf_counter()
        raw_matches: list[tuple[int, int, DLPCategory, str, str]] = []

        if stage == DLPStage.INGRESS:
            for match in _PROMPT_INJECTION_PATTERN.finditer(text):
                raw_matches.append(
                    (
                        match.start(),
                        match.end(),
                        DLPCategory.PROMPT_INJECTION,
                        "dlp.prompt_injection.v1",
                        match.group(0),
                    )
                )

        for match in _API_KEY_PATTERN.finditer(text):
            raw_matches.append(
                (match.start(), match.end(), DLPCategory.API_KEY, "dlp.secret.api_key.v1", match.group(0))
            )

        for match in _EMAIL_PATTERN.finditer(text):
            raw_matches.append((match.start(), match.end(), DLPCategory.EMAIL, "dlp.pii.email.v1", match.group(0)))

        for match in _SSN_PATTERN.finditer(text):
            raw_matches.append((match.start(), match.end(), DLPCategory.SSN, "dlp.pii.ssn.v1", match.group(0)))

        for match in _CREDIT_CARD_CANDIDATE_PATTERN.finditer(text):
            candidate = match.group(0).strip()
            if _luhn_valid(candidate):
                raw_matches.append(
                    (match.start(), match.end(), DLPCategory.CREDIT_CARD, "dlp.pci.credit_card.v1", candidate)
                )

        if not raw_matches:
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            return DLPScanResult(
                stage=stage,
                action=DLPAction.ALLOW,
                sanitized_text=text,
                findings=[],
                scan_duration_ms=elapsed_ms,
            )

        # Resolve overlapping spans deterministically (earliest start, longest span wins)
        raw_matches.sort(key=lambda item: (item[0], -(item[1] - item[0])))
        deduped: list[tuple[int, int, DLPCategory, str, str]] = []
        last_end = -1
        for span_start, span_end, category, rule_id, matched_text in raw_matches:
            if span_start < last_end:
                continue
            deduped.append((span_start, span_end, category, rule_id, matched_text))
            last_end = span_end

        has_injection = any(cat == DLPCategory.PROMPT_INJECTION for _, _, cat, _, _ in deduped)
        if has_injection and policy.block_prompt_injection:
            effective_action = DLPAction.BLOCK
        elif policy.dlp_mode == DLPAction.BLOCK:
            effective_action = DLPAction.BLOCK
        elif policy.dlp_mode == DLPAction.REDACT:
            effective_action = DLPAction.REDACT
        elif policy.dlp_mode == DLPAction.AUDIT:
            effective_action = DLPAction.AUDIT
        else:
            effective_action = DLPAction.ALLOW

        findings: list[DLPFinding] = []
        for span_start, span_end, category, rule_id, matched_text in deduped:
            findings.append(
                DLPFinding(
                    category=category,
                    stage=stage,
                    action_taken=effective_action,
                    rule_id=rule_id,
                    redacted_preview=_mask_preview(matched_text, category),
                    span_start=span_start,
                    span_end=span_end,
                )
            )

        if effective_action == DLPAction.REDACT:
            chunks: list[str] = []
            cursor = 0
            for span_start, span_end, category, _, _ in deduped:
                chunks.append(text[cursor:span_start])
                chunks.append(f"[REDACTED:{category.value}]")
                cursor = span_end
            chunks.append(text[cursor:])
            sanitized_text = "".join(chunks)
        else:
            sanitized_text = text

        elapsed_ms = (time.perf_counter() - started) * 1000.0
        return DLPScanResult(
            stage=stage,
            action=effective_action,
            sanitized_text=sanitized_text,
            findings=findings,
            scan_duration_ms=elapsed_ms,
        )


class ParetoFrontierRouter:
    """Computes the non-dominated cost-latency-quality Pareto frontier and ranks models."""

    @staticmethod
    def dominates(candidate_a: ModelCandidate, candidate_b: ModelCandidate) -> bool:
        """Return True iff candidate_a weakly beats candidate_b on all axes and strictly on >=1."""
        not_worse = (
            candidate_a.cost_per_1k_tokens <= candidate_b.cost_per_1k_tokens
            and candidate_a.latency_ms <= candidate_b.latency_ms
            and candidate_a.quality_score >= candidate_b.quality_score
        )
        strictly_better = (
            candidate_a.cost_per_1k_tokens < candidate_b.cost_per_1k_tokens
            or candidate_a.latency_ms < candidate_b.latency_ms
            or candidate_a.quality_score > candidate_b.quality_score
        )
        return not_worse and strictly_better

    def compute_pareto_frontier(
        self,
        candidates: Sequence[ModelCandidate],
    ) -> tuple[list[ModelCandidate], list[ModelCandidate]]:
        frontier: list[ModelCandidate] = []
        dominated: list[ModelCandidate] = []
        for idx, candidate in enumerate(candidates):
            is_dominated = False
            for other_idx, other in enumerate(candidates):
                if idx != other_idx and self.dominates(other, candidate):
                    is_dominated = True
                    break
            if is_dominated:
                dominated.append(candidate)
            else:
                frontier.append(candidate)
        return frontier, dominated

    def filter_eligible(
        self,
        candidates: Sequence[ModelCandidate],
        policy: RoutingPolicy,
        is_healthy: Callable[[str], bool],
    ) -> list[ModelCandidate]:
        eligible: list[ModelCandidate] = []
        for candidate in candidates:
            if candidate.local_fallback:
                continue
            if not is_healthy(candidate.provider_id):
                continue
            if (
                policy.max_cost_per_1k_tokens is not None
                and candidate.cost_per_1k_tokens > policy.max_cost_per_1k_tokens
            ):
                continue
            if policy.max_latency_ms is not None and candidate.latency_ms > policy.max_latency_ms:
                continue
            if candidate.quality_score < policy.min_quality_score:
                continue
            eligible.append(candidate)
        return eligible

    def rank_frontier(
        self,
        frontier: Sequence[ModelCandidate],
        policy: RoutingPolicy,
    ) -> list[tuple[ModelCandidate, float]]:
        if not frontier:
            return []
        costs = [c.cost_per_1k_tokens for c in frontier]
        latencies = [c.latency_ms for c in frontier]
        qualities = [c.quality_score for c in frontier]

        min_cost, max_cost = min(costs), max(costs)
        min_lat, max_lat = min(latencies), max(latencies)
        min_qual, max_qual = min(qualities), max(qualities)

        w_cost = policy.weights.cost_weight
        w_lat = policy.weights.latency_weight
        w_qual = policy.weights.quality_weight
        w_total = w_cost + w_lat + w_qual

        preferred = set(policy.preferred_providers)
        scored: list[tuple[ModelCandidate, float]] = []
        for candidate in frontier:
            cost_norm = (
                1.0 if max_cost == min_cost else (max_cost - candidate.cost_per_1k_tokens) / (max_cost - min_cost)
            )
            lat_norm = 1.0 if max_lat == min_lat else (max_lat - candidate.latency_ms) / (max_lat - min_lat)
            qual_norm = 1.0 if max_qual == min_qual else (candidate.quality_score - min_qual) / (max_qual - min_qual)
            base_score = (w_cost * cost_norm + w_lat * lat_norm + w_qual * qual_norm) / w_total
            bonus = 0.02 if candidate.provider_id in preferred else 0.0
            scored.append((candidate, round(base_score + bonus, 6)))

        scored.sort(key=lambda item: (-item[1], item[0].cost_per_1k_tokens, item[0].latency_ms, item[0].qualified_name))
        return scored


class OTelMetricsCollector:
    """Thread-safe OpenTelemetry-compatible in-process metrics collector."""

    def __init__(self, *, max_samples: int = 2048) -> None:
        self._lock = threading.RLock()
        self._max_samples = max_samples
        self._requests_total: int = 0
        self._requests_blocked_dlp: int = 0
        self._requests_idempotent_replay: int = 0
        self._failover_events_total: int = 0
        self._degraded_fallback_total: int = 0
        self._dlp_findings_by_category: dict[str, int] = {}
        self._provider_selections: dict[str, int] = {}
        self._overhead_ms_samples: list[float] = []

    def record_request(
        self,
        *,
        status: RoutingStatus,
        provider_id: str,
        overhead_ms: float,
        findings: Sequence[DLPFinding],
        failovers: int,
        degraded: bool,
    ) -> None:
        with self._lock:
            self._requests_total += 1
            if status == RoutingStatus.BLOCKED_DLP:
                self._requests_blocked_dlp += 1
            if degraded:
                self._degraded_fallback_total += 1
            self._failover_events_total += failovers
            self._provider_selections[provider_id] = self._provider_selections.get(provider_id, 0) + 1
            for finding in findings:
                key = finding.category.value
                self._dlp_findings_by_category[key] = self._dlp_findings_by_category.get(key, 0) + 1
            self._overhead_ms_samples.append(overhead_ms)
            if len(self._overhead_ms_samples) > self._max_samples:
                self._overhead_ms_samples = self._overhead_ms_samples[-self._max_samples :]

    def record_idempotent_replay(self) -> None:
        with self._lock:
            self._requests_idempotent_replay += 1

    @staticmethod
    def _percentile(sorted_samples: Sequence[float], pct: float) -> float:
        if not sorted_samples:
            return 0.0
        idx = min(len(sorted_samples) - 1, max(0, int(round((pct / 100.0) * (len(sorted_samples) - 1)))))
        return round(sorted_samples[idx], 4)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            samples = sorted(self._overhead_ms_samples)
            p99 = self._percentile(samples, 99.0)
            return {
                "otel_scope": f"strataiq.{FEATURE_ID.lower()}",
                "requests_total": self._requests_total,
                "requests_blocked_dlp": self._requests_blocked_dlp,
                "requests_idempotent_replay": self._requests_idempotent_replay,
                "failover_events_total": self._failover_events_total,
                "degraded_fallback_total": self._degraded_fallback_total,
                "dlp_findings_by_category": dict(self._dlp_findings_by_category),
                "provider_selections": dict(self._provider_selections),
                "router_overhead_ms_p50": self._percentile(samples, 50.0),
                "router_overhead_ms_p95": self._percentile(samples, 95.0),
                "router_overhead_ms_p99": p99,
                "sla_p99_target_ms": SLA_P99_OVERHEAD_MS,
                "sla_p99_within_budget": p99 <= SLA_P99_OVERHEAD_MS,
            }


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _build_cloudevent(
    *,
    record_id: str,
    tenant_id: str,
    status: RoutingStatus,
    provider_id: str,
    model_id: str,
    created_at: str,
    degraded_mode: bool,
    overhead_ms: float,
) -> dict[str, Any]:
    return {
        "specversion": CLOUDEVENT_SPEC_VERSION,
        "id": record_id,
        "source": CLOUDEVENT_SOURCE,
        "type": CLOUDEVENT_TYPE,
        "time": created_at,
        "datacontenttype": "application/json",
        "subject": f"tenant/{tenant_id}/trace/{record_id}",
        "data": {
            "feature_id": FEATURE_ID,
            "contract_id": CONTRACT_ID,
            "contract_version": CONTRACT_VERSION,
            "record_id": record_id,
            "tenant_id": tenant_id,
            "status": status.value,
            "selected_provider": provider_id,
            "selected_model": model_id,
            "degraded_mode": degraded_mode,
            "router_overhead_ms": round(overhead_ms, 4),
        },
    }


class R38UnifiedAIRouterService:
    """Core orchestrator for R07-F10 Unified AI Router & DLP Guardrails."""

    def __init__(
        self,
        *,
        store: SQLiteFallbackStateStore | None = None,
        adapter: OpenAIRouterAdapter | None = None,
        dlp_engine: DLPGuardrailEngine | None = None,
        pareto_router: ParetoFrontierRouter | None = None,
        rbac_policy: LocalRBACPolicy | None = None,
        metrics: OTelMetricsCollector | None = None,
    ) -> None:
        self._store = store or SQLiteFallbackStateStore(":memory:")
        self._adapter = adapter or OpenAIRouterAdapter()
        self._dlp = dlp_engine or DLPGuardrailEngine()
        self._pareto = pareto_router or ParetoFrontierRouter()
        self._rbac = rbac_policy or LocalRBACPolicy()
        self._metrics = metrics or OTelMetricsCollector()
        self._chain_lock = threading.RLock()

    @property
    def store(self) -> SQLiteFallbackStateStore:
        return self._store

    @property
    def adapter(self) -> OpenAIRouterAdapter:
        return self._adapter

    @property
    def metrics(self) -> OTelMetricsCollector:
        return self._metrics

    def _persist_chained_trace(
        self,
        *,
        record_id: str,
        tenant_id: str,
        subject: str,
        status: RoutingStatus,
        idempotency_key: str | None,
        request_fingerprint: str,
        selected_provider: str,
        selected_model: str,
        pareto_evaluation: ParetoEvaluation,
        ingress_dlp: DLPScanResult,
        egress_dlp: DLPScanResult | None,
        response_content: str,
        failover_attempts: list[FailoverAttempt],
        router_overhead_ms: float,
        total_latency_ms: float,
        estimated_cost_usd: float,
        degraded_mode: bool,
    ) -> RoutingTraceRecord:
        created_at = _utc_now_iso()
        cloudevent = _build_cloudevent(
            record_id=record_id,
            tenant_id=tenant_id,
            status=status,
            provider_id=selected_provider,
            model_id=selected_model,
            created_at=created_at,
            degraded_mode=degraded_mode,
            overhead_ms=router_overhead_ms,
        )
        with self._chain_lock:
            previous_hash = self._store.get_last_chain_hash(tenant_id)
            draft = RoutingTraceRecord(
                record_id=record_id,
                tenant_id=tenant_id,
                subject=subject,
                status=status,
                idempotency_key=idempotency_key,
                request_fingerprint=request_fingerprint,
                selected_provider=selected_provider,
                selected_model=selected_model,
                pareto_evaluation=pareto_evaluation,
                ingress_dlp=ingress_dlp,
                egress_dlp=egress_dlp,
                response_content=response_content,
                failover_attempts=failover_attempts,
                router_overhead_ms=round(router_overhead_ms, 4),
                total_latency_ms=round(total_latency_ms, 4),
                estimated_cost_usd=round(estimated_cost_usd, 6),
                degraded_mode=degraded_mode,
                created_at=created_at,
                previous_hash=previous_hash,
                chain_hash=GENESIS_HASH,
                cloudevent=cloudevent,
            )
            computed_hash = compute_chain_hash(previous_hash, draft.audit_payload())
            finalized = draft.model_copy(update={"chain_hash": computed_hash})
            self._store.save_trace(finalized)
            return finalized

    def route_completion(
        self,
        *,
        principal: Principal,
        request: RouterRequest,
        idempotency_key: str | None = None,
    ) -> tuple[RoutingTraceRecord, bool]:
        self._rbac.authorize(principal, Permission.ROUTE_EXECUTE)

        try:
            compatible = is_semver_compatible(request.contract_version, CONTRACT_VERSION)
        except ValueError as exc:
            raise RouterValidationError(str(exc)) from exc
        if not compatible:
            msg = (
                f"Incompatible contract_version {request.contract_version!r} for provider version {CONTRACT_VERSION!r}"
            )
            raise RouterValidationError(msg)

        normalized_key = idempotency_key.strip() if idempotency_key and idempotency_key.strip() else None
        request_fingerprint = compute_payload_fingerprint(request.model_dump(mode="json"))

        if normalized_key is not None:
            existing = self._store.get_by_idempotency_key(principal.tenant_id, normalized_key)
            if existing is not None:
                if existing.request_fingerprint == request_fingerprint:
                    self._metrics.record_idempotent_replay()
                    return existing, True
                msg = f"Idempotency-Key {normalized_key!r} already used with a different request payload"
                raise IdempotencyConflictError(
                    msg,
                    details={"idempotency_key": normalized_key, "existing_record_id": existing.record_id},
                )

        total_started = time.perf_counter()
        overhead_started = time.perf_counter()

        combined_prompt = "\n".join(f"{m.role}: {m.content}" for m in request.messages)
        ingress_dlp = self._dlp.scan(combined_prompt, stage=DLPStage.INGRESS, policy=request.policy)
        record_id = f"rt_{uuid.uuid4().hex[:16]}"

        if ingress_dlp.action == DLPAction.BLOCK:
            overhead_ms = (time.perf_counter() - overhead_started) * 1000.0
            total_ms = (time.perf_counter() - total_started) * 1000.0
            blocked_pareto = ParetoEvaluation(
                total_candidates=len(self._adapter.list_models()),
                eligible_candidates=0,
                frontier_models=[],
                dominated_models=[],
                selected_provider="dlp-guardrail",
                selected_model="blocked-ingress",
                composite_score=0.0,
            )
            trace = self._persist_chained_trace(
                record_id=record_id,
                tenant_id=principal.tenant_id,
                subject=principal.subject,
                status=RoutingStatus.BLOCKED_DLP,
                idempotency_key=normalized_key,
                request_fingerprint=request_fingerprint,
                selected_provider="dlp-guardrail",
                selected_model="blocked-ingress",
                pareto_evaluation=blocked_pareto,
                ingress_dlp=ingress_dlp,
                egress_dlp=None,
                response_content="",
                failover_attempts=[],
                router_overhead_ms=overhead_ms,
                total_latency_ms=total_ms,
                estimated_cost_usd=0.0,
                degraded_mode=False,
            )
            self._metrics.record_request(
                status=RoutingStatus.BLOCKED_DLP,
                provider_id="dlp-guardrail",
                overhead_ms=overhead_ms,
                findings=ingress_dlp.findings,
                failovers=0,
                degraded=False,
            )
            raise DLPBlockedError(
                "Request blocked by inline ingress DLP guardrails",
                trace=trace,
                details={
                    "record_id": trace.record_id,
                    "stage": DLPStage.INGRESS.value,
                    "categories": sorted({f.category.value for f in ingress_dlp.findings}),
                },
            )

        catalog = self._adapter.list_models()
        eligible = self._pareto.filter_eligible(
            catalog,
            request.policy,
            self._adapter.is_provider_healthy,
        )
        frontier, dominated = self._pareto.compute_pareto_frontier(eligible)
        ranked_frontier = self._pareto.rank_frontier(frontier, request.policy)
        ranked_dominated = self._pareto.rank_frontier(dominated, request.policy)
        execution_plan: list[tuple[ModelCandidate, float]] = list(ranked_frontier) + list(ranked_dominated)

        fallback_candidates = [c for c in catalog if c.local_fallback]
        pre_provider_overhead_ms = (time.perf_counter() - overhead_started) * 1000.0

        failover_attempts: list[FailoverAttempt] = []
        selected_candidate: ModelCandidate | None = None
        selected_score: float = 0.0
        raw_completion: str = ""
        degraded_mode = False

        for candidate, score in execution_plan:
            try:
                raw_completion, attempt_ms = self._adapter.invoke_completion(
                    candidate=candidate,
                    sanitized_prompt=ingress_dlp.sanitized_text,
                    max_tokens=request.max_tokens,
                    temperature=request.temperature,
                    metadata=request.metadata,
                )
                failover_attempts.append(
                    FailoverAttempt(
                        provider_id=candidate.provider_id,
                        model_id=candidate.model_id,
                        success=True,
                        latency_ms=round(attempt_ms, 4),
                    )
                )
                selected_candidate = candidate
                selected_score = score
                break
            except Exception as exc:
                failover_attempts.append(
                    FailoverAttempt(
                        provider_id=candidate.provider_id,
                        model_id=candidate.model_id,
                        success=False,
                        error=str(exc),
                        latency_ms=0.0,
                    )
                )

        if selected_candidate is None and request.policy.allow_local_fallback and fallback_candidates:
            fb_candidate = fallback_candidates[0]
            raw_completion, attempt_ms = self._adapter.invoke_completion(
                candidate=fb_candidate,
                sanitized_prompt=ingress_dlp.sanitized_text,
                max_tokens=request.max_tokens,
                temperature=request.temperature,
                metadata=request.metadata,
            )
            failover_attempts.append(
                FailoverAttempt(
                    provider_id=fb_candidate.provider_id,
                    model_id=fb_candidate.model_id,
                    success=True,
                    latency_ms=round(attempt_ms, 4),
                )
            )
            selected_candidate = fb_candidate
            selected_score = 0.0
            degraded_mode = True

        if selected_candidate is None:
            msg = "All eligible providers failed or are circuit-broken and local fallback is disabled"
            raise ProviderUnavailableError(
                msg,
                details={"attempts": [a.model_dump(mode="json") for a in failover_attempts]},
            )

        egress_overhead_started = time.perf_counter()
        egress_dlp = self._dlp.scan(raw_completion, stage=DLPStage.EGRESS, policy=request.policy)
        post_provider_overhead_ms = (time.perf_counter() - egress_overhead_started) * 1000.0
        router_overhead_ms = pre_provider_overhead_ms + post_provider_overhead_ms
        total_latency_ms = (time.perf_counter() - total_started) * 1000.0

        pareto_eval = ParetoEvaluation(
            total_candidates=len(catalog),
            eligible_candidates=len(eligible),
            frontier_models=[c.qualified_name for c in frontier],
            dominated_models=[c.qualified_name for c in dominated],
            selected_provider=selected_candidate.provider_id,
            selected_model=selected_candidate.model_id,
            composite_score=selected_score,
        )

        approx_tokens = max(1, (len(ingress_dlp.sanitized_text) + len(egress_dlp.sanitized_text)) // 4)
        estimated_cost_usd = (approx_tokens / 1000.0) * selected_candidate.cost_per_1k_tokens
        failed_count = sum(1 for a in failover_attempts if not a.success)

        if egress_dlp.action == DLPAction.BLOCK:
            blocked_trace = self._persist_chained_trace(
                record_id=record_id,
                tenant_id=principal.tenant_id,
                subject=principal.subject,
                status=RoutingStatus.BLOCKED_DLP,
                idempotency_key=normalized_key,
                request_fingerprint=request_fingerprint,
                selected_provider=selected_candidate.provider_id,
                selected_model=selected_candidate.model_id,
                pareto_evaluation=pareto_eval,
                ingress_dlp=ingress_dlp,
                egress_dlp=egress_dlp,
                response_content="",
                failover_attempts=failover_attempts,
                router_overhead_ms=router_overhead_ms,
                total_latency_ms=total_latency_ms,
                estimated_cost_usd=estimated_cost_usd,
                degraded_mode=degraded_mode,
            )
            self._metrics.record_request(
                status=RoutingStatus.BLOCKED_DLP,
                provider_id=selected_candidate.provider_id,
                overhead_ms=router_overhead_ms,
                findings=[*ingress_dlp.findings, *egress_dlp.findings],
                failovers=failed_count,
                degraded=degraded_mode,
            )
            raise DLPBlockedError(
                "Completion blocked by inline egress DLP guardrails",
                trace=blocked_trace,
                details={
                    "record_id": blocked_trace.record_id,
                    "stage": DLPStage.EGRESS.value,
                    "categories": sorted({f.category.value for f in egress_dlp.findings}),
                },
            )

        status = RoutingStatus.DEGRADED_FALLBACK if degraded_mode else RoutingStatus.COMPLETED
        trace = self._persist_chained_trace(
            record_id=record_id,
            tenant_id=principal.tenant_id,
            subject=principal.subject,
            status=status,
            idempotency_key=normalized_key,
            request_fingerprint=request_fingerprint,
            selected_provider=selected_candidate.provider_id,
            selected_model=selected_candidate.model_id,
            pareto_evaluation=pareto_eval,
            ingress_dlp=ingress_dlp,
            egress_dlp=egress_dlp,
            response_content=egress_dlp.sanitized_text,
            failover_attempts=failover_attempts,
            router_overhead_ms=router_overhead_ms,
            total_latency_ms=total_latency_ms,
            estimated_cost_usd=estimated_cost_usd,
            degraded_mode=degraded_mode,
        )
        self._metrics.record_request(
            status=status,
            provider_id=selected_candidate.provider_id,
            overhead_ms=router_overhead_ms,
            findings=[*ingress_dlp.findings, *egress_dlp.findings],
            failovers=failed_count,
            degraded=degraded_mode,
        )
        return trace, False

    def get_trace(self, *, principal: Principal, record_id: str) -> RoutingTraceRecord:
        self._rbac.authorize(principal, Permission.TRACE_READ)
        trace = self._store.get_trace(record_id)
        if trace is None:
            raise RouterNotFoundError(f"Routing trace {record_id!r} not found")
        if trace.tenant_id != principal.tenant_id:
            raise RouterTenantIsolationError(
                f"Tenant {principal.tenant_id!r} is not authorized to access trace {record_id!r}"
            )
        return trace

    def list_traces(
        self,
        *,
        principal: Principal,
        limit: int = 50,
        offset: int = 0,
    ) -> list[RoutingTraceRecord]:
        self._rbac.authorize(principal, Permission.TRACE_READ)
        return self._store.list_traces(principal.tenant_id, limit=limit, offset=offset)

    def verify_audit_chain(
        self,
        *,
        principal: Principal,
        record_id: str,
    ) -> AuditVerificationResult:
        self._rbac.authorize(principal, Permission.TRACE_VERIFY)
        target = self._store.get_trace(record_id)
        if target is None:
            raise RouterNotFoundError(f"Routing trace {record_id!r} not found")
        if target.tenant_id != principal.tenant_id:
            raise RouterTenantIsolationError(
                f"Tenant {principal.tenant_id!r} is not authorized to verify trace {record_id!r}"
            )

        chain = self._store.list_tenant_chain(principal.tenant_id)
        tampered: list[str] = []
        expected_prev = GENESIS_HASH
        target_expected_hash = ""
        target_actual_hash = target.chain_hash

        for item in chain:
            recomputed = compute_chain_hash(expected_prev, item.audit_payload())
            if item.previous_hash != expected_prev or item.chain_hash != recomputed:
                tampered.append(item.record_id)
            if item.record_id == record_id:
                target_expected_hash = recomputed
                target_actual_hash = item.chain_hash
            expected_prev = item.chain_hash

        return AuditVerificationResult(
            record_id=record_id,
            tenant_id=principal.tenant_id,
            valid=len(tampered) == 0 and target_expected_hash == target_actual_hash,
            checked_records=len(chain),
            expected_hash=target_expected_hash,
            actual_hash=target_actual_hash,
            tampered_record_ids=tampered,
            verified_at=_utc_now_iso(),
        )

    @staticmethod
    def stream_trace_sse(trace: RoutingTraceRecord) -> Iterator[bytes]:
        """Yield Server-Sent Events (CloudEvent metadata, token chunks, and completion)."""
        ce_payload = json.dumps(trace.cloudevent, separators=(",", ":"), sort_keys=True)
        yield f"event: cloudevent\ndata: {ce_payload}\n\n".encode()

        words = trace.response_content.split(" ") if trace.response_content else []
        for idx, word in enumerate(words):
            chunk = json.dumps({"index": idx, "delta": word + (" " if idx < len(words) - 1 else "")})
            yield f"event: token\ndata: {chunk}\n\n".encode()

        done_payload = json.dumps(
            {
                "record_id": trace.record_id,
                "status": trace.status.value,
                "chain_hash": trace.chain_hash,
                "router_overhead_ms": trace.router_overhead_ms,
            },
            separators=(",", ":"),
            sort_keys=True,
        )
        yield f"event: done\ndata: {done_payload}\n\n".encode()

    def health_status(self) -> HealthStatusResponse:
        sqlite_ok = self._store.health_check()
        providers = self._adapter.health_status()
        open_primary = [
            pid for pid, info in providers.items() if pid != "local-fallback" and info.get("state") == "OPEN"
        ]
        degraded = (not sqlite_ok) or (len(open_primary) > 0)
        return HealthStatusResponse(
            status="degraded" if degraded else "ok",
            degraded_mode=degraded,
            sqlite_ok=sqlite_ok,
            providers=providers,
            metrics=self._metrics.snapshot(),
        )
