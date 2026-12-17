from __future__ import annotations

import hmac
import time
import uuid
import asyncio
import hashlib
import importlib
import threading
from collections import OrderedDict, deque
from collections.abc import AsyncIterator, Iterator, Mapping, Sequence
from contextlib import contextmanager
from typing import Any

from core.ai.ai_session_replay_frustration_summary_adapter import AISessionReplayFrustrationAdapter
from core.ai.ai_session_replay_frustration_summary_schema import (
    DOMAIN_EVENT_TYPE,
    FLAGS_CONTRACT_ID,
    OTEL_BUFFER_MAXLEN,
    OTEL_CONTRACT_ID,
    SCHEMA_VERSION,
    CheckVerificationResponse,
    CryptoVerificationProof,
    CyclicDAGError,
    DAGRuleNode,
    DomainEventEnvelope,
    FrustrationSeverity,
    FrustrationSignals,
    FrustrationSummaryPayload,
    FrustrationSummaryRecord,
    FrustrationSummaryRequest,
    FrustrationValidationError,
    HealthzResponse,
    IdempotencyConflictError,
    RecordNotFoundError,
    RuleEvaluationTrace,
    RuleOperator,
    SignalType,
    SignatureAlgorithm,
    StateTransitionEntry,
    SummaryStatus,
    canonical_json_bytes,
    compute_audit_checksum,
    compute_sha256_hex,
    utc_now_iso,
)
from core.ai.auth import LocalRBACPolicy, Permission, Principal


def _load_ed25519_module() -> Any | None:
    try:
        return importlib.import_module("cryptography.hazmat.primitives.asymmetric.ed25519")
    except ImportError:
        return None


_ED25519_MODULE: Any | None = _load_ed25519_module()
ED25519_AVAILABLE: bool = _ED25519_MODULE is not None


class BoundedOTelSpanBuffer:
    contract_id: str = OTEL_CONTRACT_ID

    def __init__(self, maxlen: int = OTEL_BUFFER_MAXLEN) -> None:
        self._maxlen = max(1, maxlen)
        self._lock = threading.Lock()
        self._spans: deque[dict[str, Any]] = deque(maxlen=self._maxlen)

    @property
    def maxlen(self) -> int:
        return self._maxlen

    def record_span(
        self,
        name: str,
        *,
        tenant_id: str,
        status: str = "OK",
        duration_ms: float = 0.0,
        attributes: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        span: dict[str, Any] = {
            "contract": self.contract_id,
            "span_id": uuid.uuid4().hex[:16],
            "name": name,
            "tenant_id": tenant_id,
            "status": status,
            "duration_ms": round(max(0.0, duration_ms), 4),
            "timestamp": utc_now_iso(),
            "attributes": dict(attributes) if attributes is not None else {},
        }
        with self._lock:
            self._spans.append(span)
        return span

    def snapshot(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._spans)

    def clear(self) -> None:
        with self._lock:
            self._spans.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._spans)


class LocalFeatureFlagEvaluator:
    contract_id: str = FLAGS_CONTRACT_ID

    DEFAULT_FLAGS: dict[str, bool] = {
        "r07_f05_enable_ed25519_verification": True,
        "r07_f05_enable_lru_verification_cache": True,
        "r07_f05_enable_sqlite_wal_fallback": True,
        "r07_f05_enable_sse_streaming": True,
    }

    def __init__(self, overrides: Mapping[str, bool] | None = None) -> None:
        self._lock = threading.RLock()
        self._global_flags: dict[str, bool] = dict(self.DEFAULT_FLAGS)
        if overrides is not None:
            self._global_flags.update(overrides)
        self._tenant_overrides: dict[tuple[str, str], bool] = {}

    def evaluate(
        self,
        flag_key: str,
        *,
        tenant_id: str | None = None,
        default: bool = False,
    ) -> bool:
        with self._lock:
            if tenant_id is not None:
                tenant_val = self._tenant_overrides.get((tenant_id, flag_key))
                if tenant_val is not None:
                    return tenant_val
            return self._global_flags.get(flag_key, default)

    def set_override(
        self,
        flag_key: str,
        value: bool,
        *,
        tenant_id: str | None = None,
    ) -> None:
        with self._lock:
            if tenant_id is None:
                self._global_flags[flag_key] = value
            else:
                self._tenant_overrides[(tenant_id, flag_key)] = value

    def list_flags(self) -> dict[str, bool]:
        with self._lock:
            return dict(self._global_flags)


def _default_frustration_rules() -> list[DAGRuleNode]:
    return [
        DAGRuleNode(
            rule_id="r_rage_clicks",
            signal=SignalType.RAGE_CLICKS,
            operator=RuleOperator.GTE,
            threshold=3.0,
            weight=0.25,
            depends_on=[],
            description="Repeated rapid clicks on unresponsive UI elements",
        ),
        DAGRuleNode(
            rule_id="r_dead_clicks",
            signal=SignalType.DEAD_CLICKS,
            operator=RuleOperator.GTE,
            threshold=4.0,
            weight=0.15,
            depends_on=[],
            description="Clicks producing no DOM or navigation effect",
        ),
        DAGRuleNode(
            rule_id="r_error_spikes",
            signal=SignalType.ERROR_SPIKES,
            operator=RuleOperator.GTE,
            threshold=2.0,
            weight=0.25,
            depends_on=[],
            description="Console or network error burst during session",
        ),
        DAGRuleNode(
            rule_id="r_latency_stalls",
            signal=SignalType.LATENCY_STALLS,
            operator=RuleOperator.GTE,
            threshold=2.0,
            weight=0.15,
            depends_on=[],
            description="Long main-thread or API stalls blocking interaction",
        ),
        DAGRuleNode(
            rule_id="r_thrashing_nav",
            signal=SignalType.THRASHING_NAVIGATION,
            operator=RuleOperator.GTE,
            threshold=3.0,
            weight=0.10,
            depends_on=["r_dead_clicks"],
            description="Back-and-forth navigation following dead clicks",
        ),
        DAGRuleNode(
            rule_id="r_form_abandon",
            signal=SignalType.FORM_ABANDONMENT,
            operator=RuleOperator.GTE,
            threshold=1.0,
            weight=0.20,
            depends_on=["r_rage_clicks"],
            description="Form abandoned after rage-click friction",
        ),
    ]


class DAGRuleEvaluator:
    @staticmethod
    def _compare(observed: float, operator: RuleOperator, threshold: float) -> bool:
        if operator is RuleOperator.GT:
            return observed > threshold
        if operator is RuleOperator.GTE:
            return observed >= threshold
        if operator is RuleOperator.LT:
            return observed < threshold
        if operator is RuleOperator.LTE:
            return observed <= threshold
        return observed == threshold

    @staticmethod
    def _score_to_severity(score: float) -> FrustrationSeverity:
        if score >= 0.75:
            return FrustrationSeverity.CRITICAL
        if score >= 0.50:
            return FrustrationSeverity.HIGH
        if score >= 0.25:
            return FrustrationSeverity.MEDIUM
        return FrustrationSeverity.LOW

    def topological_sort(self, rules: Sequence[DAGRuleNode]) -> list[DAGRuleNode]:
        by_id: dict[str, DAGRuleNode] = {}
        for node in rules:
            if node.rule_id in by_id:
                raise FrustrationValidationError(
                    f"Duplicate DAG rule_id '{node.rule_id}'.",
                    details={"rule_id": node.rule_id},
                )
            by_id[node.rule_id] = node

        in_degree: dict[str, int] = dict.fromkeys(by_id, 0)
        dependents: dict[str, list[str]] = {rule_id: [] for rule_id in by_id}

        for node in rules:
            for dep in node.depends_on:
                if dep == node.rule_id:
                    raise CyclicDAGError(
                        f"Self-referential cycle detected at rule '{node.rule_id}'.",
                        cycle_nodes=[node.rule_id],
                    )
                if dep not in by_id:
                    raise FrustrationValidationError(
                        f"Rule '{node.rule_id}' depends on unknown rule '{dep}'.",
                        details={"rule_id": node.rule_id, "missing_dependency": dep},
                    )
                dependents[dep].append(node.rule_id)
                in_degree[node.rule_id] += 1

        ready: deque[str] = deque(sorted(rule_id for rule_id, deg in in_degree.items() if deg == 0))
        ordered_ids: list[str] = []

        while ready:
            current = ready.popleft()
            ordered_ids.append(current)
            for child in sorted(dependents[current]):
                in_degree[child] -= 1
                if in_degree[child] == 0:
                    ready.append(child)

        if len(ordered_ids) != len(by_id):
            cycle_nodes = sorted(rule_id for rule_id, deg in in_degree.items() if deg > 0)
            raise CyclicDAGError(
                f"Cyclic dependency detected in DAG rules: {', '.join(cycle_nodes)}.",
                cycle_nodes=cycle_nodes,
            )

        return [by_id[rule_id] for rule_id in ordered_ids]

    def evaluate(
        self,
        *,
        session_id: str,
        signals: FrustrationSignals,
        rules: Sequence[DAGRuleNode] | None = None,
        provider_enrichment: Mapping[str, Any] | None = None,
    ) -> tuple[
        float,
        FrustrationSeverity,
        list[str],
        list[str],
        list[RuleEvaluationTrace],
        str,
    ]:
        effective_rules = list(rules) if rules else _default_frustration_rules()
        ordered_nodes = self.topological_sort(effective_rules)

        matched_map: dict[str, bool] = {}
        matched_rules: list[str] = []
        topological_order: list[str] = []
        traces: list[RuleEvaluationTrace] = []
        raw_score = 0.0

        for node in ordered_nodes:
            topological_order.append(node.rule_id)
            observed = signals.get_signal_value(node.signal)
            deps_satisfied = all(matched_map.get(dep, False) for dep in node.depends_on)
            condition_met = self._compare(observed, node.operator, node.threshold)
            matched = deps_satisfied and condition_met
            matched_map[node.rule_id] = matched
            contribution = round(node.weight, 4) if matched else 0.0
            if matched:
                matched_rules.append(node.rule_id)
                raw_score += contribution
            traces.append(
                RuleEvaluationTrace(
                    rule_id=node.rule_id,
                    signal=node.signal,
                    observed_value=observed,
                    threshold=node.threshold,
                    operator=node.operator,
                    matched=matched,
                    contribution=contribution,
                    depends_on=list(node.depends_on),
                )
            )

        score = min(1.0, round(raw_score, 4))
        severity = self._score_to_severity(score)

        if matched_rules:
            drivers = ", ".join(matched_rules)
            summary_text = (
                f"Session {session_id} on {signals.page_url} scored {score:.2f} "
                f"({severity.value}) triggered by: {drivers}."
            )
        else:
            summary_text = (
                f"Session {session_id} on {signals.page_url} scored {score:.2f} "
                f"({severity.value}) with no frustration rules triggered."
            )

        if provider_enrichment is not None:
            provider_note = provider_enrichment.get("summary_note")
            if isinstance(provider_note, str) and provider_note.strip():
                summary_text = f"{summary_text} {provider_note.strip()}"

        return score, severity, matched_rules, topological_order, traces, summary_text


def _extract_signable_body(payload: FrustrationSummaryPayload) -> dict[str, Any]:
    return {
        "degraded": payload.degraded,
        "fallback_reason": payload.fallback_reason,
        "frustration_score": payload.frustration_score,
        "matched_rules": payload.matched_rules,
        "request_fingerprint": payload.request_fingerprint,
        "rule_traces": [trace.model_dump(mode="json") for trace in payload.rule_traces],
        "session_id": payload.session_id,
        "severity": payload.severity.value,
        "summary_text": payload.summary_text,
        "topological_order": payload.topological_order,
    }


class CryptographicDigestVerifier:
    def __init__(
        self,
        *,
        signing_secret: str = "own14-r07-f05-default-signing-secret",
        key_id: str = "own14-k1",
    ) -> None:
        self._secret_bytes = hashlib.sha256(signing_secret.encode("utf-8")).digest()
        self._key_id = key_id
        self._ed25519_private: Any | None = None
        self._ed25519_public: Any | None = None
        if _ED25519_MODULE is not None:
            self._ed25519_private = _ED25519_MODULE.Ed25519PrivateKey.from_private_bytes(self._secret_bytes)
            self._ed25519_public = self._ed25519_private.public_key()

    def sign_payload(
        self,
        signable_body: Mapping[str, Any],
        *,
        prefer_ed25519: bool = True,
    ) -> CryptoVerificationProof:
        canonical = canonical_json_bytes(signable_body)
        payload_sha256 = compute_sha256_hex(canonical)
        if prefer_ed25519 and self._ed25519_private is not None:
            sig_bytes: bytes = self._ed25519_private.sign(canonical)
            algorithm = SignatureAlgorithm.ED25519
        else:
            sig_bytes = hmac.new(self._secret_bytes, canonical, hashlib.sha256).digest()
            algorithm = SignatureAlgorithm.HMAC_SHA256
        return CryptoVerificationProof(
            algorithm=algorithm,
            payload_sha256=payload_sha256,
            signature_hex=sig_bytes.hex(),
            key_id=self._key_id,
            verified=True,
        )

    def verify_proof(
        self,
        signable_body: Mapping[str, Any],
        proof: CryptoVerificationProof,
    ) -> bool:
        canonical = canonical_json_bytes(signable_body)
        expected_sha256 = compute_sha256_hex(canonical)
        if not hmac.compare_digest(expected_sha256, proof.payload_sha256):
            return False
        try:
            sig_bytes = bytes.fromhex(proof.signature_hex)
        except ValueError:
            return False

        if proof.algorithm is SignatureAlgorithm.ED25519:
            if self._ed25519_public is None:
                return False
            try:
                self._ed25519_public.verify(sig_bytes, canonical)
                return True
            except Exception:
                return False

        expected_sig = hmac.new(self._secret_bytes, canonical, hashlib.sha256).digest()
        return hmac.compare_digest(expected_sig, sig_bytes)

    def verify_record_chain(self, record: FrustrationSummaryRecord) -> bool:
        signable = _extract_signable_body(record.payload)
        if not self.verify_proof(signable, record.payload.crypto_proof):
            return False
        if not record.payload.transitions:
            return False

        prev_checksum = ""
        payload_hash = record.payload.crypto_proof.payload_sha256
        for transition in record.payload.transitions:
            expected_checksum = compute_audit_checksum(
                tenant_id=record.tenant_id,
                record_id=record.id,
                status=transition.to_status.value,
                payload_hash=payload_hash,
                previous_checksum=prev_checksum,
            )
            if not hmac.compare_digest(expected_checksum, transition.audit_checksum):
                return False
            prev_checksum = transition.audit_checksum

        if record.payload.transitions[-1].to_status is not record.status:
            return False
        return hmac.compare_digest(prev_checksum, record.audit_checksum)


class TenantScopedLRUCache:
    def __init__(self, max_entries: int = 4096) -> None:
        self._max_entries = max(1, max_entries)
        self._lock = threading.Lock()
        self._entries: OrderedDict[tuple[str, str], tuple[str, bool, SignatureAlgorithm]] = OrderedDict()

    def get(
        self,
        tenant_id: str,
        record_id: str,
    ) -> tuple[str, bool, SignatureAlgorithm] | None:
        key = (tenant_id, record_id)
        with self._lock:
            value = self._entries.get(key)
            if value is None:
                return None
            self._entries.move_to_end(key)
            return value

    def put(
        self,
        tenant_id: str,
        record_id: str,
        *,
        audit_checksum: str,
        valid: bool,
        algorithm: SignatureAlgorithm,
    ) -> None:
        key = (tenant_id, record_id)
        with self._lock:
            self._entries[key] = (audit_checksum, valid, algorithm)
            self._entries.move_to_end(key)
            while len(self._entries) > self._max_entries:
                self._entries.popitem(last=False)

    def invalidate(self, tenant_id: str, record_id: str) -> None:
        with self._lock:
            self._entries.pop((tenant_id, record_id), None)

    @property
    def size(self) -> int:
        with self._lock:
            return len(self._entries)


class _RefCountedKeyLockPool:
    def __init__(self, max_idle_locks: int = 2048) -> None:
        self._max_idle_locks = max(1, max_idle_locks)
        self._guard = threading.Lock()
        self._locks: OrderedDict[tuple[str, str], list[Any]] = OrderedDict()

    @contextmanager
    def acquire(self, tenant_id: str, idempotency_key: str) -> Iterator[None]:
        key = (tenant_id, idempotency_key)
        with self._guard:
            entry = self._locks.get(key)
            if entry is None:
                lock_obj = threading.Lock()
                entry = [lock_obj, 1]
                self._locks[key] = entry
            else:
                lock_obj = entry[0]
                entry[1] += 1
                self._locks.move_to_end(key)

        lock_obj.acquire()
        try:
            yield
        finally:
            lock_obj.release()
            with self._guard:
                current = self._locks.get(key)
                if current is not None:
                    current[1] -= 1
                    if current[1] <= 0 and len(self._locks) > self._max_idle_locks:
                        self._evict_idle_locked()

    def _evict_idle_locked(self) -> None:
        keys_to_drop: list[tuple[str, str]] = []
        for k, entry in self._locks.items():
            if len(self._locks) - len(keys_to_drop) <= self._max_idle_locks:
                break
            if entry[1] <= 0:
                keys_to_drop.append(k)
        for k in keys_to_drop:
            self._locks.pop(k, None)


def _request_fingerprint(request: FrustrationSummaryRequest) -> str:
    data = request.model_dump(mode="json")
    data.pop("stream", None)
    return compute_sha256_hex(canonical_json_bytes(data))


class AISessionReplayFrustrationService:
    def __init__(
        self,
        *,
        adapter: AISessionReplayFrustrationAdapter | None = None,
        rbac_policy: LocalRBACPolicy | None = None,
        span_buffer: BoundedOTelSpanBuffer | None = None,
        flag_evaluator: LocalFeatureFlagEvaluator | None = None,
        dag_evaluator: DAGRuleEvaluator | None = None,
        crypto_verifier: CryptographicDigestVerifier | None = None,
        verification_cache: TenantScopedLRUCache | None = None,
    ) -> None:
        self.adapter = adapter if adapter is not None else AISessionReplayFrustrationAdapter()
        self.rbac_policy = rbac_policy if rbac_policy is not None else LocalRBACPolicy()
        self.span_buffer = span_buffer if span_buffer is not None else BoundedOTelSpanBuffer()
        self.flag_evaluator = flag_evaluator if flag_evaluator is not None else LocalFeatureFlagEvaluator()
        self.dag_evaluator = dag_evaluator if dag_evaluator is not None else DAGRuleEvaluator()
        self.crypto_verifier = crypto_verifier if crypto_verifier is not None else CryptographicDigestVerifier()
        self.verification_cache = verification_cache if verification_cache is not None else TenantScopedLRUCache()
        self._key_locks = _RefCountedKeyLockPool()

    def execute_summary(
        self,
        *,
        principal: Principal,
        tenant_id: str,
        idempotency_key: str,
        request: FrustrationSummaryRequest,
    ) -> tuple[FrustrationSummaryRecord, int]:
        started = time.perf_counter()
        self.rbac_policy.authorize(
            principal,
            tenant_id=tenant_id,
            required_permission=Permission.WRITE,
        )
        clean_key = idempotency_key.strip()
        if not clean_key:
            raise FrustrationValidationError(
                "Idempotency-Key header is required and must be non-empty.",
                code="OWN14_MISSING_IDEMPOTENCY_KEY",
            )

        fingerprint = _request_fingerprint(request)

        with self._key_locks.acquire(tenant_id, clean_key):
            existing = self.adapter.load_by_idempotency_key(tenant_id, clean_key)
            if existing is not None:
                if existing.payload.request_fingerprint != fingerprint:
                    raise IdempotencyConflictError(
                        "Idempotency-Key already used with a different request payload.",
                        idempotency_key=clean_key,
                    )
                elapsed_ms = (time.perf_counter() - started) * 1000.0
                self.span_buffer.record_span(
                    "r07_f05.execute_summary.replay",
                    tenant_id=tenant_id,
                    duration_ms=elapsed_ms,
                    attributes={"record_id": existing.id, "idempotent_replay": True},
                )
                return existing, 200

            (
                score,
                severity,
                matched_rules,
                topo_order,
                traces,
                summary_text,
            ) = self.dag_evaluator.evaluate(
                session_id=request.session_id,
                signals=request.signals,
                rules=request.rules if request.rules else None,
            )

            provider_result, degraded, fallback_reason = self.adapter.invoke_provider(
                request,
                tenant_id,
            )
            if provider_result is not None:
                (
                    score,
                    severity,
                    matched_rules,
                    topo_order,
                    traces,
                    summary_text,
                ) = self.dag_evaluator.evaluate(
                    session_id=request.session_id,
                    signals=request.signals,
                    rules=request.rules if request.rules else None,
                    provider_enrichment=provider_result,
                )

            record_id = f"f05_{uuid.uuid4().hex}"
            now_iso = utc_now_iso()
            final_status = SummaryStatus.DEGRADED_COMPLETED if degraded else SummaryStatus.COMPLETED

            signable_body: dict[str, Any] = {
                "degraded": degraded,
                "fallback_reason": fallback_reason,
                "frustration_score": score,
                "matched_rules": matched_rules,
                "request_fingerprint": fingerprint,
                "rule_traces": [trace.model_dump(mode="json") for trace in traces],
                "session_id": request.session_id,
                "severity": severity.value,
                "summary_text": summary_text,
                "topological_order": topo_order,
            }
            prefer_ed25519 = self.flag_evaluator.evaluate(
                "r07_f05_enable_ed25519_verification",
                tenant_id=tenant_id,
                default=True,
            )
            proof = self.crypto_verifier.sign_payload(
                signable_body,
                prefer_ed25519=prefer_ed25519,
            )

            transitions: list[StateTransitionEntry] = []
            prev_checksum = ""
            prev_status: SummaryStatus | None = None
            for step_status in (
                SummaryStatus.PENDING,
                SummaryStatus.VERIFYING,
                final_status,
            ):
                step_checksum = compute_audit_checksum(
                    tenant_id=tenant_id,
                    record_id=record_id,
                    status=step_status.value,
                    payload_hash=proof.payload_sha256,
                    previous_checksum=prev_checksum,
                )
                transitions.append(
                    StateTransitionEntry(
                        from_status=prev_status,
                        to_status=step_status,
                        timestamp=utc_now_iso(),
                        audit_checksum=step_checksum,
                    )
                )
                prev_checksum = step_checksum
                prev_status = step_status

            payload = FrustrationSummaryPayload(
                session_id=request.session_id,
                request_fingerprint=fingerprint,
                frustration_score=score,
                severity=severity,
                matched_rules=matched_rules,
                topological_order=topo_order,
                rule_traces=traces,
                summary_text=summary_text,
                crypto_proof=proof,
                transitions=transitions,
                degraded=degraded,
                fallback_reason=fallback_reason,
            )

            record = FrustrationSummaryRecord(
                id=record_id,
                tenant_id=tenant_id,
                idempotency_key=clean_key,
                schema_version=request.schema_version,
                domain_event_type=DOMAIN_EVENT_TYPE,
                status=final_status,
                payload=payload,
                audit_checksum=prev_checksum,
                created_at=now_iso,
                updated_at=utc_now_iso(),
            )

            self.adapter.persist_record(record)
            if self.flag_evaluator.evaluate(
                "r07_f05_enable_lru_verification_cache",
                tenant_id=tenant_id,
                default=True,
            ):
                self.verification_cache.put(
                    tenant_id,
                    record.id,
                    audit_checksum=record.audit_checksum,
                    valid=True,
                    algorithm=proof.algorithm,
                )

            elapsed_ms = (time.perf_counter() - started) * 1000.0
            self.span_buffer.record_span(
                "r07_f05.execute_summary",
                tenant_id=tenant_id,
                duration_ms=elapsed_ms,
                attributes={
                    "record_id": record.id,
                    "severity": severity.value,
                    "degraded": degraded,
                    "algorithm": proof.algorithm.value,
                },
            )
            return record, 201

    def check_cached(
        self,
        *,
        principal: Principal,
        tenant_id: str,
        record_id: str,
    ) -> CheckVerificationResponse:
        started = time.perf_counter()
        self.rbac_policy.authorize(
            principal,
            tenant_id=tenant_id,
            required_permission=Permission.READ,
        )

        use_cache = self.flag_evaluator.evaluate(
            "r07_f05_enable_lru_verification_cache",
            tenant_id=tenant_id,
            default=True,
        )
        if use_cache:
            cached = self.verification_cache.get(tenant_id, record_id)
            if cached is not None:
                audit_checksum, is_valid, algorithm = cached
                latency_ms = round((time.perf_counter() - started) * 1000.0, 4)
                return CheckVerificationResponse(
                    record_id=record_id,
                    tenant_id=tenant_id,
                    valid=is_valid,
                    cache_hit=True,
                    algorithm=algorithm,
                    audit_checksum=audit_checksum,
                    latency_ms=latency_ms,
                )

        record = self.adapter.load_record(tenant_id, record_id)
        if record is None:
            raise RecordNotFoundError(record_id)

        is_valid = self.crypto_verifier.verify_record_chain(record)
        if use_cache and is_valid:
            self.verification_cache.put(
                tenant_id,
                record_id,
                audit_checksum=record.audit_checksum,
                valid=True,
                algorithm=record.payload.crypto_proof.algorithm,
            )

        latency_ms = round((time.perf_counter() - started) * 1000.0, 4)
        self.span_buffer.record_span(
            "r07_f05.check_cached",
            tenant_id=tenant_id,
            duration_ms=latency_ms,
            attributes={"record_id": record_id, "cache_hit": False, "valid": is_valid},
        )
        return CheckVerificationResponse(
            record_id=record.id,
            tenant_id=tenant_id,
            valid=is_valid,
            cache_hit=False,
            algorithm=record.payload.crypto_proof.algorithm,
            audit_checksum=record.audit_checksum,
            latency_ms=latency_ms,
        )

    def get_record(
        self,
        *,
        principal: Principal,
        tenant_id: str,
        record_id: str,
    ) -> FrustrationSummaryRecord:
        self.rbac_policy.authorize(
            principal,
            tenant_id=tenant_id,
            required_permission=Permission.READ,
        )
        record = self.adapter.load_record(tenant_id, record_id)
        if record is None:
            raise RecordNotFoundError(record_id)
        return record

    def list_records(
        self,
        *,
        principal: Principal,
        tenant_id: str,
        limit: int = 50,
        offset: int = 0,
    ) -> list[FrustrationSummaryRecord]:
        self.rbac_policy.authorize(
            principal,
            tenant_id=tenant_id,
            required_permission=Permission.READ,
        )
        return self.adapter.list_records(tenant_id, limit=limit, offset=offset)

    def verify_record_integrity(
        self,
        *,
        principal: Principal,
        tenant_id: str,
        record_id: str,
    ) -> bool:
        self.rbac_policy.authorize(
            principal,
            tenant_id=tenant_id,
            required_permission=Permission.READ,
        )
        record = self.adapter.load_record(tenant_id, record_id)
        if record is None:
            raise RecordNotFoundError(record_id)
        valid = self.crypto_verifier.verify_record_chain(record)
        if not valid:
            self.verification_cache.invalidate(tenant_id, record_id)
        return valid

    def stream_summary(
        self,
        *,
        principal: Principal,
        tenant_id: str,
        idempotency_key: str,
        request: FrustrationSummaryRequest,
    ) -> Iterator[DomainEventEnvelope]:
        record, status_code = self.execute_summary(
            principal=principal,
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            request=request,
        )
        transitions = record.payload.transitions
        for idx, transition in enumerate(transitions):
            is_last = idx == len(transitions) - 1
            event_data: dict[str, Any] = (
                {
                    "http_status": status_code,
                    "record": record.model_dump(mode="json"),
                }
                if is_last
                else {
                    "phase": transition.to_status.value,
                    "audit_checksum": transition.audit_checksum,
                }
            )
            yield DomainEventEnvelope(
                event_id=f"evt_{uuid.uuid4().hex[:16]}",
                event_type=DOMAIN_EVENT_TYPE,
                schema_version=SCHEMA_VERSION,
                tenant_id=tenant_id,
                record_id=record.id,
                status=transition.to_status,
                timestamp=transition.timestamp,
                data=event_data,
            )

    async def astream_summary(
        self,
        *,
        principal: Principal,
        tenant_id: str,
        idempotency_key: str,
        request: FrustrationSummaryRequest,
    ) -> AsyncIterator[DomainEventEnvelope]:
        for envelope in self.stream_summary(
            principal=principal,
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            request=request,
        ):
            yield envelope
            await asyncio.sleep(0)

    def healthz(self, *, force_probe: bool = False) -> HealthzResponse:
        store_ok, circuit_state, last_probe_at = self.adapter.probe_healthz(force=force_probe)
        overall = "ok" if (store_ok and circuit_state != "OPEN") else "degraded"
        return HealthzResponse(
            status=overall,
            circuit_state=circuit_state,
            fallback_store_ok=store_ok,
            last_probe_at=last_probe_at,
            cache_entries=self.verification_cache.size,
            otel_spans_buffered=len(self.span_buffer),
        )
