"""Core domain services for R07-F15 Automated Contract, Load & Regression CI Suite."""

from __future__ import annotations

import json
import time
import uuid
import random
import threading
from collections.abc import Iterator
from datetime import UTC, datetime

from .auth import LocalRBACPolicy, Permission, Principal, Role, TenantIsolationError
from .automated_contract_load_regression_ci_suite_adapter import (
    GENESIS_HASH,
    RemoteCIRunnerAdapter,
    SQLiteFallbackStateStore,
)
from .automated_contract_load_regression_ci_suite_schema import (
    AuditVerificationResult,
    CIQualitySnapshot,
    CISuiteRunRequest,
    CloudEventEnvelope,
    ContainerFixtureSpec,
    DriftChangeKind,
    DriftSeverity,
    ExecutionMode,
    FieldSchemaSpec,
    FuzzOutcome,
    HealthCheckResponse,
    HermeticFixturePlan,
    IdempotencyConflictError,
    IDORFuzzCase,
    IDORFuzzMatrixReport,
    LoadRegressionGateReport,
    LoadRegressionInput,
    OpenAPISchemaSnapshot,
    OTelMetricsSnapshot,
    SchemaDriftFinding,
    SchemaDriftReport,
    SnapshotNotFoundError,
    SuiteRunStatus,
    compute_audit_entry_hash,
    compute_payload_hash,
)
from .contracts import (
    CLOUDEVENT_SOURCE,
    CLOUDEVENT_TYPE,
    CONTRACT_NAMESPACE,
    CONTRACT_VERSION,
    FEATURE_ID,
    SLA_MAX_RUNTIME_SECONDS,
    is_semver_compatible,
)

_WIDENING_TYPE_PAIRS: frozenset[tuple[str, str]] = frozenset(
    {
        ("integer", "number"),
        ("int", "float"),
        ("uuid", "string"),
        ("date", "string"),
        ("datetime", "string"),
        ("string", "any"),
        ("integer", "any"),
        ("number", "any"),
        ("boolean", "any"),
        ("object", "any"),
        ("array", "any"),
    }
)

_IDOR_FUZZ_VECTORS: tuple[tuple[str, str], ...] = (
    ("GET", "direct_path_id"),
    ("GET", "query_param_tenant_override"),
    ("GET", "header_tenant_spoof"),
    ("POST", "batch_id_enumeration"),
    ("DELETE", "nested_parent_traversal"),
)


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


class HermeticFixtureOrchestrator:
    """Deterministic hermetic test-container fixture planner."""

    @staticmethod
    def default_fixtures() -> list[ContainerFixtureSpec]:
        """Return baseline isolated test containers for CI contract & load runs."""
        return [
            ContainerFixtureSpec(
                name="postgres-hermetic",
                image="postgres:16-alpine",
                ports=[5432],
                env={"POSTGRES_DB": "ci_hermetic", "POSTGRES_HOST_AUTH_METHOD": "trust"},
                readiness_probe="pg_isready",
                memory_mb=512,
                ephemeral=True,
            ),
            ContainerFixtureSpec(
                name="redis-hermetic",
                image="redis:7-alpine",
                ports=[6379],
                env={"REDIS_SAVE": ""},
                readiness_probe="redis-cli ping",
                memory_mb=256,
                ephemeral=True,
            ),
            ContainerFixtureSpec(
                name="pact-broker-hermetic",
                image="pactfoundation/pact-broker:2.114",
                ports=[9292],
                env={"PACT_BROKER_DATABASE_ADAPTER": "sqlite"},
                readiness_probe="http://127.0.0.1:9292/diagnostic/status/heartbeat",
                memory_mb=512,
                ephemeral=True,
            ),
        ]

    def build_plan(
        self,
        *,
        fixtures: list[ContainerFixtureSpec],
        seed: int,
        pipeline_ref: str,
    ) -> HermeticFixturePlan:
        """Build a deterministic isolated container network and boot plan."""
        effective = list(fixtures) if fixtures else self.default_fixtures()
        plan_seed_material = {
            "pipeline_ref": pipeline_ref,
            "seed": seed,
            "fixtures": [f.model_dump(mode="json") for f in effective],
        }
        deterministic_hash = compute_payload_hash(plan_seed_material)
        short_id = deterministic_hash[:12]
        estimated_boot = round(sum(1.5 + (f.memory_mb / 1024.0) for f in effective), 2)
        return HermeticFixturePlan(
            plan_id=f"plan-{short_id}",
            network_name=f"hermetic-net-{short_id}",
            seed=seed,
            fixtures=effective,
            estimated_boot_seconds=estimated_boot,
            deterministic_hash=deterministic_hash,
        )


class SchemaDriftDetector:
    """Detects Pact/OpenAPI breaking removals, type narrowing, and required-field additions."""

    def detect(
        self,
        *,
        baseline: OpenAPISchemaSnapshot,
        candidate: OpenAPISchemaSnapshot,
    ) -> SchemaDriftReport:
        """Compare baseline and candidate OpenAPI snapshots for contract drift."""
        findings: list[SchemaDriftFinding] = []

        for path, base_methods in sorted(baseline.endpoints.items()):
            cand_methods = candidate.endpoints.get(path)
            if cand_methods is None:
                findings.append(
                    SchemaDriftFinding(
                        endpoint=path,
                        method="*",
                        location="endpoint",
                        field_name=None,
                        change_kind=DriftChangeKind.PATH_REMOVED,
                        severity=DriftSeverity.BREAKING,
                        detail=f"Endpoint {path!r} was removed in candidate {candidate.version}",
                    )
                )
                continue

            for method, base_op in sorted(base_methods.items()):
                cand_op = cand_methods.get(method)
                if cand_op is None:
                    findings.append(
                        SchemaDriftFinding(
                            endpoint=path,
                            method=method,
                            location="endpoint",
                            field_name=None,
                            change_kind=DriftChangeKind.METHOD_REMOVED,
                            severity=DriftSeverity.BREAKING,
                            detail=f"HTTP method {method} on {path!r} was removed",
                        )
                    )
                    continue

                self._compare_fields(
                    findings=findings,
                    endpoint=path,
                    method=method,
                    location="request",
                    base_fields=base_op.request_fields,
                    cand_fields=cand_op.request_fields,
                )
                self._compare_fields(
                    findings=findings,
                    endpoint=path,
                    method=method,
                    location="response",
                    base_fields=base_op.response_fields,
                    cand_fields=cand_op.response_fields,
                )

        breaking_count = sum(1 for f in findings if f.severity == DriftSeverity.BREAKING)
        non_breaking_count = sum(1 for f in findings if f.severity == DriftSeverity.NON_BREAKING)
        try:
            semver_ok = is_semver_compatible(candidate.version, baseline.version)
        except ValueError:
            semver_ok = False

        return SchemaDriftReport(
            baseline_version=baseline.version,
            candidate_version=candidate.version,
            semver_compatible=semver_ok,
            breaking_count=breaking_count,
            non_breaking_count=non_breaking_count,
            passed=breaking_count == 0,
            findings=findings,
        )

    def _compare_fields(
        self,
        *,
        findings: list[SchemaDriftFinding],
        endpoint: str,
        method: str,
        location: str,
        base_fields: dict[str, FieldSchemaSpec],
        cand_fields: dict[str, FieldSchemaSpec],
    ) -> None:
        for field_name, base_spec in sorted(base_fields.items()):
            cand_spec = cand_fields.get(field_name)
            if cand_spec is None:
                findings.append(
                    SchemaDriftFinding(
                        endpoint=endpoint,
                        method=method,
                        location=location,
                        field_name=field_name,
                        change_kind=DriftChangeKind.FIELD_REMOVED,
                        severity=DriftSeverity.BREAKING,
                        detail=f"Removed {location} field {field_name!r} on {method} {endpoint}",
                    )
                )
                continue

            if base_spec.type != cand_spec.type:
                if (base_spec.type.lower(), cand_spec.type.lower()) in _WIDENING_TYPE_PAIRS:
                    findings.append(
                        SchemaDriftFinding(
                            endpoint=endpoint,
                            method=method,
                            location=location,
                            field_name=field_name,
                            change_kind=DriftChangeKind.TYPE_WIDENED,
                            severity=DriftSeverity.NON_BREAKING,
                            detail=(
                                f"Widened {location} field {field_name!r} from {base_spec.type} to {cand_spec.type}"
                            ),
                        )
                    )
                else:
                    findings.append(
                        SchemaDriftFinding(
                            endpoint=endpoint,
                            method=method,
                            location=location,
                            field_name=field_name,
                            change_kind=DriftChangeKind.TYPE_NARROWED,
                            severity=DriftSeverity.BREAKING,
                            detail=(
                                f"Narrowed/incompatible {location} field {field_name!r} "
                                f"from {base_spec.type} to {cand_spec.type}"
                            ),
                        )
                    )

            if location == "request" and not base_spec.required and cand_spec.required:
                findings.append(
                    SchemaDriftFinding(
                        endpoint=endpoint,
                        method=method,
                        location=location,
                        field_name=field_name,
                        change_kind=DriftChangeKind.REQUIRED_FIELD_ADDED,
                        severity=DriftSeverity.BREAKING,
                        detail=f"Request field {field_name!r} changed from optional to required",
                    )
                )

        for field_name, cand_spec in sorted(cand_fields.items()):
            if field_name in base_fields:
                continue
            if location == "request" and cand_spec.required:
                findings.append(
                    SchemaDriftFinding(
                        endpoint=endpoint,
                        method=method,
                        location=location,
                        field_name=field_name,
                        change_kind=DriftChangeKind.REQUIRED_FIELD_ADDED,
                        severity=DriftSeverity.BREAKING,
                        detail=f"Added new required request field {field_name!r}",
                    )
                )
            else:
                findings.append(
                    SchemaDriftFinding(
                        endpoint=endpoint,
                        method=method,
                        location=location,
                        field_name=field_name,
                        change_kind=DriftChangeKind.FIELD_ADDED_OPTIONAL,
                        severity=DriftSeverity.NON_BREAKING,
                        detail=f"Added optional {location} field {field_name!r}",
                    )
                )


class PropertyBasedIDORFuzzer:
    """Deterministic property-based cross-tenant IDOR fuzzing matrix generator & evaluator."""

    def generate_and_evaluate(
        self,
        *,
        actor_tenant_id: str,
        target_tenants: list[str],
        seed: int,
        vectors_per_pair: int,
        policy: LocalRBACPolicy,
        simulate_leak: bool = False,
    ) -> IDORFuzzMatrixReport:
        """Generate cross-tenant fuzz vectors and verify every attempt is blocked with HTTP 403."""
        rng = random.Random(seed)
        distinct_targets = [t for t in dict.fromkeys(target_tenants) if t != actor_tenant_id]
        if not distinct_targets:
            distinct_targets = [f"{actor_tenant_id}-isolated-peer"]

        actor_principal = Principal(
            subject=f"fuzzer@{actor_tenant_id}",
            tenant_id=actor_tenant_id,
            roles=(Role.OPERATOR,),
        )

        cases: list[IDORFuzzCase] = []
        case_idx = 0
        for target_tenant in distinct_targets:
            for vec_idx in range(vectors_per_pair):
                case_idx += 1
                http_method, vector = _IDOR_FUZZ_VECTORS[(vec_idx + rng.randint(0, 4)) % len(_IDOR_FUZZ_VECTORS)]
                resource_id = f"snap-{target_tenant}-{rng.randint(100000, 999999)}"

                if simulate_leak and case_idx == 1:
                    observed_status = 200
                    outcome = FuzzOutcome.LEAKED_200
                    passed = False
                else:
                    try:
                        policy.authorize(actor_principal, Permission.CI_SUITE_READ, target_tenant)
                        observed_status = 200
                        outcome = FuzzOutcome.LEAKED_200
                        passed = False
                    except TenantIsolationError:
                        observed_status = 403
                        outcome = FuzzOutcome.BLOCKED_403
                        passed = True

                cases.append(
                    IDORFuzzCase(
                        case_id=f"idor-{seed}-{case_idx:03d}",
                        actor_tenant_id=actor_tenant_id,
                        target_tenant_id=target_tenant,
                        resource_id=resource_id,
                        http_method=http_method,
                        vector=vector,
                        expected_status=403,
                        observed_status=observed_status,
                        outcome=outcome,
                        passed=passed,
                    )
                )

        passed_cases = sum(1 for c in cases if c.passed)
        leaked_cases = sum(1 for c in cases if c.outcome == FuzzOutcome.LEAKED_200)
        return IDORFuzzMatrixReport(
            seed=seed,
            total_cases=len(cases),
            passed_cases=passed_cases,
            leaked_cases=leaked_cases,
            passed=leaked_cases == 0 and passed_cases == len(cases),
            cases=cases,
        )


class LoadRegressionGateEvaluator:
    """Evaluates latency regression, error rate, and <8 min full CI runtime SLA."""

    def evaluate(
        self,
        *,
        metrics: LoadRegressionInput,
        sla_budget_seconds: float = SLA_MAX_RUNTIME_SECONDS,
        max_p95_regression_pct: float = 15.0,
        max_error_rate: float = 0.01,
    ) -> LoadRegressionGateReport:
        """Compute total pipeline duration, p95 delta, and gate violations."""
        total_seconds = round(sum(metrics.stage_durations_seconds.values()), 3)
        within_sla = total_seconds < sla_budget_seconds
        p95_regression_pct = round(
            ((metrics.p95_ms - metrics.baseline_p95_ms) / metrics.baseline_p95_ms) * 100.0,
            2,
        )

        violations: list[str] = []
        if not within_sla:
            violations.append(f"Pipeline runtime {total_seconds:.2f}s exceeded SLA budget < {sla_budget_seconds:.2f}s")
        if p95_regression_pct > max_p95_regression_pct:
            violations.append(
                f"p95 latency regression {p95_regression_pct:.2f}% exceeded max {max_p95_regression_pct:.2f}%"
            )
        if metrics.error_rate > max_error_rate:
            violations.append(f"Error rate {metrics.error_rate:.4f} exceeded max {max_error_rate:.4f}")

        latency_gate_passed = p95_regression_pct <= max_p95_regression_pct and metrics.error_rate <= max_error_rate
        return LoadRegressionGateReport(
            total_pipeline_seconds=total_seconds,
            sla_budget_seconds=sla_budget_seconds,
            within_sla=within_sla,
            p95_regression_pct=p95_regression_pct,
            max_allowed_regression_pct=max_p95_regression_pct,
            latency_gate_passed=latency_gate_passed,
            error_rate=metrics.error_rate,
            max_error_rate=max_error_rate,
            passed=within_sla and latency_gate_passed,
            stage_breakdown=dict(metrics.stage_durations_seconds),
            violations=violations,
        )


class AutomatedContractLoadRegressionCISuiteService:
    """Orchestrates R07-F15 CI suite execution, persistence, audit verification, OTel metrics, and SSE."""

    def __init__(
        self,
        *,
        store: SQLiteFallbackStateStore,
        policy: LocalRBACPolicy,
        runner_adapter: RemoteCIRunnerAdapter | None = None,
    ) -> None:
        self._store = store
        self._policy = policy
        self._runner_adapter = runner_adapter or RemoteCIRunnerAdapter()
        self._fixture_orchestrator = HermeticFixtureOrchestrator()
        self._drift_detector = SchemaDriftDetector()
        self._idor_fuzzer = PropertyBasedIDORFuzzer()
        self._load_evaluator = LoadRegressionGateEvaluator()
        self._started_monotonic = time.monotonic()
        self._metrics_lock = threading.RLock()
        self._total_runs = 0
        self._passed_runs = 0
        self._failed_runs = 0
        self._degraded_runs = 0
        self._breaking_drift_detections = 0
        self._idor_leaks_detected = 0
        self._sla_violations = 0
        self._idempotency_replays = 0
        self._cumulative_pipeline_seconds = 0.0

    @property
    def policy(self) -> LocalRBACPolicy:
        """Expose RBAC policy for API authentication."""
        return self._policy

    @property
    def store(self) -> SQLiteFallbackStateStore:
        """Expose SQLite state store."""
        return self._store

    def run_suite(
        self,
        *,
        principal: Principal,
        request: CISuiteRunRequest,
        idempotency_key: str | None = None,
    ) -> tuple[CIQualitySnapshot, bool]:
        """Execute R07-F15 CI suite with RBAC, idempotency, audit chain, and degraded fallback."""
        self._policy.authorize(principal, Permission.CI_SUITE_EXECUTE, request.tenant_id)
        request_hash = compute_payload_hash(request.model_dump(mode="json"))

        if idempotency_key:
            existing = self._store.get_idempotency_record(request.tenant_id, idempotency_key)
            if existing is not None:
                existing_hash, existing_record_id = existing
                if existing_hash != request_hash:
                    raise IdempotencyConflictError(
                        f"Idempotency-Key {idempotency_key!r} already used with a different payload",
                        details={"idempotency_key": idempotency_key},
                    )
                cached = self._store.get_snapshot(existing_record_id)
                if cached is not None:
                    with self._metrics_lock:
                        self._idempotency_replays += 1
                    return (cached, True)

        fixture_plan = self._fixture_orchestrator.build_plan(
            fixtures=request.fixtures,
            seed=request.seed,
            pipeline_ref=request.pipeline_ref,
        )
        execution_mode, runner_meta, fallback_reason = self._runner_adapter.execute(
            fixture_plan.model_dump(mode="json")
        )
        degraded = execution_mode == ExecutionMode.LOCAL_DETERMINISTIC_FALLBACK

        drift_report = self._drift_detector.detect(
            baseline=request.baseline_schema,
            candidate=request.candidate_schema,
        )
        idor_report = self._idor_fuzzer.generate_and_evaluate(
            actor_tenant_id=request.tenant_id,
            target_tenants=request.target_tenants,
            seed=request.seed,
            vectors_per_pair=request.fuzz_vectors_per_pair,
            policy=self._policy,
            simulate_leak=request.simulate_idor_leak,
        )
        load_gate_report = self._load_evaluator.evaluate(
            metrics=request.load_metrics,
            sla_budget_seconds=request.sla_budget_seconds,
            max_p95_regression_pct=request.max_p95_regression_pct,
            max_error_rate=request.max_error_rate,
        )

        all_passed = drift_report.passed and idor_report.passed and load_gate_report.passed
        if degraded:
            suite_status = SuiteRunStatus.DEGRADED_PASSED if all_passed else SuiteRunStatus.DEGRADED_FAILED
        else:
            suite_status = SuiteRunStatus.PASSED if all_passed else SuiteRunStatus.FAILED

        record_id = f"ci-f15-{uuid.uuid4().hex[:16]}"
        created_at = _utc_now_iso()

        audit_payload_hash = compute_payload_hash(
            {
                "record_id": record_id,
                "tenant_id": request.tenant_id,
                "request_hash": request_hash,
                "status": suite_status.value,
                "execution_mode": execution_mode.value,
                "runner_meta": runner_meta,
                "drift_passed": drift_report.passed,
                "idor_passed": idor_report.passed,
                "load_passed": load_gate_report.passed,
            }
        )
        audit_entry = self._store.append_audit_entry(
            record_id=record_id,
            tenant_id=request.tenant_id,
            action="SUITE_EXECUTED",
            actor_subject=principal.subject,
            payload_hash=audit_payload_hash,
            timestamp=created_at,
        )

        cloudevent = CloudEventEnvelope(
            id=f"ce-{record_id}",
            source=CLOUDEVENT_SOURCE,
            type=CLOUDEVENT_TYPE,
            time=created_at,
            subject=f"tenants/{request.tenant_id}/snapshots/{record_id}",
            data={
                "feature_id": FEATURE_ID,
                "record_id": record_id,
                "tenant_id": request.tenant_id,
                "pipeline_ref": request.pipeline_ref,
                "commit_sha": request.commit_sha,
                "status": suite_status.value,
                "degraded": degraded,
                "total_pipeline_seconds": load_gate_report.total_pipeline_seconds,
                "breaking_drift_count": drift_report.breaking_count,
                "idor_leaked_cases": idor_report.leaked_cases,
                "audit_head_hash": audit_entry.entry_hash,
            },
        )

        snapshot = CIQualitySnapshot(
            record_id=record_id,
            tenant_id=request.tenant_id,
            feature_id=FEATURE_ID,
            contract_namespace=CONTRACT_NAMESPACE,
            contract_version=CONTRACT_VERSION,
            pipeline_ref=request.pipeline_ref,
            commit_sha=request.commit_sha,
            status=suite_status,
            execution_mode=execution_mode,
            degraded=degraded,
            fallback_reason=fallback_reason,
            created_at=created_at,
            idempotency_key=idempotency_key,
            request_hash=request_hash,
            fixture_plan=fixture_plan,
            drift_report=drift_report,
            idor_report=idor_report,
            load_gate_report=load_gate_report,
            audit_head_hash=audit_entry.entry_hash,
            cloudevent=cloudevent,
        )

        self._store.save_snapshot(snapshot)
        if idempotency_key:
            self._store.save_idempotency_record(
                tenant_id=request.tenant_id,
                idempotency_key=idempotency_key,
                request_hash=request_hash,
                record_id=record_id,
                created_at=created_at,
            )

        with self._metrics_lock:
            self._total_runs += 1
            if all_passed:
                self._passed_runs += 1
            else:
                self._failed_runs += 1
            if degraded:
                self._degraded_runs += 1
            if drift_report.breaking_count > 0:
                self._breaking_drift_detections += 1
            if idor_report.leaked_cases > 0:
                self._idor_leaks_detected += 1
            if not load_gate_report.within_sla:
                self._sla_violations += 1
            self._cumulative_pipeline_seconds += load_gate_report.total_pipeline_seconds

        return (snapshot, False)

    def get_snapshot(self, *, principal: Principal, record_id: str) -> CIQualitySnapshot:
        """Retrieve a snapshot by ID, enforcing multi-tenant isolation."""
        snapshot = self._store.get_snapshot(record_id)
        if snapshot is None:
            raise SnapshotNotFoundError(f"CI quality snapshot {record_id!r} not found")
        self._policy.authorize(principal, Permission.CI_SUITE_READ, snapshot.tenant_id)
        return snapshot

    def list_snapshots(
        self,
        *,
        principal: Principal,
        tenant_id: str,
        limit: int = 50,
    ) -> list[CIQualitySnapshot]:
        """List snapshots scoped to tenant_id."""
        self._policy.authorize(principal, Permission.CI_SUITE_READ, tenant_id)
        return self._store.list_snapshots(tenant_id=tenant_id, limit=limit)

    def verify_audit_chain(self, *, principal: Principal, record_id: str) -> AuditVerificationResult:
        """Recompute and verify the SHA-256 hash chain for a snapshot's audit trail."""
        snapshot = self._store.get_snapshot(record_id)
        if snapshot is None:
            raise SnapshotNotFoundError(f"CI quality snapshot {record_id!r} not found")
        self._policy.authorize(principal, Permission.CI_SUITE_VERIFY, snapshot.tenant_id)

        entries = self._store.list_audit_entries(record_id)
        if not entries:
            return AuditVerificationResult(
                record_id=record_id,
                tenant_id=snapshot.tenant_id,
                valid=False,
                checked_entries=0,
                head_hash=GENESIS_HASH,
                mismatch_seq=None,
                reason="No audit entries found for snapshot",
            )

        running_prev = GENESIS_HASH
        for entry in entries:
            if entry.prev_hash != running_prev:
                return AuditVerificationResult(
                    record_id=record_id,
                    tenant_id=snapshot.tenant_id,
                    valid=False,
                    checked_entries=len(entries),
                    head_hash=entries[-1].entry_hash,
                    mismatch_seq=entry.seq,
                    reason=f"Broken prev_hash link at seq={entry.seq}",
                )
            expected_hash = compute_audit_entry_hash(
                prev_hash=entry.prev_hash,
                record_id=entry.record_id,
                tenant_id=entry.tenant_id,
                action=entry.action,
                actor_subject=entry.actor_subject,
                payload_hash=entry.payload_hash,
                timestamp=entry.timestamp,
            )
            if entry.entry_hash != expected_hash:
                return AuditVerificationResult(
                    record_id=record_id,
                    tenant_id=snapshot.tenant_id,
                    valid=False,
                    checked_entries=len(entries),
                    head_hash=entries[-1].entry_hash,
                    mismatch_seq=entry.seq,
                    reason=f"Tampered audit hash detected at seq={entry.seq}",
                )
            running_prev = entry.entry_hash

        if running_prev != snapshot.audit_head_hash:
            return AuditVerificationResult(
                record_id=record_id,
                tenant_id=snapshot.tenant_id,
                valid=False,
                checked_entries=len(entries),
                head_hash=running_prev,
                mismatch_seq=entries[-1].seq,
                reason="Audit chain head hash does not match snapshot audit_head_hash",
            )

        return AuditVerificationResult(
            record_id=record_id,
            tenant_id=snapshot.tenant_id,
            valid=True,
            checked_entries=len(entries),
            head_hash=running_prev,
        )

    def stream_snapshot_events(self, *, principal: Principal, record_id: str) -> Iterator[str]:
        """Yield Server-Sent Events (SSE) for a snapshot's stages and CloudEvent 1.0 payload."""
        snapshot = self.get_snapshot(principal=principal, record_id=record_id)
        stages = [
            ("fixture_plan", snapshot.fixture_plan.model_dump(mode="json")),
            ("schema_drift", snapshot.drift_report.model_dump(mode="json")),
            ("idor_fuzzing", snapshot.idor_report.model_dump(mode="json")),
            ("load_gate", snapshot.load_gate_report.model_dump(mode="json")),
        ]
        for stage_name, stage_data in stages:
            payload = json.dumps({"stage": stage_name, "record_id": snapshot.record_id, "data": stage_data})
            yield f"event: ci.stage\ndata: {payload}\n\n"

        ce_payload = snapshot.cloudevent.model_dump_json()
        yield f"event: ci.cloudevent\ndata: {ce_payload}\n\n"

        done_payload = json.dumps(
            {
                "record_id": snapshot.record_id,
                "status": snapshot.status.value,
                "audit_head_hash": snapshot.audit_head_hash,
            }
        )
        yield f"event: ci.complete\ndata: {done_payload}\n\n"

    def get_metrics(self) -> OTelMetricsSnapshot:
        """Return OpenTelemetry-compatible metrics snapshot."""
        with self._metrics_lock:
            avg_secs = round(self._cumulative_pipeline_seconds / self._total_runs, 3) if self._total_runs > 0 else 0.0
            return OTelMetricsSnapshot(
                feature_id=FEATURE_ID,
                total_runs=self._total_runs,
                passed_runs=self._passed_runs,
                failed_runs=self._failed_runs,
                degraded_runs=self._degraded_runs,
                breaking_drift_detections=self._breaking_drift_detections,
                idor_leaks_detected=self._idor_leaks_detected,
                sla_violations=self._sla_violations,
                idempotency_replays=self._idempotency_replays,
                avg_pipeline_seconds=avg_secs,
                uptime_seconds=round(time.monotonic() - self._started_monotonic, 3),
            )

    def health_check(self) -> HealthCheckResponse:
        """Return health status across SQLite store and remote CI backend."""
        sqlite_ok = self._store.health_check()
        remote_ok = self._runner_adapter.health_check()
        degraded = not remote_ok
        if not sqlite_ok:
            overall = "unhealthy"
        elif degraded:
            overall = "degraded"
        else:
            overall = "ok"
        return HealthCheckResponse(
            status=overall,
            feature_id=FEATURE_ID,
            contract_namespace=CONTRACT_NAMESPACE,
            sqlite_ok=sqlite_ok,
            remote_ci_ok=remote_ok,
            degraded=degraded,
            metrics=self.get_metrics(),
        )
