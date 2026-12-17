"""Pydantic v2 schemas, StrEnum types, canonical hashing, and domain exceptions for R07-F15."""

from __future__ import annotations

import json
import hashlib
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .contracts import (
    CLOUDEVENT_SOURCE,
    CLOUDEVENT_TYPE,
    CONTRACT_NAMESPACE,
    CONTRACT_VERSION,
    FEATURE_ID,
    SLA_MAX_RUNTIME_SECONDS,
)


class SuiteRunStatus(StrEnum):
    """Final verdict for an automated contract/load/regression CI suite execution."""

    PASSED = "passed"
    FAILED = "failed"
    DEGRADED_PASSED = "degraded_passed"
    DEGRADED_FAILED = "degraded_failed"


class DriftSeverity(StrEnum):
    """Severity of a detected Pact/OpenAPI schema drift finding."""

    NONE = "none"
    NON_BREAKING = "non_breaking"
    BREAKING = "breaking"


class DriftChangeKind(StrEnum):
    """Specific structural change detected between baseline and candidate schemas."""

    PATH_REMOVED = "path_removed"
    METHOD_REMOVED = "method_removed"
    FIELD_REMOVED = "field_removed"
    TYPE_NARROWED = "type_narrowed"
    REQUIRED_FIELD_ADDED = "required_field_added"
    FIELD_ADDED_OPTIONAL = "field_added_optional"
    TYPE_WIDENED = "type_widened"


class FuzzOutcome(StrEnum):
    """Observed authorization outcome for a property-based IDOR fuzz vector."""

    BLOCKED_403 = "blocked_403"
    BLOCKED_404 = "blocked_404"
    LEAKED_200 = "leaked_200"
    ERROR = "error"


class ExecutionMode(StrEnum):
    """Execution backend mode for the CI suite."""

    REMOTE_CI = "remote_ci"
    LOCAL_DETERMINISTIC_FALLBACK = "local_deterministic_fallback"


def canonical_json(payload: Any) -> str:
    """Serialize any JSON-compatible structure into deterministic canonical JSON."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def sha256_hex(data: str | bytes) -> str:
    """Compute a lowercase hexadecimal SHA-256 digest."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def compute_payload_hash(payload: Any) -> str:
    """Compute SHA-256 digest over the canonical JSON representation of a payload."""
    return sha256_hex(canonical_json(payload))


def compute_audit_entry_hash(
    *,
    prev_hash: str,
    record_id: str,
    tenant_id: str,
    action: str,
    actor_subject: str,
    payload_hash: str,
    timestamp: str,
) -> str:
    """Compute deterministic SHA-256 hash-chain link for an audit trail entry."""
    material = canonical_json(
        {
            "prev_hash": prev_hash,
            "record_id": record_id,
            "tenant_id": tenant_id,
            "action": action,
            "actor_subject": actor_subject,
            "payload_hash": payload_hash,
            "timestamp": timestamp,
        }
    )
    return sha256_hex(material)


class CISuiteDomainError(Exception):
    """Base domain exception for R07-F15."""

    status_code: int = 500
    code: str = "ci_suite_error"

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.details: dict[str, Any] = details or {}


class ValidationDomainError(CISuiteDomainError):
    """Raised on domain validation errors (HTTP 400)."""

    status_code: int = 400
    code: str = "validation_error"


class SnapshotNotFoundError(CISuiteDomainError):
    """Raised when a requested CI quality snapshot does not exist (HTTP 404)."""

    status_code: int = 404
    code: str = "snapshot_not_found"


class IdempotencyConflictError(CISuiteDomainError):
    """Raised when an Idempotency-Key is reused with a different request payload (HTTP 409)."""

    status_code: int = 409
    code: str = "idempotency_conflict"


class RemoteBackendUnavailableError(CISuiteDomainError):
    """Raised when the remote CI runner backend cannot be reached (HTTP 503)."""

    status_code: int = 503
    code: str = "remote_backend_unavailable"


class ContainerFixtureSpec(BaseModel):
    """Specification for a single hermetic test container fixture."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=1, max_length=64)
    image: str = Field(..., min_length=1, max_length=128)
    ports: list[int] = Field(default_factory=list)
    env: dict[str, str] = Field(default_factory=dict)
    readiness_probe: str = Field(default="tcp")
    memory_mb: int = Field(default=512, ge=64, le=8192)
    ephemeral: bool = Field(default=True)


class HermeticFixturePlan(BaseModel):
    """Orchestration plan for isolated hermetic test-container fixtures."""

    model_config = ConfigDict(extra="forbid")

    plan_id: str
    network_name: str
    seed: int
    fixtures: list[ContainerFixtureSpec]
    estimated_boot_seconds: float
    deterministic_hash: str


class FieldSchemaSpec(BaseModel):
    """Minimal typed field definition for OpenAPI/Pact contract drift checks."""

    model_config = ConfigDict(extra="forbid")

    type: str = Field(..., min_length=1)
    required: bool = Field(default=False)


class OperationSchemaSpec(BaseModel):
    """Request and response field definitions for an HTTP operation."""

    model_config = ConfigDict(extra="forbid")

    request_fields: dict[str, FieldSchemaSpec] = Field(default_factory=dict)
    response_fields: dict[str, FieldSchemaSpec] = Field(default_factory=dict)


class OpenAPISchemaSnapshot(BaseModel):
    """Normalized OpenAPI / Pact contract snapshot for drift comparison."""

    model_config = ConfigDict(extra="forbid")

    version: str = Field(..., min_length=1)
    endpoints: dict[str, dict[str, OperationSchemaSpec]] = Field(default_factory=dict)


class SchemaDriftFinding(BaseModel):
    """Single contract drift finding between baseline and candidate schemas."""

    model_config = ConfigDict(extra="forbid")

    endpoint: str
    method: str
    location: str
    field_name: str | None = None
    change_kind: DriftChangeKind
    severity: DriftSeverity
    detail: str


class SchemaDriftReport(BaseModel):
    """Aggregated Pact/OpenAPI schema drift detection report."""

    model_config = ConfigDict(extra="forbid")

    baseline_version: str
    candidate_version: str
    semver_compatible: bool
    breaking_count: int
    non_breaking_count: int
    passed: bool
    findings: list[SchemaDriftFinding] = Field(default_factory=list)


class IDORFuzzCase(BaseModel):
    """Result of a single property-based cross-tenant IDOR fuzzing case."""

    model_config = ConfigDict(extra="forbid")

    case_id: str
    actor_tenant_id: str
    target_tenant_id: str
    resource_id: str
    http_method: str
    vector: str
    expected_status: int
    observed_status: int
    outcome: FuzzOutcome
    passed: bool


class IDORFuzzMatrixReport(BaseModel):
    """Aggregated property-based IDOR fuzzing matrix evaluation."""

    model_config = ConfigDict(extra="forbid")

    seed: int
    total_cases: int
    passed_cases: int
    leaked_cases: int
    passed: bool
    cases: list[IDORFuzzCase] = Field(default_factory=list)


class LoadRegressionInput(BaseModel):
    """Input latency, error rate, and stage duration telemetry for the CI pipeline."""

    model_config = ConfigDict(extra="forbid")

    p50_ms: float = Field(..., ge=0.0)
    p95_ms: float = Field(..., ge=0.0)
    p99_ms: float = Field(..., ge=0.0)
    baseline_p95_ms: float = Field(..., gt=0.0)
    error_rate: float = Field(default=0.0, ge=0.0, le=1.0)
    stage_durations_seconds: dict[str, float] = Field(default_factory=dict)

    @field_validator("stage_durations_seconds")
    @classmethod
    def _validate_non_negative_durations(cls, value: dict[str, float]) -> dict[str, float]:
        for stage, secs in value.items():
            if secs < 0.0:
                raise ValueError(f"Stage duration for {stage!r} must be non-negative")
        return value


class LoadRegressionGateReport(BaseModel):
    """Load/regression latency and <8 min CI runtime SLA gate evaluation."""

    model_config = ConfigDict(extra="forbid")

    total_pipeline_seconds: float
    sla_budget_seconds: float
    within_sla: bool
    p95_regression_pct: float
    max_allowed_regression_pct: float
    latency_gate_passed: bool
    error_rate: float
    max_error_rate: float
    passed: bool
    stage_breakdown: dict[str, float]
    violations: list[str] = Field(default_factory=list)


class CISuiteRunRequest(BaseModel):
    """Request payload for executing the R07-F15 CI suite."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(..., min_length=1, max_length=128)
    pipeline_ref: str = Field(..., min_length=1, max_length=128)
    commit_sha: str = Field(..., min_length=7, max_length=64)
    seed: int = Field(default=42, ge=0)
    fixtures: list[ContainerFixtureSpec] = Field(default_factory=list)
    baseline_schema: OpenAPISchemaSnapshot
    candidate_schema: OpenAPISchemaSnapshot
    target_tenants: list[str] = Field(default_factory=lambda: ["tenant-alpha", "tenant-beta"])
    fuzz_vectors_per_pair: int = Field(default=2, ge=1, le=20)
    load_metrics: LoadRegressionInput
    simulate_idor_leak: bool = Field(default=False)
    max_p95_regression_pct: float = Field(default=15.0, ge=0.0, le=500.0)
    max_error_rate: float = Field(default=0.01, ge=0.0, le=1.0)
    sla_budget_seconds: float = Field(default=SLA_MAX_RUNTIME_SECONDS, gt=0.0)


class AuditChainEntry(BaseModel):
    """Single tamper-evident SHA-256 hash-chained audit record."""

    model_config = ConfigDict(extra="forbid")

    seq: int
    record_id: str
    tenant_id: str
    action: str
    actor_subject: str
    payload_hash: str
    prev_hash: str
    entry_hash: str
    timestamp: str


class AuditVerificationResult(BaseModel):
    """Result of verifying the SHA-256 hash chain for a snapshot."""

    model_config = ConfigDict(extra="forbid")

    record_id: str
    tenant_id: str
    valid: bool
    checked_entries: int
    head_hash: str
    mismatch_seq: int | None = None
    reason: str | None = None


class CloudEventEnvelope(BaseModel):
    """CloudEvents 1.0 compliant event envelope."""

    model_config = ConfigDict(extra="forbid")

    specversion: str = Field(default="1.0")
    id: str
    source: str = Field(default=CLOUDEVENT_SOURCE)
    type: str = Field(default=CLOUDEVENT_TYPE)
    time: str
    subject: str
    datacontenttype: str = Field(default="application/json")
    data: dict[str, Any] = Field(default_factory=dict)


class CIQualitySnapshot(BaseModel):
    """Persisted R07-F15 quality snapshot stored in open_notion_ci_quality_snapshots_f15."""

    model_config = ConfigDict(extra="forbid")

    record_id: str
    tenant_id: str
    feature_id: str = Field(default=FEATURE_ID)
    contract_namespace: str = Field(default=CONTRACT_NAMESPACE)
    contract_version: str = Field(default=CONTRACT_VERSION)
    pipeline_ref: str
    commit_sha: str
    status: SuiteRunStatus
    execution_mode: ExecutionMode
    degraded: bool
    fallback_reason: str | None = None
    created_at: str
    idempotency_key: str | None = None
    request_hash: str
    fixture_plan: HermeticFixturePlan
    drift_report: SchemaDriftReport
    idor_report: IDORFuzzMatrixReport
    load_gate_report: LoadRegressionGateReport
    audit_head_hash: str
    cloudevent: CloudEventEnvelope


class OTelMetricsSnapshot(BaseModel):
    """OpenTelemetry-compatible metrics snapshot for R07-F15."""

    model_config = ConfigDict(extra="forbid")

    feature_id: str = Field(default=FEATURE_ID)
    total_runs: int
    passed_runs: int
    failed_runs: int
    degraded_runs: int
    breaking_drift_detections: int
    idor_leaks_detected: int
    sla_violations: int
    idempotency_replays: int
    avg_pipeline_seconds: float
    uptime_seconds: float


class HealthCheckResponse(BaseModel):
    """Health check response for /healthz/."""

    model_config = ConfigDict(extra="forbid")

    status: str
    feature_id: str = Field(default=FEATURE_ID)
    contract_namespace: str = Field(default=CONTRACT_NAMESPACE)
    sqlite_ok: bool
    remote_ci_ok: bool
    degraded: bool
    metrics: OTelMetricsSnapshot
