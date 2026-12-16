"""Pytest configuration and shared fixtures for R07-F02 Streaming LLM Quality Evaluators."""

from __future__ import annotations

from collections.abc import Generator
from pathlib import Path
from typing import Any

import pytest

# Configure minimal Django settings BEFORE importing core.streaming.api so DRF_AVAILABLE
# resolves to True when Django/DRF are installed and skips cleanly in standalone L1 runs.
try:
    import django
    from django.conf import settings

    if not settings.configured:
        settings.configure(
            SECRET_KEY="test-r07-f02-secret",
            ROOT_URLCONF="core.streaming.urls",
            ALLOWED_HOSTS=["*"],
            INSTALLED_APPS=[
                "django.contrib.contenttypes",
                "django.contrib.auth",
                "rest_framework",
                "drf_spectacular",
            ],
            REST_FRAMEWORK={
                "DEFAULT_SCHEMA_CLASS": "drf_spectacular.openapi.AutoSchema",
                "UNAUTHENTICATED_USER": None,
            },
        )
    django.setup()
except ImportError:
    pass

from fastapi.testclient import TestClient  # noqa: E402

from core.streaming.api import create_standalone_asgi_app  # noqa: E402
from core.streaming.auth import LocalRBACPolicy, Permission, Principal  # noqa: E402
from core.streaming.streaming_llm_quality_evaluators_adapter import (  # noqa: E402
    BidirectionalEvaluatorServicer,
    CircuitBreaker,
    SQLiteFallbackStateStore,
    StreamingLLMQualityEvaluatorsAdapter,
)
from core.streaming.streaming_llm_quality_evaluators_schema import (  # noqa: E402
    GENESIS_AUDIT_CHECKSUM,
    OTEL_BUFFER_CAPACITY,
    BackpressureMetrics,
    BatchEvaluationSummary,
    DomainEventEnvelope,
    EvaluationSample,
    EvaluatorMetric,
    OpenNotionCoreF02StateRecord,
    StateStatus,
    StateTransitionRecord,
    StreamingEvalRequest,
)
from core.streaming.streaming_llm_quality_evaluators_service import (  # noqa: E402
    AdaptiveBackpressureController,
    BoundedOTelSpanBuffer,
    DeterministicEvaluationCache,
    DeterministicQualityEvaluator,
    LocalFeatureFlagEvaluator,
    StreamingLLMQualityEvaluatorsService,
    compute_audit_checksum,
    compute_payload_sha256,
)

TENANT_A = "tenant-alpha"
TENANT_B = "tenant-beta"

TOKEN_TENANT_A_RW = "tok-r07-f02-alpha-rw"
TOKEN_TENANT_A_RO = "tok-r07-f02-alpha-ro"
TOKEN_TENANT_B_RW = "tok-r07-f02-beta-rw"
TOKEN_INVALID = "tok-r07-f02-invalid-xyz"


def build_rbac_policy() -> LocalRBACPolicy:
    """Create a deterministic LocalRBACPolicy with multi-tenant RW and RO tokens."""
    policy = LocalRBACPolicy()
    policy.register_token(
        TOKEN_TENANT_A_RW,
        Principal(
            subject_id="user-alpha-admin",
            tenant_id=TENANT_A,
            roles=("admin",),
            permissions=(Permission.EVAL_READ, Permission.EVAL_WRITE, Permission.EVAL_ADMIN),
        ),
    )
    policy.register_token(
        TOKEN_TENANT_A_RO,
        Principal(
            subject_id="user-alpha-reader",
            tenant_id=TENANT_A,
            roles=("viewer",),
            permissions=(Permission.EVAL_READ,),
        ),
    )
    policy.register_token(
        TOKEN_TENANT_B_RW,
        Principal(
            subject_id="user-beta-admin",
            tenant_id=TENANT_B,
            roles=("admin",),
            permissions=(Permission.EVAL_READ, Permission.EVAL_WRITE, Permission.EVAL_ADMIN),
        ),
    )
    return policy


def make_sample(
    sample_id: str = "sample-001",
    *,
    prompt: str = "Summarize the quarterly reliability report for distributed inference.",
    response: str = (
        "The quarterly reliability report confirms 99.95% availability across distributed "
        "inference clusters with deterministic fallback routing under 500ms."
    ),
    reference_context: str | None = (
        "Quarterly reliability report: 99.95% availability, deterministic fallback under 500ms, "
        "zero data loss across distributed inference nodes."
    ),
    expected_format: str | None = None,
) -> EvaluationSample:
    """Create a valid EvaluationSample instance."""
    return EvaluationSample(
        sample_id=sample_id,
        prompt=prompt,
        response=response,
        reference_context=reference_context,
        expected_format=expected_format,
    )


def make_eval_request(
    *,
    batch_id: str = "batch-001",
    schema_version: str = "v2",
    sample_count: int = 2,
    metrics: list[EvaluatorMetric] | None = None,
    stream: bool = False,
    pass_threshold: float = 0.7,
    max_concurrency: int = 8,
) -> StreamingEvalRequest:
    """Create a valid StreamingEvalRequest for tests."""
    samples = [
        make_sample(
            sample_id=f"sample-{idx:03d}",
            prompt=f"Evaluate groundedness and coherence for item {idx}.",
            response=(
                f"Item {idx} grounded response confirming streaming telemetry, "
                "deterministic scoring, and low-latency execution."
            ),
            reference_context=(
                f"Item {idx} reference confirming streaming telemetry, "
                "deterministic scoring, and low-latency execution."
            ),
        )
        for idx in range(1, sample_count + 1)
    ]
    selected_metrics = metrics if metrics is not None else list(EvaluatorMetric)
    return StreamingEvalRequest(
        schema_version=schema_version,
        batch_id=batch_id,
        samples=samples,
        metrics=selected_metrics,
        pass_threshold=pass_threshold,
        stream=stream,
        max_concurrency=max_concurrency,
    )


def make_eval_payload_dict(
    *,
    batch_id: str = "batch-001",
    schema_version: str = "v2",
    sample_count: int = 2,
    stream: bool = False,
) -> dict[str, Any]:
    """Return a JSON-serializable dict payload matching StreamingEvalRequest."""
    req = make_eval_request(
        batch_id=batch_id,
        schema_version=schema_version,
        sample_count=sample_count,
        stream=stream,
    )
    return req.model_dump(mode="json")


def make_pending_state_record(
    *,
    record_id: str = "r07f02-pending-001",
    tenant_id: str = TENANT_A,
    idempotency_key: str = "idem-pending-001",
) -> OpenNotionCoreF02StateRecord:
    """Create a valid PENDING state record with a genesis-anchored SHA-256 audit chain."""
    req = make_eval_request(batch_id="batch-pending", sample_count=1)
    req_dict = req.model_dump(mode="json")
    payload_sha = compute_payload_sha256(req_dict)
    checksum = compute_audit_checksum(
        GENESIS_AUDIT_CHECKSUM,
        tenant_id,
        record_id,
        StateStatus.PENDING,
        payload_sha,
        1,
    )
    bp = BackpressureMetrics(
        queue_capacity=256,
        peak_queue_depth=1,
        active_workers_peak=1,
        backpressure_events=0,
        throttled_chunks=0,
        zero_copy_slices_processed=1,
        total_bytes_inspected=128,
    )
    summary = BatchEvaluationSummary(
        batch_id=req.batch_id,
        rubric_version=req.rubric_version,
        total_samples=0,
        passed_samples=0,
        failed_samples=0,
        mean_composite_score=0.0,
        cache_hits=0,
        cache_misses=0,
        cache_hit_ratio=0.0,
        scores=[],
        backpressure=bp,
        evaluation_checksum=compute_payload_sha256(
            {"batch_id": req.batch_id, "rubric_version": req.rubric_version, "scores": []}
        ),
    )
    domain_event = DomainEventEnvelope(
        event_id="evt-pending-001",
        tenant_id=tenant_id,
        record_id=record_id,
        correlation_id="corr-pending-001",
        occurred_at="2026-01-01T00:00:00Z",
        payload={"batch_id": req.batch_id, "status": StateStatus.PENDING.value},
    )
    transition = StateTransitionRecord(
        from_status=None,
        to_status=StateStatus.PENDING,
        timestamp="2026-01-01T00:00:00Z",
        previous_audit_checksum=GENESIS_AUDIT_CHECKSUM,
        audit_checksum=checksum,
        reason="batch_accepted",
    )
    return OpenNotionCoreF02StateRecord(
        id=record_id,
        tenant_id=tenant_id,
        idempotency_key=idempotency_key,
        status=StateStatus.PENDING,
        payload_json={
            "request": req_dict,
            "summary": summary.model_dump(mode="json"),
            "domain_event": domain_event.model_dump(mode="json"),
        },
        payload_sha256=payload_sha,
        audit_checksum=checksum,
        previous_audit_checksum=GENESIS_AUDIT_CHECKSUM,
        version=1,
        degraded_fallback_used=False,
        correlation_id="corr-pending-001",
        transitions=[transition],
        created_at="2026-01-01T00:00:00Z",
        updated_at="2026-01-01T00:00:00Z",
    )


@pytest.fixture()
def rbac_policy() -> LocalRBACPolicy:
    """Provide a fresh multi-tenant RBAC policy."""
    return build_rbac_policy()


@pytest.fixture()
def sqlite_db_path(tmp_path: Path) -> Path:
    """Provide an isolated SQLite database path per test."""
    return tmp_path / "r07_f02_state.sqlite3"


@pytest.fixture()
def sqlite_store(sqlite_db_path: Path) -> Generator[SQLiteFallbackStateStore]:
    """Provide a fresh SQLiteFallbackStateStore and close it after the test."""
    store = SQLiteFallbackStateStore(db_path=str(sqlite_db_path))
    try:
        yield store
    finally:
        store.close()


@pytest.fixture()
def otel_buffer() -> BoundedOTelSpanBuffer:
    """Provide a BoundedOTelSpanBuffer with canonical capacity."""
    return BoundedOTelSpanBuffer(capacity=OTEL_BUFFER_CAPACITY)


@pytest.fixture()
def flag_evaluator() -> LocalFeatureFlagEvaluator:
    """Provide a LocalFeatureFlagEvaluator with default flags enabled."""
    return LocalFeatureFlagEvaluator()


@pytest.fixture()
def quality_evaluator() -> DeterministicQualityEvaluator:
    """Provide a DeterministicQualityEvaluator instance."""
    return DeterministicQualityEvaluator()


@pytest.fixture()
def eval_cache() -> DeterministicEvaluationCache:
    """Provide a DeterministicEvaluationCache instance."""
    return DeterministicEvaluationCache(max_entries=512)


@pytest.fixture()
def backpressure_controller() -> AdaptiveBackpressureController:
    """Provide an AdaptiveBackpressureController instance."""
    return AdaptiveBackpressureController(
        max_queue_size=64,
        high_watermark=0.8,
        low_watermark=0.4,
        min_workers=2,
        max_workers=8,
    )


@pytest.fixture()
def circuit_breaker() -> CircuitBreaker:
    """Provide a default CircuitBreaker instance."""
    return CircuitBreaker()


@pytest.fixture()
def adapter(
    sqlite_db_path: Path,
    circuit_breaker: CircuitBreaker,
) -> Generator[StreamingLLMQualityEvaluatorsAdapter]:
    """Provide a StreamingLLMQualityEvaluatorsAdapter backed by SQLite fallback."""
    inst = StreamingLLMQualityEvaluatorsAdapter(
        db_path=str(sqlite_db_path),
        circuit_breaker=circuit_breaker,
    )
    try:
        yield inst
    finally:
        inst.close()


@pytest.fixture()
def service(
    adapter: StreamingLLMQualityEvaluatorsAdapter,
    flag_evaluator: LocalFeatureFlagEvaluator,
    otel_buffer: BoundedOTelSpanBuffer,
    quality_evaluator: DeterministicQualityEvaluator,
    eval_cache: DeterministicEvaluationCache,
    backpressure_controller: AdaptiveBackpressureController,
) -> StreamingLLMQualityEvaluatorsService:
    """Provide a fully wired StreamingLLMQualityEvaluatorsService."""
    return StreamingLLMQualityEvaluatorsService(
        persistence=adapter,
        evaluator=quality_evaluator,
        cache=eval_cache,
        backpressure=backpressure_controller,
        otel_buffer=otel_buffer,
        flag_evaluator=flag_evaluator,
    )


@pytest.fixture()
def grpc_servicer(
    service: StreamingLLMQualityEvaluatorsService,
    rbac_policy: LocalRBACPolicy,
) -> BidirectionalEvaluatorServicer:
    """Provide a BidirectionalEvaluatorServicer wired to service and RBAC policy."""
    return BidirectionalEvaluatorServicer(
        service=service,
        rbac_policy=rbac_policy,
    )


@pytest.fixture()
def asgi_client(
    service: StreamingLLMQualityEvaluatorsService,
    rbac_policy: LocalRBACPolicy,
) -> Generator[TestClient]:
    """Provide a FastAPI TestClient mounted on the standalone ASGI app."""
    app = create_standalone_asgi_app(
        service=service,
        rbac_policy=rbac_policy,
    )
    with TestClient(app) as client:
        yield client
