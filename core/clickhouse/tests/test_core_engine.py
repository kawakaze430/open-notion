from __future__ import annotations

import json
import time
import asyncio
from decimal import Decimal

import pytest

from core.clickhouse.clickhouse_s3_cold_storage_tiering_adapter import (
    ClickHouseS3TieringAdapter,
    SQLiteFallbackStateStore,
)
from core.clickhouse.clickhouse_s3_cold_storage_tiering_schema import (
    DOMAIN_EVENT_TYPE,
    FLAGS_CONTRACT_ID,
    OTEL_CONTRACT_ID,
    ConfidenceBand,
    IdempotencyConflictError,
    InferenceMode,
    IntegrityVerificationError,
    InvalidStateTransitionError,
    PartitionTelemetryInput,
    ProviderUnavailableError,
    RecordNotFoundError,
    SourceSpanGrounding,
    StateStatus,
    StorageTier,
    TieringAnalysisRequest,
    TieringError,
    TieringPolicyConfig,
    compute_sha256_hex,
)
from core.clickhouse.clickhouse_s3_cold_storage_tiering_service import (
    GENESIS_AUDIT_CHECKSUM,
    BoundedOTelSpanBuffer,
    ClickHouseS3TieringService,
    HybridTieringScoringEngine,
    LocalFeatureFlagEvaluator,
)


class _StubR38Router:
    def __init__(self, scores: dict[str, float]) -> None:
        self._scores = scores

    def score_partitions(
        self,
        tenant_id: str,
        request: TieringAnalysisRequest,
        correlation_id: str,
    ) -> dict[str, float]:
        return dict(self._scores)


class _FailingR38Router:
    def score_partitions(
        self,
        tenant_id: str,
        request: TieringAnalysisRequest,
        correlation_id: str,
    ) -> dict[str, float]:
        raise RuntimeError("R38 upstream inference timeout")


def test_fr01_idempotency_create_replay_conflict_and_tenant_isolation(
    service: ClickHouseS3TieringService,
    sample_request: TieringAnalysisRequest,
) -> None:
    first = service.execute_tiering(
        tenant_id="tenant-alpha",
        idempotency_key="idem-001",
        request=sample_request,
        correlation_id="corr-001",
    )
    assert first.replayed is False
    assert first.tenant_id == "tenant-alpha"
    assert first.record_id.startswith("f04-")
    assert first.result.total_partitions_evaluated == len(sample_request.partitions)
    assert first.domain_event.type == DOMAIN_EVENT_TYPE

    replay = service.execute_tiering(
        tenant_id="tenant-alpha",
        idempotency_key="idem-001",
        request=sample_request,
        correlation_id="corr-002",
    )
    assert replay.replayed is True
    assert replay.record_id == first.record_id
    assert replay.audit_checksum == first.audit_checksum

    mutated = sample_request.model_copy(update={"request_batch_id": "batch-mutated"})
    with pytest.raises(IdempotencyConflictError) as exc_info:
        service.execute_tiering(
            tenant_id="tenant-alpha",
            idempotency_key="idem-001",
            request=mutated,
        )
    assert exc_info.value.http_status == 409
    assert exc_info.value.code == "OWN14_IDEMPOTENCY_CONFLICT"

    other_tenant = service.execute_tiering(
        tenant_id="tenant-beta",
        idempotency_key="idem-001",
        request=mutated,
    )
    assert other_tenant.replayed is False
    assert other_tenant.tenant_id == "tenant-beta"
    assert other_tenant.record_id != first.record_id


def test_hybrid_r38_scoring_calibration_grounding_sanitization_and_decimal_savings(
    sample_partitions: list[PartitionTelemetryInput],
    sample_request: TieringAnalysisRequest,
) -> None:
    engine = HybridTieringScoringEngine()
    router = _StubR38Router(
        {
            "202401": 0.96,
            "202506": 0.82,
            "202611": 0.40,
            "202612": 0.05,
        }
    )
    result, degraded = engine.evaluate_batch(
        tenant_id="tenant-alpha",
        request=sample_request,
        correlation_id="corr-hybrid",
        r38_router=router,
        use_r38=True,
        allow_deterministic_fallback=True,
        strict_grounding=True,
    )
    assert degraded is False
    assert result.inference_mode == InferenceMode.HYBRID_R38
    assert result.schema_compliance_pct == 100.0
    assert result.cold_s3_candidates == 2
    assert isinstance(result.total_estimated_monthly_savings_usd, Decimal)
    assert result.total_estimated_monthly_savings_usd > Decimal("0.0000")

    decisions_by_id = {d.partition_id: d for d in result.decisions}
    assert decisions_by_id["202401"].recommended_tier == StorageTier.ARCHIVE_GLACIER
    assert decisions_by_id["202506"].recommended_tier == StorageTier.COLD_S3
    assert decisions_by_id["202611"].recommended_tier == StorageTier.WARM
    assert decisions_by_id["202612"].recommended_tier == StorageTier.HOT

    # Verify Platt calibration bands
    high_conf, high_band = engine.calibrate_confidence(0.95, True, True)
    med_conf, med_band = engine.calibrate_confidence(0.70, False, True)
    low_conf, low_band = engine.calibrate_confidence(0.50, False, False)
    assert high_band == ConfidenceBand.HIGH and high_conf >= 0.80
    assert med_band == ConfidenceBand.MEDIUM and 0.55 <= med_conf < 0.80
    assert low_band == ConfidenceBand.LOW and low_conf < 0.55

    # Verify source-span SHA-256 grounding and tamper rejection
    first_partition = sample_partitions[0]
    first_spans = decisions_by_id["202401"].source_spans
    assert len(first_spans) == 3
    for span in first_spans:
        assert engine.verify_source_span(span, first_partition) is True

    tampered_span = SourceSpanGrounding(
        span_id=first_spans[0].span_id,
        partition_id=first_spans[0].partition_id,
        field_path=first_spans[0].field_path,
        excerpt="999999",
        start_offset=0,
        end_offset=6,
        content_sha256=compute_sha256_hex("999999"),
    )
    assert engine.verify_source_span(tampered_span, first_partition) is False

    bad_field_span = first_spans[0].model_copy(update={"field_path": "unknown_field"})
    assert engine.verify_source_span(bad_field_span, first_partition) is False

    # SQL identifier sanitization against injection payloads
    malicious_partition = PartitionTelemetryInput(
        partition_id="202501'; DROP TABLE users;--",
        database="analytics; DELETE FROM events--",
        table="events_local UNION SELECT *",
        size_bytes=20 * 1024**3,
        row_count=1_000_000,
        age_days=180.0,
        queries_last_30d=0,
    )
    ttl_sql = engine.build_clickhouse_ttl_sql(
        malicious_partition,
        StorageTier.COLD_S3,
        TieringPolicyConfig(),
    )
    assert ";" not in ttl_sql.rstrip(";")
    assert "--" not in ttl_sql
    assert " " not in ttl_sql.split("ALTER TABLE ")[1].split(" MOVE PARTITION")[0]

    with pytest.raises(TieringError) as ident_err:
        engine.sanitize_identifier(";;;   ", "database")
    assert ident_err.value.code == "OWN14_INVALID_IDENTIFIER"

    # Decimal savings precision check (no negative savings when target >= current)
    policy = TieringPolicyConfig()
    hot_savings = engine.estimate_monthly_savings_usd(
        sample_partitions[3],
        StorageTier.HOT,
        policy,
    )
    assert hot_savings == Decimal("0.0000")
    cold_savings = engine.estimate_monthly_savings_usd(
        sample_partitions[1],
        StorageTier.COLD_S3,
        policy,
    )
    expected_cold = ((Decimal("0.1200") - Decimal("0.0230")) * Decimal("20")).quantize(Decimal("0.0001"))
    assert cold_savings == expected_cold


def test_fr03_audit_checksum_chain_and_tamper_detection(
    service: ClickHouseS3TieringService,
    fallback_store: SQLiteFallbackStateStore,
    sample_request: TieringAnalysisRequest,
) -> None:
    response = service.execute_tiering(
        tenant_id="tenant-alpha",
        idempotency_key="idem-audit-001",
        request=sample_request,
    )
    record = service.get_record("tenant-alpha", response.record_id)
    assert record.version == 3
    assert len(record.transitions) == 3
    assert record.transitions[0].from_status is None
    assert record.transitions[0].to_status == StateStatus.PENDING
    assert record.transitions[0].previous_audit_checksum == GENESIS_AUDIT_CHECKSUM
    assert record.transitions[1].from_status == StateStatus.PENDING
    assert record.transitions[1].to_status == StateStatus.EVALUATING
    assert record.transitions[1].previous_audit_checksum == record.transitions[0].audit_checksum
    assert record.transitions[2].from_status == StateStatus.EVALUATING
    assert record.transitions[2].to_status in (
        StateStatus.COMPLETED,
        StateStatus.DEGRADED_COMPLETED,
    )
    assert record.audit_checksum == record.transitions[2].audit_checksum
    assert service.verify_record_integrity(record) is True

    # Invalid state transition check
    with pytest.raises(InvalidStateTransitionError):
        service._validate_transition(
            StateStatus.COMPLETED,
            StateStatus.PENDING,
            "corr-invalid-transition",
        )

    # Tampered checksum fails verification
    tampered_checksum_rec = record.model_copy(update={"audit_checksum": "f" * 64})
    assert service.verify_record_integrity(tampered_checksum_rec) is False

    # Tampered payload persisted in SQLite triggers IntegrityVerificationError on get_record
    tampered_payload = dict(record.payload_json)
    tampered_req = dict(tampered_payload["request"])
    tampered_req["request_batch_id"] = "tampered-batch-id"
    tampered_payload["request"] = tampered_req
    tampered_record = record.model_copy(update={"payload_json": tampered_payload})
    fallback_store.upsert_record(tampered_record)

    with pytest.raises(IntegrityVerificationError):
        service.get_record("tenant-alpha", record.id)

    with pytest.raises(RecordNotFoundError):
        service.get_record("tenant-alpha", "f04-nonexistent")


def test_ses3_otel_span_buffer_cap_and_local_feature_flags() -> None:
    buffer = BoundedOTelSpanBuffer(maxlen=1000)
    for idx in range(1250):
        buffer.emit(
            name=f"span-{idx}",
            tenant_id="tenant-alpha",
            correlation_id=f"corr-{idx}",
            status="OK",
            duration_ms=1.25,
            attributes={"idx": idx},
        )
    assert buffer.count() == 1000
    snap = buffer.snapshot()
    assert len(snap) == 1000
    assert snap[0].name == "span-250"
    assert snap[-1].name == "span-1249"
    assert snap[0].contract_id == OTEL_CONTRACT_ID

    buffer.clear()
    assert buffer.count() == 0

    flags = LocalFeatureFlagEvaluator()
    for key in (
        "r07_f04_hybrid_r38_routing",
        "r07_f04_deterministic_fallback",
        "r07_f04_webhook_callbacks",
        "r07_f04_strict_source_grounding",
    ):
        eval_res = flags.evaluate(key, "tenant-alpha")
        assert eval_res.contract_id == FLAGS_CONTRACT_ID
        assert eval_res.enabled is True
        assert eval_res.reason == "static_local_default"

    unknown_res = flags.evaluate("unknown_flag_key", "tenant-alpha")
    assert unknown_res.enabled is False
    assert unknown_res.reason == "unregistered_flag"

    flags.set_override("r07_f04_hybrid_r38_routing", False, variant="canary_off")
    overridden = flags.evaluate("r07_f04_hybrid_r38_routing", "tenant-alpha")
    assert overridden.enabled is False
    assert overridden.variant == "canary_off"
    assert overridden.reason == "local_override"

    flags.clear_override("r07_f04_hybrid_r38_routing")
    restored = flags.evaluate("r07_f04_hybrid_r38_routing", "tenant-alpha")
    assert restored.enabled is True


def test_r38_router_failure_graceful_fallback_and_strict_mode(
    adapter: ClickHouseS3TieringAdapter,
    sample_request: TieringAnalysisRequest,
) -> None:
    svc = ClickHouseS3TieringService(
        persistence=adapter,
        r38_router=_FailingR38Router(),
    )
    started = time.perf_counter()
    resp = svc.execute_tiering(
        tenant_id="tenant-alpha",
        idempotency_key="idem-r38-fallback",
        request=sample_request,
    )
    elapsed_ms = (time.perf_counter() - started) * 1000.0
    assert resp.degraded_fallback_used is True
    assert resp.status == StateStatus.DEGRADED_COMPLETED
    assert resp.result.inference_mode == InferenceMode.DETERMINISTIC_HEURISTIC
    assert elapsed_ms < 35.0

    # When deterministic fallback flag is disabled, R38 failure raises ProviderUnavailableError
    svc.flag_evaluator.set_override("r07_f04_deterministic_fallback", False)
    with pytest.raises(ProviderUnavailableError) as err:
        svc.execute_tiering(
            tenant_id="tenant-alpha",
            idempotency_key="idem-r38-strict-fail",
            request=sample_request,
        )
    assert err.value.http_status == 503
    assert err.value.code == "OWN14_PROVIDER_UNAVAILABLE"


def test_stream_tiering_and_astream_tiering_sse_frames(
    service: ClickHouseS3TieringService,
    sample_request: TieringAnalysisRequest,
) -> None:
    sync_frames = list(
        service.stream_tiering(
            tenant_id="tenant-alpha",
            idempotency_key="idem-stream-sync",
            request=sample_request,
        )
    )
    assert len(sync_frames) == 4
    assert sync_frames[0].startswith("event: started\n")
    assert sync_frames[1].startswith("event: scored\n")
    assert sync_frames[2].startswith("event: persisted\n")
    assert sync_frames[3].startswith("event: completed\n")
    completed_data_line = sync_frames[3].split("data: ", 1)[1].strip()
    completed_payload = json.loads(completed_data_line)
    assert completed_payload["domain_event"]["type"] == DOMAIN_EVENT_TYPE

    async def _collect_async() -> list[str]:
        collected: list[str] = []
        async for frame in service.astream_tiering(
            tenant_id="tenant-alpha",
            idempotency_key="idem-stream-async",
            request=sample_request,
        ):
            collected.append(frame)
        return collected

    async_frames = asyncio.run(_collect_async())
    assert len(async_frames) == 4
    assert DOMAIN_EVENT_TYPE in async_frames[-1]
