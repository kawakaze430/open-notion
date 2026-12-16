"""Core pipeline tests for R07-F02: FR01 idempotency, FR02 schema/SSE, FR03 audit chain, cache, and flags."""

from __future__ import annotations

import copy
import asyncio
from pathlib import Path
from typing import Any

import pytest

from pydantic import ValidationError

from core.streaming.streaming_llm_quality_evaluators_adapter import (
    PoolDegradedError,
    StreamingLLMQualityEvaluatorsAdapter,
)
from core.streaming.streaming_llm_quality_evaluators_schema import (
    DOMAIN_EVENT_TYPE,
    GENESIS_AUDIT_CHECKSUM,
    BackpressureMetrics,
    BackpressureOverloadError,
    BatchEvaluationSummary,
    ChecksumVerificationError,
    DomainEventEnvelope,
    EvaluationSample,
    EvaluatorError,
    EvaluatorMetric,
    IdempotencyConflictError,
    InvalidStateTransitionError,
    OpenNotionCoreF02StateRecord,
    ProviderUnavailableError,
    SampleEvaluationScore,
    SSEProgressEvent,
    StateStatus,
    StreamingEvalRequest,
    StreamingEvalResponse,
)
from core.streaming.streaming_llm_quality_evaluators_service import (
    AdaptiveBackpressureController,
    DeterministicEvaluationCache,
    DeterministicQualityEvaluator,
    LocalFeatureFlagEvaluator,
    StreamingLLMQualityEvaluatorsService,
    ZeroCopyChunkView,
    canonical_json,
    compute_audit_checksum,
    compute_payload_sha256,
    verify_audit_chain,
)
from core.streaming.tests.conftest import TENANT_A, TENANT_B, make_eval_request, make_pending_state_record, make_sample


class _AlwaysFailingPool:
    """PostHogPoolBackend test double that always raises PoolDegradedError."""

    def save_record(self, record: OpenNotionCoreF02StateRecord) -> OpenNotionCoreF02StateRecord:
        raise PoolDegradedError("Simulated primary save failure", status_code=503)

    def get_by_idempotency_key(
        self,
        tenant_id: str,
        idempotency_key: str,
    ) -> OpenNotionCoreF02StateRecord | None:
        raise PoolDegradedError("Simulated primary lookup failure", status_code=503)

    def get_by_id(self, tenant_id: str, record_id: str) -> OpenNotionCoreF02StateRecord | None:
        raise PoolDegradedError("Simulated primary get failure", status_code=503)

    def list_by_tenant(
        self,
        tenant_id: str,
        limit: int = 50,
        offset: int = 0,
    ) -> list[OpenNotionCoreF02StateRecord]:
        raise PoolDegradedError("Simulated primary list failure", status_code=503)

    def publish_domain_event(self, event: DomainEventEnvelope) -> None:
        raise PoolDegradedError("Simulated primary publish failure", status_code=503)

    def healthz(self) -> bool:
        return False


class TestFR01IdempotencyAndTenantIsolation:
    """FR01: Deterministic idempotent replay, conflict detection, and cross-tenant isolation."""

    def test_identical_key_and_payload_replays_deterministically(
        self,
        service: StreamingLLMQualityEvaluatorsService,
    ) -> None:
        request = make_eval_request(batch_id="batch-fr01-001", sample_count=3)
        idem_key = "idem-fr01-deterministic-001"

        first: StreamingEvalResponse = service.execute_batch_evaluation(
            tenant_id=TENANT_A,
            idempotency_key=idem_key,
            request=request,
        )
        second: StreamingEvalResponse = service.execute_batch_evaluation(
            tenant_id=TENANT_A,
            idempotency_key=idem_key,
            request=request,
        )

        assert first.idempotent_replay is False
        assert second.idempotent_replay is True
        assert second.id == first.id
        assert second.audit_checksum == first.audit_checksum
        assert second.summary == first.summary
        assert isinstance(first.summary, BatchEvaluationSummary)
        assert first.summary.total_samples == 3

    def test_mismatched_payload_same_key_raises_409_conflict(
        self,
        service: StreamingLLMQualityEvaluatorsService,
    ) -> None:
        idem_key = "idem-fr01-conflict-002"
        req_one = make_eval_request(batch_id="batch-fr01-c1", sample_count=2)
        req_two = make_eval_request(batch_id="batch-fr01-c2", sample_count=3)

        service.execute_batch_evaluation(
            tenant_id=TENANT_A,
            idempotency_key=idem_key,
            request=req_one,
        )

        with pytest.raises(IdempotencyConflictError) as exc_info:
            service.execute_batch_evaluation(
                tenant_id=TENANT_A,
                idempotency_key=idem_key,
                request=req_two,
            )

        assert exc_info.value.http_status == 409

    def test_cross_tenant_isolation_with_same_idempotency_key(
        self,
        service: StreamingLLMQualityEvaluatorsService,
    ) -> None:
        shared_key = "idem-fr01-shared-cross-tenant"
        req_a = make_eval_request(batch_id="batch-cross-a", sample_count=2)
        req_b = make_eval_request(batch_id="batch-cross-b", sample_count=2)

        resp_a = service.execute_batch_evaluation(
            tenant_id=TENANT_A,
            idempotency_key=shared_key,
            request=req_a,
        )
        resp_b = service.execute_batch_evaluation(
            tenant_id=TENANT_B,
            idempotency_key=shared_key,
            request=req_b,
        )

        assert resp_a.idempotent_replay is False
        assert resp_b.idempotent_replay is False
        assert resp_a.id != resp_b.id
        assert resp_a.tenant_id == TENANT_A
        assert resp_b.tenant_id == TENANT_B


class TestFR02SchemaValidationAndStreaming:
    """FR02: Versioned schema validation, strict extra=forbid, and sync/async SSE emission."""

    @pytest.mark.parametrize("valid_version", ["v2", "2.0", "2.0.0"])
    def test_valid_schema_versions_accepted(self, valid_version: str) -> None:
        req = make_eval_request(schema_version=valid_version)
        assert req.schema_version == valid_version

    @pytest.mark.parametrize("invalid_version", ["v1", "v3", "", "1.0.0", "3.0"])
    def test_invalid_schema_versions_rejected(self, invalid_version: str) -> None:
        with pytest.raises(ValidationError):
            make_eval_request(schema_version=invalid_version)

    @pytest.mark.parametrize("bad_sample_id", ["", "   ", "../escape", "bad id with spaces", "id;DROP TABLE"])
    def test_invalid_sample_id_rejected(self, bad_sample_id: str) -> None:
        with pytest.raises(ValidationError):
            EvaluationSample(
                sample_id=bad_sample_id,
                prompt="Valid prompt text",
                response="Valid response text",
            )

    def test_extra_forbid_rejects_unknown_fields(self) -> None:
        payload: dict[str, Any] = make_eval_request().model_dump(mode="json")
        payload["unexpected_top_level_field"] = "forbidden"
        with pytest.raises(ValidationError):
            StreamingEvalRequest.model_validate(payload)

        nested_payload: dict[str, Any] = make_eval_request().model_dump(mode="json")
        nested_payload["samples"][0]["unexpected_nested"] = 123
        with pytest.raises(ValidationError):
            StreamingEvalRequest.model_validate(nested_payload)

    def test_sync_sse_streaming_emits_progress_and_domain_event(
        self,
        service: StreamingLLMQualityEvaluatorsService,
    ) -> None:
        request = make_eval_request(batch_id="batch-fr02-sse", sample_count=3, stream=True)
        events = list(
            service.stream_batch_evaluation(
                tenant_id=TENANT_A,
                idempotency_key="idem-fr02-sync-sse-001",
                request=request,
            )
        )

        assert all(isinstance(ev, SSEProgressEvent) for ev in events)
        sample_events = [ev for ev in events if ev.event == "sample_evaluated"]
        domain_events = [ev for ev in events if ev.event == "domain_event"]
        completed_events = [ev for ev in events if ev.event == "completed"]

        assert len(sample_events) == 3
        assert len(domain_events) == 1
        assert domain_events[0].data["event_type"] == DOMAIN_EVENT_TYPE
        assert domain_events[0].data["event_type"] == "com.strataiq.r07.streaming_llm_quality_evaluators.v1"
        assert len(completed_events) == 1

    def test_async_sse_streaming_emits_domain_event(
        self,
        service: StreamingLLMQualityEvaluatorsService,
    ) -> None:
        request = make_eval_request(batch_id="batch-fr02-async", sample_count=2, stream=True)

        async def _collect() -> list[SSEProgressEvent]:
            collected: list[SSEProgressEvent] = []
            async for item in service.astream_batch_evaluation(
                tenant_id=TENANT_A,
                idempotency_key="idem-fr02-async-sse-001",
                request=request,
            ):
                collected.append(item)
            return collected

        events = asyncio.run(_collect())
        domain_events = [ev for ev in events if ev.event == "domain_event"]
        assert len(domain_events) == 1
        assert domain_events[0].data["event_type"] == DOMAIN_EVENT_TYPE

    def test_stream_record_events_replays_persisted_events(
        self,
        service: StreamingLLMQualityEvaluatorsService,
    ) -> None:
        request = make_eval_request(batch_id="batch-fr02-replay", sample_count=2)
        response = service.execute_batch_evaluation(
            tenant_id=TENANT_A,
            idempotency_key="idem-fr02-stream-record-001",
            request=request,
        )

        replayed = list(
            service.stream_record_events(
                tenant_id=TENANT_A,
                record_id=response.id,
            )
        )
        assert len(replayed) >= 1
        assert any(ev.event == "domain_event" and ev.data["event_type"] == DOMAIN_EVENT_TYPE for ev in replayed)
        assert DOMAIN_EVENT_TYPE in "".join(ev.format_sse() for ev in replayed)


class TestFR03AuditChainAndStateTransitions:
    """FR03: SHA-256 audit checksum chaining, tamper detection, and state machine guards."""

    def test_canonical_json_and_checksum_chaining(self) -> None:
        left = canonical_json({"b": 2, "a": 1})
        right = canonical_json({"a": 1, "b": 2})
        assert left == right

        sha = compute_payload_sha256({"a": 1, "b": 2})
        assert len(sha) == 64

        first_link = compute_audit_checksum(
            GENESIS_AUDIT_CHECKSUM,
            TENANT_A,
            "rec-chain-001",
            StateStatus.PENDING,
            sha,
            1,
        )
        second_link = compute_audit_checksum(
            first_link,
            TENANT_A,
            "rec-chain-001",
            StateStatus.VALIDATED,
            sha,
            2,
        )
        assert len(first_link) == 64
        assert len(second_link) == 64
        assert first_link != second_link

    def test_verify_audit_chain_valid_and_detects_tampering(
        self,
        service: StreamingLLMQualityEvaluatorsService,
        adapter: StreamingLLMQualityEvaluatorsAdapter,
    ) -> None:
        request = make_eval_request(batch_id="batch-fr03-audit", sample_count=2)
        response = service.execute_batch_evaluation(
            tenant_id=TENANT_A,
            idempotency_key="idem-fr03-audit-001",
            request=request,
        )
        record = adapter.fallback_store.get_by_id(TENANT_A, response.id)
        assert record is not None

        verify_audit_chain(record)

        tampered_checksum_record = record.model_copy(
            update={"audit_checksum": "f" * 64},
        )
        with pytest.raises(ChecksumVerificationError) as checksum_exc:
            verify_audit_chain(tampered_checksum_record)
        assert checksum_exc.value.http_status == 409

        tampered_payload = copy.deepcopy(record.payload_json)
        tampered_payload["request"]["samples"][0]["response"] = "TAMPERED RESPONSE PAYLOAD"
        tampered_payload_record = record.model_copy(
            update={"payload_json": tampered_payload},
        )
        with pytest.raises(ChecksumVerificationError) as payload_exc:
            verify_audit_chain(tampered_payload_record)
        assert payload_exc.value.http_status == 409

    def test_verify_audit_chain_detects_tampered_summary_scores(
        self,
        service: StreamingLLMQualityEvaluatorsService,
        adapter: StreamingLLMQualityEvaluatorsAdapter,
    ) -> None:
        request = make_eval_request(batch_id="batch-fr03-summary-tamper", sample_count=2)
        response = service.execute_batch_evaluation(
            tenant_id=TENANT_A,
            idempotency_key="idem-fr03-summary-tamper-001",
            request=request,
        )
        record = adapter.fallback_store.get_by_id(TENANT_A, response.id)
        assert record is not None

        tampered_payload = copy.deepcopy(record.payload_json)
        tampered_payload["summary"]["scores"][0]["composite_score"] = 0.012345
        tampered_record = record.model_copy(update={"payload_json": tampered_payload})

        with pytest.raises(ChecksumVerificationError) as summary_exc:
            verify_audit_chain(tampered_record)
        assert summary_exc.value.http_status == 409

    def test_transition_record_enforces_allowed_state_transitions(
        self,
        service: StreamingLLMQualityEvaluatorsService,
        adapter: StreamingLLMQualityEvaluatorsAdapter,
    ) -> None:
        pending_record = make_pending_state_record(
            record_id="r07f02-trans-001",
            tenant_id=TENANT_A,
            idempotency_key="idem-fr03-trans-001",
        )
        adapter.fallback_store.save_record(pending_record)

        # Valid edge: PENDING -> VALIDATED
        validated = service.transition_record(
            tenant_id=TENANT_A,
            record_id=pending_record.id,
            target_status=StateStatus.VALIDATED,
            reason="Schema validated",
        )
        assert validated.status == StateStatus.VALIDATED
        assert validated.version == 2
        assert validated.audit_checksum != pending_record.audit_checksum

        # Valid edge: VALIDATED -> EVALUATING -> COMPLETED
        evaluating = service.transition_record(
            tenant_id=TENANT_A,
            record_id=pending_record.id,
            target_status=StateStatus.EVALUATING,
            reason="Evaluation started",
        )
        assert evaluating.status == StateStatus.EVALUATING

        completed = service.transition_record(
            tenant_id=TENANT_A,
            record_id=pending_record.id,
            target_status=StateStatus.COMPLETED,
            reason="Evaluation completed",
        )
        assert completed.status == StateStatus.COMPLETED
        persisted = adapter.fallback_store.get_by_id(TENANT_A, pending_record.id)
        assert persisted is not None
        verify_audit_chain(persisted)

        # Invalid edge from terminal COMPLETED -> PENDING
        with pytest.raises(InvalidStateTransitionError) as exc_info:
            service.transition_record(
                tenant_id=TENANT_A,
                record_id=pending_record.id,
                target_status=StateStatus.PENDING,
                reason="Illegal rollback from terminal COMPLETED state",
            )
        assert exc_info.value.http_status == 409


class TestZeroCopyEvaluatorCacheBackpressureAndFlags:
    """Zero-copy slicing, deterministic rubric scoring, LRU cache, backpressure, and SES-3 flags."""

    def test_zero_copy_chunk_view_slices_memoryview_without_copy(self) -> None:
        raw_buffer = bytearray(b"chunk-alpha|chunk-beta|chunk-gamma|chunk-delta")
        full_view = ZeroCopyChunkView(raw_buffer)
        sub_view = full_view.subslice(offset=0, length=11)

        assert isinstance(full_view.view, memoryview)
        assert isinstance(sub_view.view, memoryview)
        assert sub_view.view.obj is raw_buffer
        assert sub_view.slice_bytes_len() == 11
        assert len(sub_view.sha256_hex()) == 64

        # Mutating underlying bytearray reflects immediately in the zero-copy subslice
        raw_buffer[0] = ord("X")
        assert bytes(sub_view.view[:5]) == b"Xhunk"

    def test_deterministic_quality_evaluator_rubric_scoring(
        self,
        quality_evaluator: DeterministicQualityEvaluator,
    ) -> None:
        strong_sample = make_sample(sample_id="strong-1")
        weak_sample = make_sample(
            sample_id="weak-1",
            prompt="Explain TCP congestion control in detail.",
            response="Banana purple telescope.",
            reference_context="TCP uses slow start, congestion avoidance, fast retransmit, and fast recovery.",
        )

        metrics = list(EvaluatorMetric)
        score_strong_a: SampleEvaluationScore = quality_evaluator.evaluate_sample(strong_sample, metrics, 0.7)
        score_strong_b: SampleEvaluationScore = quality_evaluator.evaluate_sample(strong_sample, metrics, 0.7)
        score_weak: SampleEvaluationScore = quality_evaluator.evaluate_sample(weak_sample, metrics, 0.7)

        assert score_strong_a == score_strong_b
        assert 0.0 <= score_strong_a.composite_score <= 1.0
        assert 0.0 <= score_weak.composite_score <= 1.0
        assert score_strong_a.composite_score > score_weak.composite_score

    def test_deterministic_evaluation_cache_lru_and_hit_rate(
        self,
        quality_evaluator: DeterministicQualityEvaluator,
    ) -> None:
        small_cache = DeterministicEvaluationCache(max_entries=2)
        metrics = list(EvaluatorMetric)
        s1 = make_sample(sample_id="lru-1", response="First unique answer.")
        s2 = make_sample(sample_id="lru-2", response="Second unique answer.")
        s3 = make_sample(sample_id="lru-3", response="Third unique answer.")

        sc1 = quality_evaluator.evaluate_sample(s1, metrics, 0.7)
        sc2 = quality_evaluator.evaluate_sample(s2, metrics, 0.7)
        sc3 = quality_evaluator.evaluate_sample(s3, metrics, 0.7)

        k1 = small_cache.make_key(TENANT_A, "1.0.0", metrics, 0.7, sc1.content_sha256)
        k2 = small_cache.make_key(TENANT_A, "1.0.0", metrics, 0.7, sc2.content_sha256)
        k3 = small_cache.make_key(TENANT_A, "1.0.0", metrics, 0.7, sc3.content_sha256)

        small_cache.put(k1, sc1)
        small_cache.put(k2, sc2)
        assert small_cache.get(k1) is not None  # Refresh k1 so k2 is LRU
        small_cache.put(k3, sc3)  # Evicts k2
        assert small_cache.size == 2
        assert small_cache.evictions == 1
        assert small_cache.get(k2) is None

        # Determinism & >= 99.5% cache-hit ratio over 250 identical inputs
        bench_cache = DeterministicEvaluationCache(max_entries=64)
        sample = make_sample(sample_id="det-001")
        baseline = quality_evaluator.evaluate_sample(sample, metrics, 0.7)
        key = bench_cache.make_key(TENANT_A, "1.0.0", metrics, 0.7, baseline.content_sha256)

        scores: list[SampleEvaluationScore] = []
        for _ in range(250):
            cached = bench_cache.get(key)
            if cached is None:
                computed = quality_evaluator.evaluate_sample(sample, metrics, 0.7)
                bench_cache.put(key, computed)
                scores.append(computed)
            else:
                scores.append(cached)

        assert len({s.composite_score for s in scores}) == 1
        assert bench_cache.hit_ratio >= 0.995

    def test_adaptive_backpressure_controller_watermarks_and_scaling(self) -> None:
        controller = AdaptiveBackpressureController(
            max_queue_size=4,
            high_watermark=0.75,
            low_watermark=0.25,
            min_workers=2,
            max_workers=8,
        )

        # Acquire up to high watermark (3/4 = 0.75)
        for _ in range(3):
            controller.acquire_slot(reject_on_full=True)
        assert controller.current_depth == 3
        assert controller.backpressure_active is True
        assert controller.current_worker_limit < 8

        # Fill final slot (4/4), then overflow -> BackpressureOverloadError (429)
        controller.acquire_slot(reject_on_full=True)
        with pytest.raises(BackpressureOverloadError) as exc_info:
            controller.acquire_slot(reject_on_full=True)
        assert exc_info.value.http_status == 429

        # Release below low watermark and verify recovery
        while controller.current_depth > 0:
            controller.release_slot(bytes_inspected=64, slices_processed=1)
        metrics: BackpressureMetrics = controller.snapshot_metrics()
        assert controller.backpressure_active is False
        assert metrics.peak_queue_depth == 4
        assert metrics.backpressure_events >= 1

    def test_feature_flag_sse_disabled_raises_own14_error(
        self,
        service: StreamingLLMQualityEvaluatorsService,
        flag_evaluator: LocalFeatureFlagEvaluator,
    ) -> None:
        flag_evaluator.set_override("r07_f02_enable_streaming_sse", False)
        request = make_eval_request(batch_id="batch-flag-sse", stream=True)

        with pytest.raises(EvaluatorError) as exc_info:
            list(
                service.stream_batch_evaluation(
                    tenant_id=TENANT_A,
                    idempotency_key="idem-flag-sse-off",
                    request=request,
                )
            )

        assert exc_info.value.code == "OWN14_SSE_DISABLED"
        assert exc_info.value.http_status == 403

    def test_feature_flag_degraded_fallback_disabled_raises_provider_unavailable(
        self,
        sqlite_db_path: Path,
        flag_evaluator: LocalFeatureFlagEvaluator,
    ) -> None:
        flag_evaluator.set_override("r07_f02_enable_degraded_fallback", False)
        degraded_adapter = StreamingLLMQualityEvaluatorsAdapter(
            db_path=str(sqlite_db_path),
            primary_backend=_AlwaysFailingPool(),
            enable_fallback=True,
            max_retries=0,
        )
        try:
            svc = StreamingLLMQualityEvaluatorsService(
                persistence=degraded_adapter,
                flag_evaluator=flag_evaluator,
            )
            request = make_eval_request(batch_id="batch-flag-no-fallback")
            with pytest.raises(ProviderUnavailableError) as exc_info:
                svc.execute_batch_evaluation(
                    tenant_id=TENANT_A,
                    idempotency_key="idem-flag-fallback-off",
                    request=request,
                )
            assert exc_info.value.code == "OWN14_PROVIDER_UNAVAILABLE"
            assert exc_info.value.http_status == 503
        finally:
            degraded_adapter.close()

    def test_feature_flag_eval_cache_toggle(
        self,
        service: StreamingLLMQualityEvaluatorsService,
        flag_evaluator: LocalFeatureFlagEvaluator,
        eval_cache: DeterministicEvaluationCache,
    ) -> None:
        flag_evaluator.set_override("r07_f02_enable_eval_cache", False)
        req1 = make_eval_request(batch_id="batch-cache-off", sample_count=1)
        service.execute_batch_evaluation(tenant_id=TENANT_A, idempotency_key="idem-cache-off-1", request=req1)
        service.execute_batch_evaluation(tenant_id=TENANT_A, idempotency_key="idem-cache-off-2", request=req1)
        assert eval_cache.hits == 0

        flag_evaluator.set_override("r07_f02_enable_eval_cache", True)
        service.execute_batch_evaluation(tenant_id=TENANT_A, idempotency_key="idem-cache-on-1", request=req1)
        service.execute_batch_evaluation(tenant_id=TENANT_A, idempotency_key="idem-cache-on-2", request=req1)
        assert eval_cache.hits >= 1

    def test_feature_flag_adaptive_backpressure_toggle(
        self,
        service: StreamingLLMQualityEvaluatorsService,
        flag_evaluator: LocalFeatureFlagEvaluator,
    ) -> None:
        flag_evaluator.set_override("r07_f02_enable_adaptive_backpressure", False)
        resp_off = service.execute_batch_evaluation(
            tenant_id=TENANT_A,
            idempotency_key="idem-bp-off-1",
            request=make_eval_request(batch_id="batch-bp-off", sample_count=2),
        )
        assert resp_off.status in {StateStatus.COMPLETED, StateStatus.DEGRADED_COMPLETED}

        flag_evaluator.set_override("r07_f02_enable_adaptive_backpressure", True)
        resp_on = service.execute_batch_evaluation(
            tenant_id=TENANT_A,
            idempotency_key="idem-bp-on-1",
            request=make_eval_request(batch_id="batch-bp-on", sample_count=2),
        )
        assert resp_on.status in {StateStatus.COMPLETED, StateStatus.DEGRADED_COMPLETED}
