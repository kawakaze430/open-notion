"""Security (RBAC, IDOR, SQLi), concurrency race tests, and SES-3 telemetry/flag tests for R07-F02."""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

import pytest

from pydantic import ValidationError

from core.streaming.auth import LocalRBACPolicy, Permission, extract_bearer_token
from core.streaming.streaming_llm_quality_evaluators_adapter import StreamingLLMQualityEvaluatorsAdapter
from core.streaming.streaming_llm_quality_evaluators_schema import (
    FLAGS_CONTRACT_ID,
    OTEL_BUFFER_CAPACITY,
    OTEL_CONTRACT_ID,
    AuthenticationRequiredError,
    FlagEvalRequestV1,
    FlagEvalResultV1,
    IdempotencyConflictError,
    OTelTelemetrySpanV1,
    StreamingEvalResponse,
    TenantAuthorizationError,
)
from core.streaming.streaming_llm_quality_evaluators_service import (
    BoundedOTelSpanBuffer,
    LocalFeatureFlagEvaluator,
    StreamingLLMQualityEvaluatorsService,
)
from core.streaming.tests.conftest import (
    TENANT_A,
    TENANT_B,
    TOKEN_INVALID,
    TOKEN_TENANT_A_RO,
    TOKEN_TENANT_A_RW,
    TOKEN_TENANT_B_RW,
    make_eval_request,
)


class TestSES1AuthRBACAndInjectionDefense:
    """[SES-1] Bearer auth, RBAC permission boundaries, cross-tenant IDOR, and SQLi safety."""

    def test_extract_bearer_token_and_missing_auth_401(self, rbac_policy: LocalRBACPolicy) -> None:
        assert extract_bearer_token({"Authorization": f"Bearer {TOKEN_TENANT_A_RW}"}) == TOKEN_TENANT_A_RW
        assert extract_bearer_token({"authorization": f"bearer {TOKEN_TENANT_A_RW}"}) == TOKEN_TENANT_A_RW
        assert extract_bearer_token({}) is None
        assert extract_bearer_token({"Authorization": "Basic dXNlcjpwYXNz"}) is None
        assert extract_bearer_token({"Authorization": "Bearer   "}) is None

        with pytest.raises(AuthenticationRequiredError) as missing_exc:
            rbac_policy.authenticate(None)
        assert missing_exc.value.http_status == 401

        with pytest.raises(AuthenticationRequiredError) as invalid_exc:
            rbac_policy.authenticate(TOKEN_INVALID)
        assert invalid_exc.value.http_status == 401

    def test_read_only_token_denied_write_403(self, rbac_policy: LocalRBACPolicy) -> None:
        principal = rbac_policy.authenticate(TOKEN_TENANT_A_RO)
        # Read allowed for own tenant
        rbac_policy.authorize(principal, Permission.EVAL_READ, TENANT_A)

        # Write denied with 403
        with pytest.raises(TenantAuthorizationError) as exc_info:
            rbac_policy.authorize(principal, Permission.EVAL_WRITE, TENANT_A)
        assert exc_info.value.http_status == 403

    def test_cross_tenant_idor_rejected_403(self, rbac_policy: LocalRBACPolicy) -> None:
        principal_a = rbac_policy.authenticate(TOKEN_TENANT_A_RW)
        with pytest.raises(TenantAuthorizationError) as exc_info_a:
            rbac_policy.authorize(principal_a, Permission.EVAL_READ, TENANT_B)
        assert exc_info_a.value.http_status == 403

        principal_b = rbac_policy.authenticate(TOKEN_TENANT_B_RW)
        with pytest.raises(TenantAuthorizationError) as exc_info_b:
            rbac_policy.authorize(principal_b, Permission.EVAL_READ, TENANT_A)
        assert exc_info_b.value.http_status == 403

    @pytest.mark.parametrize(
        "sqli_payload",
        [
            "'; DROP TABLE open_notion_core_f02_state_f02; --",
            "tenant-alpha' OR '1'='1",
            "1 UNION SELECT sql FROM sqlite_master --",
        ],
    )
    def test_sql_injection_payloads_safely_parameterized_or_rejected(
        self,
        service: StreamingLLMQualityEvaluatorsService,
        adapter: StreamingLLMQualityEvaluatorsAdapter,
        sqli_payload: str,
    ) -> None:
        seed = service.execute_batch_evaluation(
            tenant_id=TENANT_A,
            idempotency_key="idem-sqli-seed-001",
            request=make_eval_request(batch_id="batch-sqli-seed", sample_count=1),
        )

        # Injection attempt in sample prompt or idempotency key must either be rejected
        # or safely parameterized without corrupting/leaking existing rows.
        try:
            req = make_eval_request(batch_id="batch-sqli-probe", sample_count=1)
            mutated = req.model_copy(
                update={
                    "samples": [
                        req.samples[0].model_copy(update={"prompt": sqli_payload}),
                    ]
                }
            )
            service.execute_batch_evaluation(
                tenant_id=TENANT_A,
                idempotency_key=f"idem-sqli-{abs(hash(sqli_payload))}",
                request=mutated,
            )
        except (ValidationError, TenantAuthorizationError):
            pass

        # Lookup with SQLi record ID must not leak the seeded record
        assert adapter.fallback_store.get_by_id(TENANT_A, sqli_payload) is None
        # Seeded record must remain intact
        intact = adapter.fallback_store.get_by_id(TENANT_A, seed.id)
        assert intact is not None
        assert intact.id == seed.id


class TestConcurrencyAndIdempotencyRaces:
    """ThreadPoolExecutor(16) race tests for identical replays and conflicting payloads."""

    def test_32_concurrent_identical_requests_yield_1_created_and_31_replays(
        self,
        service: StreamingLLMQualityEvaluatorsService,
    ) -> None:
        shared_key = "idem-race-identical-32"
        request = make_eval_request(batch_id="batch-race-identical", sample_count=2)

        def _invoke() -> StreamingEvalResponse:
            return service.execute_batch_evaluation(
                tenant_id=TENANT_A,
                idempotency_key=shared_key,
                request=request,
            )

        results: list[StreamingEvalResponse] = []
        with ThreadPoolExecutor(max_workers=16) as pool:
            futures = [pool.submit(_invoke) for _ in range(32)]
            for fut in as_completed(futures):
                results.append(fut.result())

        assert len(results) == 32
        created = [r for r in results if r.idempotent_replay is False]
        replays = [r for r in results if r.idempotent_replay is True]
        assert len(created) == 1
        assert len(replays) == 31

        record_ids = {r.id for r in results}
        checksums = {r.audit_checksum for r in results}
        assert len(record_ids) == 1
        assert len(checksums) == 1

    def test_concurrent_conflicting_payloads_yield_deterministic_winner_and_409s(
        self,
        service: StreamingLLMQualityEvaluatorsService,
    ) -> None:
        shared_key = "idem-race-conflict-16"
        requests = [make_eval_request(batch_id=f"batch-race-c-{idx}", sample_count=idx + 1) for idx in range(16)]

        winners: list[StreamingEvalResponse] = []
        conflicts: list[IdempotencyConflictError] = []

        def _invoke(req_idx: int) -> tuple[str, Any]:
            try:
                resp = service.execute_batch_evaluation(
                    tenant_id=TENANT_A,
                    idempotency_key=shared_key,
                    request=requests[req_idx],
                )
                return ("ok", resp)
            except IdempotencyConflictError as exc:
                return ("conflict", exc)

        with ThreadPoolExecutor(max_workers=16) as pool:
            futures = [pool.submit(_invoke, idx) for idx in range(16)]
            for fut in as_completed(futures):
                status, value = fut.result()
                if status == "ok":
                    winners.append(value)
                else:
                    conflicts.append(value)

        assert len(winners) == 1
        assert len(conflicts) == 15
        assert all(err.http_status == 409 for err in conflicts)


class TestSES3TelemetryBufferAndFeatureFlags:
    """[SES-3] Bounded 1000-event OTel span buffer and local feature flag contract."""

    def test_bounded_otel_span_buffer_retains_1000_and_drops_250(self) -> None:
        assert OTEL_BUFFER_CAPACITY == 1000
        assert OTEL_CONTRACT_ID == "contracts.telemetry.otel.v1"

        buf = BoundedOTelSpanBuffer(capacity=OTEL_BUFFER_CAPACITY)
        base_ns = time.time_ns()
        for idx in range(1250):
            span = OTelTelemetrySpanV1(
                contract_id=OTEL_CONTRACT_ID,
                trace_id=f"{idx:032x}",
                span_id=f"{idx:016x}",
                name=f"r07.f02.eval.{idx}",
                start_time_unix_nano=base_ns + idx,
                end_time_unix_nano=base_ns + idx + 1_000_000,
                attributes={"tenant_id": TENANT_A, "seq": str(idx)},
            )
            buf.emit(span)

        retained = buf.snapshot()
        assert len(retained) == 1000
        assert buf.dropped_count == 250
        assert retained[-1].name == "r07.f02.eval.1249"
        assert retained[0].name == "r07.f02.eval.250"

    def test_local_feature_flag_evaluator_contract(
        self,
        flag_evaluator: LocalFeatureFlagEvaluator,
    ) -> None:
        assert FLAGS_CONTRACT_ID == "contracts.flags.eval.v1"

        flags = [
            "r07_f02_enable_streaming_sse",
            "r07_f02_enable_degraded_fallback",
            "r07_f02_enable_eval_cache",
            "r07_f02_enable_adaptive_backpressure",
        ]
        for flag_key in flags:
            req = FlagEvalRequestV1(
                contract_id=FLAGS_CONTRACT_ID,
                flag_key=flag_key,
                tenant_id=TENANT_A,
            )
            assert req.contract_id == FLAGS_CONTRACT_ID
            res: FlagEvalResultV1 = flag_evaluator.evaluate(flag_key, TENANT_A)
            assert res.contract_id == FLAGS_CONTRACT_ID
            assert res.flag_key == flag_key
            assert res.enabled is True

        flag_evaluator.set_override("r07_f02_enable_streaming_sse", False)
        override_res = flag_evaluator.evaluate("r07_f02_enable_streaming_sse", TENANT_A)
        assert override_res.enabled is False
        assert override_res.source == "local_override"

        flag_evaluator.clear_override("r07_f02_enable_streaming_sse")
        restored_res = flag_evaluator.evaluate("r07_f02_enable_streaming_sse", TENANT_A)
        assert restored_res.enabled is True
