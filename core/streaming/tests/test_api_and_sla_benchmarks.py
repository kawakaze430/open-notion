"""FastAPI ASGI integration tests and all four R07-F02 SLA benchmark verifications."""

from __future__ import annotations

import time
import statistics
import tracemalloc
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from fastapi.testclient import TestClient

from core.streaming.streaming_llm_quality_evaluators_adapter import (
    FALLBACK_SWITCHOVER_BUDGET_MS,
    PoolDegradedError,
    StreamingLLMQualityEvaluatorsAdapter,
)
from core.streaming.streaming_llm_quality_evaluators_schema import (
    BASE_ROUTE_PATH,
    DOMAIN_EVENT_TYPE,
    DomainEventEnvelope,
    EvaluatorMetric,
    OpenNotionCoreF02StateRecord,
    StateStatus,
)
from core.streaming.streaming_llm_quality_evaluators_service import (
    AdaptiveBackpressureController,
    DeterministicEvaluationCache,
    DeterministicQualityEvaluator,
    StreamingLLMQualityEvaluatorsService,
)
from core.streaming.tests.conftest import (
    TENANT_A,
    TOKEN_INVALID,
    TOKEN_TENANT_A_RO,
    TOKEN_TENANT_A_RW,
    TOKEN_TENANT_B_RW,
    make_eval_payload_dict,
    make_eval_request,
    make_pending_state_record,
    make_sample,
)


class _DegradedPoolBackend:
    """PostHogPoolBackend double simulating a degraded primary connection pool."""

    def save_record(self, record: OpenNotionCoreF02StateRecord) -> OpenNotionCoreF02StateRecord:
        raise PoolDegradedError("Simulated degraded connection pool", status_code=503)

    def get_by_idempotency_key(
        self,
        tenant_id: str,
        idempotency_key: str,
    ) -> OpenNotionCoreF02StateRecord | None:
        raise PoolDegradedError("Simulated degraded connection pool", status_code=503)

    def get_by_id(self, tenant_id: str, record_id: str) -> OpenNotionCoreF02StateRecord | None:
        raise PoolDegradedError("Simulated degraded connection pool", status_code=503)

    def list_by_tenant(
        self,
        tenant_id: str,
        limit: int = 50,
        offset: int = 0,
    ) -> list[OpenNotionCoreF02StateRecord]:
        raise PoolDegradedError("Simulated degraded connection pool", status_code=503)

    def publish_domain_event(self, event: DomainEventEnvelope) -> None:
        raise PoolDegradedError("Simulated degraded connection pool", status_code=503)

    def healthz(self) -> bool:
        return False


def _auth_headers(
    token: str = TOKEN_TENANT_A_RW,
    *,
    idempotency_key: str | None = None,
    accept: str | None = None,
    tenant_id: str | None = None,
) -> dict[str, str]:
    headers: dict[str, str] = {"Authorization": f"Bearer {token}"}
    if idempotency_key is not None:
        headers["Idempotency-Key"] = idempotency_key
    if accept is not None:
        headers["Accept"] = accept
    if tenant_id is not None:
        headers["X-Tenant-Id"] = tenant_id
    return headers


class TestFastAPIASGIRuntime:
    """Full FastAPI ASGI TestClient coverage across POST, SSE, GET, transition, healthz, bidi-stream, and auth."""

    def test_post_create_replay_conflict_and_validation(self, asgi_client: TestClient) -> None:
        payload = make_eval_payload_dict(batch_id="batch-api-post-001", sample_count=2)
        idem_key = "idem-api-post-001"

        # 201 Created
        resp_created = asgi_client.post(
            BASE_ROUTE_PATH,
            json=payload,
            headers=_auth_headers(idempotency_key=idem_key),
        )
        assert resp_created.status_code == 201
        created_body = resp_created.json()
        assert created_body["idempotent_replay"] is False
        record_id = created_body["id"]

        # 200 Idempotent Replay
        resp_replay = asgi_client.post(
            BASE_ROUTE_PATH,
            json=payload,
            headers=_auth_headers(idempotency_key=idem_key),
        )
        assert resp_replay.status_code == 200
        replay_body = resp_replay.json()
        assert replay_body["idempotent_replay"] is True
        assert replay_body["id"] == record_id

        # 409 Conflict on mismatched payload
        conflict_payload = make_eval_payload_dict(batch_id="batch-api-post-conflict", sample_count=3)
        resp_conflict = asgi_client.post(
            BASE_ROUTE_PATH,
            json=conflict_payload,
            headers=_auth_headers(idempotency_key=idem_key),
        )
        assert resp_conflict.status_code == 409

        # 422 Validation Error on invalid version / extra field
        bad_payload = make_eval_payload_dict(batch_id="batch-api-invalid", sample_count=1)
        bad_payload["schema_version"] = "v1"
        bad_payload["forbidden_extra"] = True
        resp_invalid = asgi_client.post(
            BASE_ROUTE_PATH,
            json=bad_payload,
            headers=_auth_headers(idempotency_key="idem-api-invalid-422"),
        )
        assert resp_invalid.status_code == 422

    def test_post_sse_stream_emits_domain_event(self, asgi_client: TestClient) -> None:
        payload = make_eval_payload_dict(batch_id="batch-api-sse", sample_count=2, stream=True)
        resp = asgi_client.post(
            BASE_ROUTE_PATH,
            json=payload,
            headers=_auth_headers(
                idempotency_key="idem-api-sse-001",
                accept="text/event-stream",
            ),
        )
        assert resp.status_code == 200
        assert "text/event-stream" in resp.headers.get("content-type", "")
        assert DOMAIN_EVENT_TYPE in resp.text

    def test_get_list_detail_stream_and_transition(
        self,
        asgi_client: TestClient,
        adapter: StreamingLLMQualityEvaluatorsAdapter,
    ) -> None:
        payload = make_eval_payload_dict(batch_id="batch-api-crud", sample_count=2)
        created = asgi_client.post(
            BASE_ROUTE_PATH,
            json=payload,
            headers=_auth_headers(idempotency_key="idem-api-crud-001"),
        )
        assert created.status_code == 201
        record_id: str = created.json()["id"]

        # GET list
        resp_list = asgi_client.get(BASE_ROUTE_PATH, headers=_auth_headers())
        assert resp_list.status_code == 200
        list_body = resp_list.json()
        assert any(item["id"] == record_id for item in list_body["items"])

        # GET detail
        resp_detail = asgi_client.get(f"{BASE_ROUTE_PATH}/{record_id}", headers=_auth_headers())
        assert resp_detail.status_code == 200
        assert resp_detail.json()["id"] == record_id

        # GET detail 404
        resp_missing = asgi_client.get(f"{BASE_ROUTE_PATH}/nonexistent-id-999", headers=_auth_headers())
        assert resp_missing.status_code == 404

        # GET stream
        resp_stream = asgi_client.get(f"{BASE_ROUTE_PATH}/{record_id}/stream", headers=_auth_headers())
        assert resp_stream.status_code == 200
        assert "text/event-stream" in resp_stream.headers.get("content-type", "")
        assert DOMAIN_EVENT_TYPE in resp_stream.text

        # Seed a PENDING record to exercise a valid 200 transition edge
        pending = make_pending_state_record(
            record_id="r07f02-api-pending-001",
            tenant_id=TENANT_A,
            idempotency_key="idem-api-pending-001",
        )
        adapter.fallback_store.save_record(pending)

        resp_trans_ok = asgi_client.post(
            f"{BASE_ROUTE_PATH}/{pending.id}/transition",
            json={"target_status": StateStatus.VALIDATED.value, "reason": "API validated"},
            headers=_auth_headers(),
        )
        assert resp_trans_ok.status_code == 200
        assert resp_trans_ok.json()["status"] == StateStatus.VALIDATED.value

        # POST transition invalid on COMPLETED record -> 409
        resp_bad_trans = asgi_client.post(
            f"{BASE_ROUTE_PATH}/{record_id}/transition",
            json={"target_status": StateStatus.PENDING.value, "reason": "Illegal rollback"},
            headers=_auth_headers(),
        )
        assert resp_bad_trans.status_code == 409

    def test_healthz_and_bidi_stream_endpoints(self, asgi_client: TestClient) -> None:
        resp_health = asgi_client.get(f"{BASE_ROUTE_PATH}/healthz")
        assert resp_health.status_code == 200
        health_body = resp_health.json()
        assert health_body["status"] in {"ok", "degraded"}

        bidi_payload = {
            "chunks": [
                {
                    "tenant_id": TENANT_A,
                    "session_id": "api-bidi-001",
                    "sequence_no": idx,
                    "sample": make_sample(sample_id=f"api-bidi-s{idx}").model_dump(mode="json"),
                    "is_final": idx == 1,
                }
                for idx in range(2)
            ]
        }
        resp_bidi = asgi_client.post(
            f"{BASE_ROUTE_PATH}/bidi-stream",
            json=bidi_payload,
            headers=_auth_headers(),
        )
        assert resp_bidi.status_code == 200
        bidi_body = resp_bidi.json()
        assert bidi_body["count"] == 2
        assert bidi_body["chunks"][-1]["domain_event"]["event_type"] == DOMAIN_EVENT_TYPE

    def test_auth_401_and_idor_403_enforcement(self, asgi_client: TestClient) -> None:
        payload = make_eval_payload_dict(batch_id="batch-api-auth", sample_count=1)

        # Missing auth -> 401
        resp_no_auth = asgi_client.post(
            BASE_ROUTE_PATH,
            json=payload,
            headers={"Idempotency-Key": "idem-no-auth"},
        )
        assert resp_no_auth.status_code == 401

        # Invalid token -> 401
        resp_bad_token = asgi_client.post(
            BASE_ROUTE_PATH,
            json=payload,
            headers=_auth_headers(token=TOKEN_INVALID, idempotency_key="idem-bad-tok"),
        )
        assert resp_bad_token.status_code == 401

        # Read-only token on POST -> 403
        resp_ro = asgi_client.post(
            BASE_ROUTE_PATH,
            json=payload,
            headers=_auth_headers(token=TOKEN_TENANT_A_RO, idempotency_key="idem-ro-write"),
        )
        assert resp_ro.status_code == 403

        # Tenant A creates a record; Tenant B cannot read it
        created = asgi_client.post(
            BASE_ROUTE_PATH,
            json=payload,
            headers=_auth_headers(token=TOKEN_TENANT_A_RW, idempotency_key="idem-idor-seed"),
        )
        assert created.status_code == 201
        record_id = created.json()["id"]

        resp_idor_read = asgi_client.get(
            f"{BASE_ROUTE_PATH}/{record_id}",
            headers=_auth_headers(token=TOKEN_TENANT_B_RW),
        )
        assert resp_idor_read.status_code in {403, 404}

        # Tenant B token attempting to POST targeting Tenant A via X-Tenant-Id -> 403
        resp_idor_post = asgi_client.post(
            BASE_ROUTE_PATH,
            json=payload,
            headers=_auth_headers(
                token=TOKEN_TENANT_B_RW,
                idempotency_key="idem-idor-post",
                tenant_id=TENANT_A,
            ),
        )
        assert resp_idor_post.status_code == 403


class TestR07F02SLABenchmarks:
    """Verify all four R07-F02 SLA targets via deterministic benchmarks."""

    def test_sla1_p95_batch_turnaround_under_650ms(
        self,
        service: StreamingLLMQualityEvaluatorsService,
    ) -> None:
        latencies_ms: list[float] = []
        for idx in range(30):
            req = make_eval_request(batch_id=f"batch-sla-p95-{idx:03d}", sample_count=5)
            start = time.perf_counter()
            resp = service.execute_batch_evaluation(
                tenant_id=TENANT_A,
                idempotency_key=f"idem-sla-p95-{idx:03d}",
                request=req,
            )
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            assert resp.summary.total_samples == 5
            latencies_ms.append(elapsed_ms)

        latencies_ms.sort()
        p95_idx = max(0, int(len(latencies_ms) * 0.95) - 1)
        p95_ms = latencies_ms[p95_idx]
        median_ms = statistics.median(latencies_ms)
        assert median_ms < 650.0
        assert p95_ms < 650.0

    def test_sla2_cache_hit_determinism_at_least_99_5_percent(
        self,
        quality_evaluator: DeterministicQualityEvaluator,
    ) -> None:
        cache = DeterministicEvaluationCache(max_entries=128)
        sample = make_sample(sample_id="sla-cache-det-001")
        metrics = list(EvaluatorMetric)
        baseline = quality_evaluator.evaluate_sample(sample, metrics, 0.7)
        key = cache.make_key(TENANT_A, "1.0.0", metrics, 0.7, baseline.content_sha256)

        total_runs = 250
        composite_scores: list[float] = []
        checksums: list[str] = []
        for _ in range(total_runs):
            cached = cache.get(key)
            if cached is None:
                score = quality_evaluator.evaluate_sample(sample, metrics, 0.7)
                cache.put(key, score)
            else:
                score = cached
            composite_scores.append(score.composite_score)
            checksums.append(score.content_sha256)

        assert cache.hits >= 249
        assert cache.hit_ratio >= 0.995
        assert len(set(composite_scores)) == 1
        assert len(set(checksums)) == 1

    def test_sla3_zero_oom_under_5x_burst_load(
        self,
        service: StreamingLLMQualityEvaluatorsService,
        backpressure_controller: AdaptiveBackpressureController,
    ) -> None:
        burst_count = 5 * backpressure_controller.max_workers
        tracemalloc.start()
        try:

            def _run_burst(idx: int) -> str:
                req = make_eval_request(batch_id=f"batch-sla-burst-{idx:03d}", sample_count=4)
                resp = service.execute_batch_evaluation(
                    tenant_id=TENANT_A,
                    idempotency_key=f"idem-sla-burst-{idx:03d}",
                    request=req,
                )
                return resp.id

            completed_ids: list[str] = []
            with ThreadPoolExecutor(max_workers=16) as pool:
                futures = [pool.submit(_run_burst, idx) for idx in range(burst_count)]
                for fut in as_completed(futures):
                    completed_ids.append(fut.result())

            _, peak_bytes = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()

        assert len(completed_ids) == burst_count
        # Peak Python allocation during 5x burst must remain well below 128 MiB
        assert peak_bytes < 128 * 1024 * 1024
        assert backpressure_controller.current_depth == 0

    def test_sla4_fallback_switchover_under_500ms_on_degraded_pool(
        self,
        sqlite_db_path: Path,
    ) -> None:
        degraded_adapter = StreamingLLMQualityEvaluatorsAdapter(
            db_path=str(sqlite_db_path),
            primary_backend=_DegradedPoolBackend(),
            enable_fallback=True,
            max_retries=2,
            base_retry_delay_ms=5,
        )
        try:
            svc = StreamingLLMQualityEvaluatorsService(persistence=degraded_adapter)
            req = make_eval_request(batch_id="batch-sla-fallback", sample_count=3)

            start = time.perf_counter()
            resp = svc.execute_batch_evaluation(
                tenant_id=TENANT_A,
                idempotency_key="idem-sla-fallback-001",
                request=req,
            )
            elapsed_ms = (time.perf_counter() - start) * 1000.0

            assert resp.status == StateStatus.DEGRADED_COMPLETED
            assert resp.degraded_fallback_used is True
            assert elapsed_ms < FALLBACK_SWITCHOVER_BUDGET_MS
        finally:
            degraded_adapter.close()
