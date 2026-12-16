"""Django REST Framework ViewSet, URL routing, and drf-spectacular OpenAPI tests for R07-F02."""

from __future__ import annotations

import json
from typing import Any

import pytest

pytest.importorskip("django")
pytest.importorskip("rest_framework")

from django.urls import resolve  # noqa: E402

from rest_framework.test import APIRequestFactory  # noqa: E402

from core.streaming.api import StreamingLLMQualityEvaluatorsViewSet  # noqa: E402
from core.streaming.auth import LocalRBACPolicy  # noqa: E402
from core.streaming.streaming_llm_quality_evaluators_adapter import StreamingLLMQualityEvaluatorsAdapter  # noqa: E402
from core.streaming.streaming_llm_quality_evaluators_schema import DOMAIN_EVENT_TYPE, StateStatus  # noqa: E402
from core.streaming.streaming_llm_quality_evaluators_service import StreamingLLMQualityEvaluatorsService  # noqa: E402
from core.streaming.tests.conftest import (  # noqa: E402
    TENANT_A,
    TENANT_B,
    TOKEN_INVALID,
    TOKEN_TENANT_A_RO,
    TOKEN_TENANT_A_RW,
    TOKEN_TENANT_B_RW,
    make_eval_payload_dict,
    make_pending_state_record,
)


def _drf_headers(
    token: str = TOKEN_TENANT_A_RW,
    *,
    idempotency_key: str | None = None,
    accept: str | None = None,
    tenant_id: str | None = None,
) -> dict[str, str]:
    headers: dict[str, str] = {"HTTP_AUTHORIZATION": f"Bearer {token}"}
    if idempotency_key is not None:
        headers["HTTP_IDEMPOTENCY_KEY"] = idempotency_key
    if accept is not None:
        headers["HTTP_ACCEPT"] = accept
    if tenant_id is not None:
        headers["HTTP_X_TENANT_ID"] = tenant_id
    return headers


class TestDRFURLResolutionAndOpenAPISchema:
    """Verify core.streaming.urls route resolution and drf_spectacular schema generation."""

    @pytest.mark.parametrize(
        "path",
        [
            "/",
            "/healthz",
            "/rec-1",
            "/rec-1/transition",
            "/rec-1/stream",
        ],
    )
    def test_url_resolution_for_all_streaming_routes(self, path: str) -> None:
        match = resolve(path, urlconf="core.streaming.urls")
        assert match is not None
        assert match.func is not None

    def test_drf_spectacular_schema_generation(self) -> None:
        spectacular_generators = pytest.importorskip("drf_spectacular.generators")
        generator = spectacular_generators.SchemaGenerator(urlconf="core.streaming.urls")
        schema = generator.get_schema(request=None, public=True)
        assert isinstance(schema, dict)
        assert "paths" in schema
        assert len(schema["paths"]) >= 1


class TestDRFViewSetActions:
    """Verify all StreamingLLMQualityEvaluatorsViewSet actions via APIRequestFactory."""

    @pytest.fixture()
    def factory(self) -> APIRequestFactory:
        return APIRequestFactory()

    def _as_view(
        self,
        actions: dict[str, str],
        service: StreamingLLMQualityEvaluatorsService,
        rbac_policy: LocalRBACPolicy,
    ) -> Any:
        return StreamingLLMQualityEvaluatorsViewSet.as_view(
            actions,
            service=service,
            rbac_policy=rbac_policy,
        )

    def test_create_201_200_409_400_422_sse_401_and_403(
        self,
        factory: APIRequestFactory,
        service: StreamingLLMQualityEvaluatorsService,
        rbac_policy: LocalRBACPolicy,
    ) -> None:
        view = self._as_view({"post": "create"}, service, rbac_policy)
        payload = make_eval_payload_dict(batch_id="batch-drf-create-001", sample_count=2)

        # 201 Created
        req_201 = factory.post(
            "/",
            data=json.dumps(payload),
            content_type="application/json",
            **_drf_headers(idempotency_key="idem-drf-create-001"),
        )
        resp_201 = view(req_201)
        assert resp_201.status_code == 201

        # 200 Idempotent Replay
        req_200 = factory.post(
            "/",
            data=json.dumps(payload),
            content_type="application/json",
            **_drf_headers(idempotency_key="idem-drf-create-001"),
        )
        resp_200 = view(req_200)
        assert resp_200.status_code == 200

        # 409 Conflict
        conflict_payload = make_eval_payload_dict(batch_id="batch-drf-conflict", sample_count=3)
        req_409 = factory.post(
            "/",
            data=json.dumps(conflict_payload),
            content_type="application/json",
            **_drf_headers(idempotency_key="idem-drf-create-001"),
        )
        resp_409 = view(req_409)
        assert resp_409.status_code == 409

        # 400 Bad Request (non-object JSON body)
        req_400 = factory.post(
            "/",
            data=json.dumps(["not", "a", "json", "object"]),
            content_type="application/json",
            **_drf_headers(idempotency_key="idem-drf-400"),
        )
        resp_400 = view(req_400)
        assert resp_400.status_code == 400

        # 422 Unprocessable Entity (invalid schema version)
        bad_payload = make_eval_payload_dict(batch_id="batch-drf-422", sample_count=1)
        bad_payload["schema_version"] = "v1"
        req_422 = factory.post(
            "/",
            data=json.dumps(bad_payload),
            content_type="application/json",
            **_drf_headers(idempotency_key="idem-drf-422"),
        )
        resp_422 = view(req_422)
        assert resp_422.status_code == 422

        # 200 SSE
        sse_payload = make_eval_payload_dict(batch_id="batch-drf-sse", sample_count=2, stream=True)
        req_sse = factory.post(
            "/",
            data=json.dumps(sse_payload),
            content_type="application/json",
            **_drf_headers(idempotency_key="idem-drf-sse", accept="text/event-stream"),
        )
        resp_sse = view(req_sse)
        assert resp_sse.status_code == 200
        assert "text/event-stream" in resp_sse.get("Content-Type", "")
        sse_body = b"".join(resp_sse.streaming_content).decode("utf-8")
        assert DOMAIN_EVENT_TYPE in sse_body

        # 401 Unauthorized
        req_401 = factory.post(
            "/",
            data=json.dumps(payload),
            content_type="application/json",
            **_drf_headers(token=TOKEN_INVALID, idempotency_key="idem-drf-401"),
        )
        resp_401 = view(req_401)
        assert resp_401.status_code == 401

        # 403 Forbidden (read-only token)
        req_403_ro = factory.post(
            "/",
            data=json.dumps(payload),
            content_type="application/json",
            **_drf_headers(token=TOKEN_TENANT_A_RO, idempotency_key="idem-drf-403-ro"),
        )
        resp_403_ro = view(req_403_ro)
        assert resp_403_ro.status_code == 403

        # 403 Forbidden (cross-tenant IDOR via X-Tenant-Id header)
        req_403_idor = factory.post(
            "/",
            data=json.dumps(payload),
            content_type="application/json",
            **_drf_headers(
                token=TOKEN_TENANT_A_RW,
                idempotency_key="idem-drf-403-idor",
                tenant_id=TENANT_B,
            ),
        )
        resp_403_idor = view(req_403_idor)
        assert resp_403_idor.status_code == 403

    def test_list_200_and_400(
        self,
        factory: APIRequestFactory,
        service: StreamingLLMQualityEvaluatorsService,
        rbac_policy: LocalRBACPolicy,
    ) -> None:
        list_view = self._as_view({"get": "list"}, service, rbac_policy)

        req_ok = factory.get("/", **_drf_headers())
        resp_ok = list_view(req_ok)
        assert resp_ok.status_code == 200

        req_bad_limit = factory.get("/?limit=not-an-integer", **_drf_headers())
        resp_bad_limit = list_view(req_bad_limit)
        assert resp_bad_limit.status_code == 400

    def test_retrieve_200_404_transition_200_409_422_stream_and_healthz(
        self,
        factory: APIRequestFactory,
        service: StreamingLLMQualityEvaluatorsService,
        adapter: StreamingLLMQualityEvaluatorsAdapter,
        rbac_policy: LocalRBACPolicy,
    ) -> None:
        create_view = self._as_view({"post": "create"}, service, rbac_policy)
        retrieve_view = self._as_view({"get": "retrieve"}, service, rbac_policy)
        transition_view = self._as_view({"post": "transition"}, service, rbac_policy)
        stream_view = self._as_view({"get": "stream"}, service, rbac_policy)
        healthz_view = self._as_view({"get": "healthz"}, service, rbac_policy)

        payload = make_eval_payload_dict(batch_id="batch-drf-lifecycle", sample_count=2)
        created = create_view(
            factory.post(
                "/",
                data=json.dumps(payload),
                content_type="application/json",
                **_drf_headers(idempotency_key="idem-drf-full-lifecycle"),
            )
        )
        assert created.status_code == 201
        record_id: str = created.data["id"]

        # Retrieve 200 & 404
        resp_get = retrieve_view(
            factory.get(f"/{record_id}", **_drf_headers()),
            record_id=record_id,
        )
        assert resp_get.status_code == 200
        assert resp_get.data["id"] == record_id

        resp_404 = retrieve_view(
            factory.get("/missing-999", **_drf_headers()),
            record_id="missing-999",
        )
        assert resp_404.status_code == 404

        # Cross-tenant retrieve denied
        resp_idor = retrieve_view(
            factory.get(f"/{record_id}", **_drf_headers(token=TOKEN_TENANT_B_RW)),
            record_id=record_id,
        )
        assert resp_idor.status_code in {403, 404}

        # Stream 200 SSE
        resp_stream = stream_view(
            factory.get(f"/{record_id}/stream", **_drf_headers()),
            record_id=record_id,
        )
        assert resp_stream.status_code == 200
        assert "text/event-stream" in resp_stream.get("Content-Type", "")
        stream_text = b"".join(resp_stream.streaming_content).decode("utf-8")
        assert DOMAIN_EVENT_TYPE in stream_text

        # Valid transition 200 on seeded PENDING record
        pending = make_pending_state_record(
            record_id="r07f02-drf-pending-001",
            tenant_id=TENANT_A,
            idempotency_key="idem-drf-pending-001",
        )
        adapter.fallback_store.save_record(pending)
        resp_trans_ok = transition_view(
            factory.post(
                f"/{pending.id}/transition",
                data=json.dumps({"target_status": StateStatus.VALIDATED.value, "reason": "DRF validated"}),
                content_type="application/json",
                **_drf_headers(),
            ),
            record_id=pending.id,
        )
        assert resp_trans_ok.status_code == 200
        assert resp_trans_ok.data["status"] == StateStatus.VALIDATED.value

        # Invalid transition 409 on terminal COMPLETED record
        resp_trans_409 = transition_view(
            factory.post(
                f"/{record_id}/transition",
                data=json.dumps({"target_status": StateStatus.PENDING.value, "reason": "Illegal rollback"}),
                content_type="application/json",
                **_drf_headers(),
            ),
            record_id=record_id,
        )
        assert resp_trans_409.status_code == 409

        # Malformed transition 422
        resp_trans_422 = transition_view(
            factory.post(
                f"/{record_id}/transition",
                data=json.dumps({"target_status": "INVALID_STATE_XYZ"}),
                content_type="application/json",
                **_drf_headers(),
            ),
            record_id=record_id,
        )
        assert resp_trans_422.status_code == 422

        # Healthz 200
        resp_healthz = healthz_view(factory.get("/healthz"))
        assert resp_healthz.status_code == 200
