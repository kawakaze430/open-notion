from __future__ import annotations

import json

import pytest

pytest.importorskip("django")
pytest.importorskip("rest_framework")

from django.urls import resolve  # noqa: E402

from drf_spectacular.generators import SchemaGenerator  # noqa: E402
from rest_framework.test import APIRequestFactory  # noqa: E402

from core.per_tenant.api import PerTenantFinOpsViewSet, configure_default_runtime  # noqa: E402
from core.per_tenant.auth import LocalRBACPolicy  # noqa: E402
from core.per_tenant.per_tenant_ai_cost_margin_finops_adapter import RealtimeSessionHub  # noqa: E402
from core.per_tenant.per_tenant_ai_cost_margin_finops_schema import DOMAIN_EVENT_TYPE, StateStatus  # noqa: E402
from core.per_tenant.per_tenant_ai_cost_margin_finops_service import PerTenantFinOpsService  # noqa: E402
from core.per_tenant.tests.conftest import (  # noqa: E402
    TENANT_ALPHA,
    TOKEN_ALPHA_READER,
    TOKEN_ALPHA_WRITER,
    TOKEN_BETA_WRITER,
    InMemoryPersistence,
    make_delta_entry,
    make_pending_record,
    make_sync_request,
)


def test_django_url_resolution() -> None:
    """Verify core.per_tenant.urls resolves all 7 R07-F03 endpoints cleanly."""
    assert resolve("/", urlconf="core.per_tenant.urls").url_name == "r07-f03-finops-list-create"
    assert resolve("/healthz", urlconf="core.per_tenant.urls").url_name == "r07-f03-finops-healthz"
    assert resolve("/snapshot", urlconf="core.per_tenant.urls").url_name == "r07-f03-finops-snapshot"
    assert resolve("/catchup", urlconf="core.per_tenant.urls").url_name == "r07-f03-finops-catchup"

    rec_match = resolve("/rec-1", urlconf="core.per_tenant.urls")
    assert rec_match.url_name == "r07-f03-finops-retrieve"
    assert rec_match.kwargs == {"record_id": "rec-1"}

    tr_match = resolve("/rec-1/transition", urlconf="core.per_tenant.urls")
    assert tr_match.url_name == "r07-f03-finops-transition"
    assert tr_match.kwargs == {"record_id": "rec-1"}

    st_match = resolve("/rec-1/stream", urlconf="core.per_tenant.urls")
    assert st_match.url_name == "r07-f03-finops-stream"
    assert st_match.kwargs == {"record_id": "rec-1"}


def test_drf_spectacular_openapi_schema_generation() -> None:
    """Verify drf_spectacular generates a valid OpenAPI schema for core.per_tenant.urls."""
    generator = SchemaGenerator(urlconf="core.per_tenant.urls")
    schema = generator.get_schema(request=None, public=True)
    assert schema is not None
    assert "openapi" in schema
    assert "paths" in schema
    paths = schema["paths"]
    assert "/" in paths
    normalized_paths = {path.rstrip("/") or "/" for path in paths}
    assert "/healthz" in normalized_paths
    assert "/snapshot" in normalized_paths
    assert "/catchup" in normalized_paths


def test_drf_viewset_all_actions(
    finops_service: PerTenantFinOpsService,
    in_memory_persistence: InMemoryPersistence,
    rbac_policy: LocalRBACPolicy,
    session_hub: RealtimeSessionHub,
) -> None:
    """Verify all PerTenantFinOpsViewSet actions via APIRequestFactory."""
    configure_default_runtime(
        service=finops_service,
        rbac_policy=rbac_policy,
        session_hub=session_hub,
    )
    factory = APIRequestFactory()

    create_view = PerTenantFinOpsViewSet.as_view({"post": "create"})
    list_view = PerTenantFinOpsViewSet.as_view({"get": "list"})
    snapshot_view = PerTenantFinOpsViewSet.as_view({"get": "snapshot"})
    catchup_view = PerTenantFinOpsViewSet.as_view({"post": "catchup"})
    retrieve_view = PerTenantFinOpsViewSet.as_view({"get": "retrieve"})
    transition_view = PerTenantFinOpsViewSet.as_view({"post": "transition"})
    stream_view = PerTenantFinOpsViewSet.as_view({"get": "stream"})
    healthz_view = PerTenantFinOpsViewSet.as_view({"get": "healthz"})

    writer_meta = {
        "HTTP_AUTHORIZATION": f"Bearer {TOKEN_ALPHA_WRITER}",
        "HTTP_X_TENANT_ID": TENANT_ALPHA,
    }
    reader_meta = {
        "HTTP_AUTHORIZATION": f"Bearer {TOKEN_ALPHA_READER}",
        "HTTP_X_TENANT_ID": TENANT_ALPHA,
    }

    # 1. healthz -> 200.
    hz_resp = healthz_view(factory.get("/healthz"))
    assert hz_resp.status_code == 200
    assert "status" in hz_resp.data

    # 2. create 401 (no auth) & 403 (read-only / cross-tenant).
    payload = make_sync_request(
        sync_batch_id="batch-drf-1",
        deltas=[make_delta_entry(delta_id="d-drf-1", node_id="node-drf", lamport_clock=1)],
    ).model_dump(mode="json")

    resp_401 = create_view(factory.post("/", data=json.dumps(payload), content_type="application/json"))
    assert resp_401.status_code == 401

    resp_403_ro = create_view(
        factory.post(
            "/",
            data=json.dumps(payload),
            content_type="application/json",
            HTTP_IDEMPOTENCY_KEY="idem-drf-ro",
            **reader_meta,
        )
    )
    assert resp_403_ro.status_code == 403

    resp_403_idor = create_view(
        factory.post(
            "/",
            data=json.dumps(payload),
            content_type="application/json",
            HTTP_AUTHORIZATION=f"Bearer {TOKEN_BETA_WRITER}",
            HTTP_X_TENANT_ID=TENANT_ALPHA,
            HTTP_IDEMPOTENCY_KEY="idem-drf-idor",
        )
    )
    assert resp_403_idor.status_code == 403

    # 3. create 400 (malformed JSON) & 422 (validation error).
    resp_400 = create_view(
        factory.post(
            "/",
            data="{invalid-json",
            content_type="application/json",
            HTTP_IDEMPOTENCY_KEY="idem-drf-400",
            **writer_meta,
        )
    )
    assert resp_400.status_code == 400

    resp_422 = create_view(
        factory.post(
            "/",
            data=json.dumps({**payload, "schema_version": "v1"}),
            content_type="application/json",
            HTTP_IDEMPOTENCY_KEY="idem-drf-422",
            **writer_meta,
        )
    )
    assert resp_422.status_code == 422

    # 4. create 201 -> replay 200 -> conflict 409.
    resp_201 = create_view(
        factory.post(
            "/",
            data=json.dumps(payload),
            content_type="application/json",
            HTTP_IDEMPOTENCY_KEY="idem-drf-1",
            **writer_meta,
        )
    )
    assert resp_201.status_code == 201
    record_id = resp_201.data["id"]

    resp_200 = create_view(
        factory.post(
            "/",
            data=json.dumps(payload),
            content_type="application/json",
            HTTP_IDEMPOTENCY_KEY="idem-drf-1",
            **writer_meta,
        )
    )
    assert resp_200.status_code == 200
    assert resp_200.data["id"] == record_id

    conflict_payload = make_sync_request(
        sync_batch_id="batch-drf-conflict",
        deltas=[make_delta_entry(delta_id="d-drf-conflict", node_id="node-drf", lamport_clock=2, cost_usd=0.88)],
    ).model_dump(mode="json")
    resp_409 = create_view(
        factory.post(
            "/",
            data=json.dumps(conflict_payload),
            content_type="application/json",
            HTTP_IDEMPOTENCY_KEY="idem-drf-1",
            **writer_meta,
        )
    )
    assert resp_409.status_code == 409

    # 5. create SSE.
    sse_payload = make_sync_request(
        sync_batch_id="batch-drf-sse",
        deltas=[make_delta_entry(delta_id="d-drf-sse", node_id="node-drf", lamport_clock=3)],
    ).model_dump(mode="json")
    resp_sse = create_view(
        factory.post(
            "/",
            data=json.dumps(sse_payload),
            content_type="application/json",
            HTTP_ACCEPT="text/event-stream",
            HTTP_IDEMPOTENCY_KEY="idem-drf-sse",
            **writer_meta,
        )
    )
    assert resp_sse.status_code == 200
    sse_text = b"".join(
        chunk.encode("utf-8") if isinstance(chunk, str) else chunk for chunk in resp_sse.streaming_content
    ).decode("utf-8")
    assert DOMAIN_EVENT_TYPE in sse_text or "event:" in sse_text

    # 6. list 200 & 400 (invalid limit).
    resp_list = list_view(factory.get("/", **reader_meta))
    assert resp_list.status_code == 200
    assert resp_list.data["count"] >= 1

    resp_list_400 = list_view(factory.get("/?limit=not-an-int", **reader_meta))
    assert resp_list_400.status_code == 400

    # 7. snapshot 200 & catchup 200.
    resp_snap = snapshot_view(factory.get("/snapshot", **reader_meta))
    assert resp_snap.status_code == 200
    assert resp_snap.data["tenant_id"] == TENANT_ALPHA

    resp_catchup = catchup_view(
        factory.post(
            "/catchup",
            data=json.dumps({"since_lamport": 0, "client_vector_clock": {}, "limit": 100}),
            content_type="application/json",
            **reader_meta,
        )
    )
    assert resp_catchup.status_code == 200
    assert resp_catchup.data["tenant_id"] == TENANT_ALPHA

    # 8. retrieve 200 & 404.
    resp_get = retrieve_view(factory.get(f"/{record_id}", **reader_meta), record_id=record_id)
    assert resp_get.status_code == 200
    assert resp_get.data["id"] == record_id

    resp_404 = retrieve_view(factory.get("/missing-rec", **reader_meta), record_id="missing-rec")
    assert resp_404.status_code == 404

    # 9. transition 200, 409, 422.
    pending = make_pending_record(tenant_id=TENANT_ALPHA, idempotency_key="idem-drf-tr", record_id="rec-drf-tr")
    in_memory_persistence.save_record(pending)

    resp_tr_422 = transition_view(
        factory.post(
            f"/{pending.id}/transition",
            data=json.dumps({"target_status": "not_a_real_status"}),
            content_type="application/json",
            **writer_meta,
        ),
        record_id=pending.id,
    )
    assert resp_tr_422.status_code == 422

    resp_tr_409 = transition_view(
        factory.post(
            f"/{pending.id}/transition",
            data=json.dumps({"target_status": StateStatus.COMPLETED.value, "reason": "illegal_skip"}),
            content_type="application/json",
            **writer_meta,
        ),
        record_id=pending.id,
    )
    assert resp_tr_409.status_code == 409

    resp_tr_200 = transition_view(
        factory.post(
            f"/{pending.id}/transition",
            data=json.dumps({"target_status": StateStatus.VALIDATED.value, "reason": "drf_validated"}),
            content_type="application/json",
            **writer_meta,
        ),
        record_id=pending.id,
    )
    assert resp_tr_200.status_code == 200
    assert resp_tr_200.data["status"] == StateStatus.VALIDATED.value

    # 10. stream 200 SSE.
    resp_stream = stream_view(factory.get(f"/{record_id}/stream", **reader_meta), record_id=record_id)
    assert resp_stream.status_code == 200
    assert "text/event-stream" in resp_stream["Content-Type"]
