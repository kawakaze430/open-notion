from __future__ import annotations

import json
import time
import sqlite3
import importlib
from typing import Any

import pytest

from .. import (
    api as api_module,
    urls as urls_module,
)
from ..api import ServerSentEventRenderer, get_default_service, map_exception_to_http, set_default_service
from ..auth import (
    AuthenticationError,
    AuthorizationError,
    LocalRBACPolicy,
    Permission,
    sign_bearer_token,
    verify_bearer_token,
)
from ..contracts import (
    ADAPTER_PATTERN,
    CLOUDEVENT_TYPE,
    CONTRACT_ID,
    CONTRACT_VERSION,
    DEFAULT_CONTRACT_METADATA,
    ENDPOINT_PATH,
    FEATURE_ID,
    HYBRID_SEARCH_SLA_P95_MS,
    OWNER_TEAM,
    SQLITE_TABLE_NAME,
    HybridSearchBackendProtocol,
    StateStoreProtocol,
    is_semver_compatible,
    parse_semver,
)
from ..r24_hybrid_lexical_vector_search_adapter_adapter import (
    AUDIT_TABLE_NAME,
    MeiliHybridSearchAdapter,
    SQLiteFallbackStateStore,
    dequantize_vector_int8,
    quantize_vector_int8,
    quantized_cosine_similarity,
)
from ..r24_hybrid_lexical_vector_search_adapter_schema import (
    ActionType,
    AdapterOperationRequest,
    BackendUnavailableError,
    CheckpointStatus,
    DocumentUpsertRequest,
    HybridSearchQuery,
    IdempotencyConflictError,
    NotFoundDomainError,
    SearchMode,
    SyncCheckpointRequest,
    TenantIsolationError,
    ValidationDomainError,
    canonical_json,
    compute_payload_hash,
    sha256_hex,
)
from ..r24_hybrid_lexical_vector_search_adapter_service import HybridSearchAdapterService, fuse_rrf
from .conftest import ASGIApp, call_asgi


def test_contract_metadata_and_semver_compatibility(
    state_store: SQLiteFallbackStateStore,
    adapter: MeiliHybridSearchAdapter,
) -> None:
    meta = DEFAULT_CONTRACT_METADATA.to_dict()
    assert meta["feature_id"] == FEATURE_ID == "R07-F14"
    assert meta["adapter_pattern"] == ADAPTER_PATTERN == "THIN-ADAPTER"
    assert meta["owner_team"] == OWNER_TEAM == "OWN-07"
    assert meta["contract_id"] == CONTRACT_ID == "contracts.search.hybrid.http.v1"
    assert meta["endpoint_path"] == ENDPOINT_PATH
    assert meta["cloudevent_type"] == CLOUDEVENT_TYPE
    assert meta["sqlite_table_name"] == SQLITE_TABLE_NAME == "open_notion_search_sync_checkpoints_f14"
    assert meta["sla_p95_ms"] == HYBRID_SEARCH_SLA_P95_MS == 45.0

    assert isinstance(state_store, StateStoreProtocol)
    assert isinstance(adapter, HybridSearchBackendProtocol)

    assert parse_semver("1.2.3") == (1, 2, 3)
    assert is_semver_compatible("1.0.0", "1.0.0") is True
    assert is_semver_compatible("1.0.0", "1.2.0") is True
    assert is_semver_compatible("1.3.0", "1.2.0") is False
    assert is_semver_compatible("2.0.0", "1.2.0") is False
    assert is_semver_compatible("0.1.0", "0.1.2") is True
    assert is_semver_compatible("0.2.0", "0.1.2") is False

    with pytest.raises(ValueError):
        parse_semver("1.0")
    with pytest.raises(ValueError):
        parse_semver("1.a.0")


def test_auth_hmac_tokens_and_rbac(hmac_secret: str, rbac_policy: LocalRBACPolicy) -> None:
    now = 1_700_000_000
    token = sign_bearer_token(
        "user-1",
        "tenant-a",
        ["editor"],
        hmac_secret,
        ttl_seconds=60,
        extra_permissions=["metrics:read"],
        now=now,
    )
    principal = verify_bearer_token(f"Bearer {token}", hmac_secret, now=now + 10)
    assert principal.subject == "user-1"
    assert principal.tenant_id == "tenant-a"
    assert principal.has_permission(Permission.SEARCH_WRITE)
    assert principal.can_access_tenant("tenant-a")
    assert not principal.can_access_tenant("tenant-b")

    # Expired token fails with 401
    with pytest.raises(AuthenticationError):
        verify_bearer_token(token, hmac_secret, now=now + 61)

    # Tampered signature fails with 401
    tampered = token[:-2] + ("AA" if not token.endswith("AA") else "BB")
    with pytest.raises(AuthenticationError):
        verify_bearer_token(tampered, hmac_secret, now=now + 10)

    # Missing or wrong scheme header fails with 401
    with pytest.raises(AuthenticationError):
        rbac_policy.authenticate_header(None)
    with pytest.raises(AuthenticationError):
        rbac_policy.authenticate_header("Basic abc123")

    # Viewer cannot write; cross-tenant denied with 403
    viewer_tok = sign_bearer_token("viewer-1", "tenant-a", ["viewer"], hmac_secret, now=now)
    viewer = rbac_policy.authenticate_header(f"Bearer {viewer_tok}", now=now + 1)
    with pytest.raises(AuthorizationError):
        rbac_policy.authorize(viewer, Permission.SEARCH_WRITE, "tenant-a")
    with pytest.raises(AuthorizationError):
        rbac_policy.authorize(viewer, Permission.SEARCH_READ, "tenant-b")


def test_int8_quantization_and_cosine_similarity() -> None:
    vec = [0.9, -0.45, 0.25, 0.1]
    q_vec, scale = quantize_vector_int8(vec)
    assert all(-127 <= x <= 127 for x in q_vec)
    approx = dequantize_vector_int8(q_vec, scale)
    for orig, rec in zip(vec, approx, strict=True):
        assert abs(orig - rec) < 0.02

    sim_self = quantized_cosine_similarity(q_vec, scale, q_vec, scale)
    assert sim_self > 0.999

    ortho_q, ortho_scale = quantize_vector_int8([0.0, 0.0, 0.0, 1.0])
    sim_partial = quantized_cosine_similarity(q_vec, scale, ortho_q, ortho_scale)
    assert 0.0 < sim_partial < sim_self

    assert quantize_vector_int8([]) == ([], 1.0)
    assert quantize_vector_int8([0.0, 0.0]) == ([0, 0], 1.0)
    assert quantized_cosine_similarity(q_vec, scale, [1, 2], 1.0) == 0.0


def test_bm25_quantized_ann_and_rrf_hybrid_fusion_ranking(
    service: HybridSearchAdapterService,
    rbac_policy: LocalRBACPolicy,
    tenant_a_token: str,
) -> None:
    principal = rbac_policy.authenticate_header(f"Bearer {tenant_a_token}")

    # doc-hybrid matches both lexical keywords and vector direction
    service.index_document(
        principal,
        DocumentUpsertRequest(
            document_id="doc-hybrid",
            title="Meilisearch Hybrid RRF Architecture",
            body="Combines BM25 lexical scoring with int8 quantized vector ANN search using RRF.",
            embedding=[0.95, 0.2, 0.1, 0.05],
            metadata={"space": "eng"},
            tags=["search", "hybrid"],
        ),
    )
    # doc-lexical matches lexical strongly but has orthogonal embedding
    service.index_document(
        principal,
        DocumentUpsertRequest(
            document_id="doc-lexical",
            title="BM25 Lexical Scoring Guide",
            body="Pure BM25 lexical tokenization and inverted index scoring for keyword queries.",
            embedding=[0.0, 0.0, 0.1, 0.99],
            metadata={"space": "eng"},
            tags=["lexical"],
        ),
    )
    # doc-vector matches vector closely but lacks lexical query terms
    service.index_document(
        principal,
        DocumentUpsertRequest(
            document_id="doc-vector",
            title="Dense Embedding Space",
            body="Cosine geometry in low-bit integer quantized representations.",
            embedding=[0.96, 0.18, 0.09, 0.04],
            metadata={"space": "research"},
            tags=["vector"],
        ),
    )

    resp, status_code, replayed = service.hybrid_search(
        principal,
        HybridSearchQuery(
            query="BM25 lexical hybrid RRF",
            query_embedding=[0.95, 0.2, 0.1, 0.05],
            top_k=5,
            rrf_k=60,
            mode=SearchMode.HYBRID,
        ),
    )
    assert status_code == 200
    assert replayed is False
    assert resp.mode_used == SearchMode.HYBRID
    assert resp.degraded_mode is False
    assert len(resp.hits) == 3
    # Document strong in BOTH lexical and vector signals ranks #1 under RRF
    assert resp.hits[0].document_id == "doc-hybrid"
    assert resp.hits[0].bm25_rank is not None
    assert resp.hits[0].vector_rank is not None
    assert resp.hits[0].rrf_score > resp.hits[1].rrf_score

    # Metadata filter restricts to space="research"
    filtered_resp, _, _ = service.hybrid_search(
        principal,
        HybridSearchQuery(
            query="quantized",
            query_embedding=[0.95, 0.2, 0.1, 0.05],
            metadata_filters={"space": "research"},
        ),
    )
    assert [h.document_id for h in filtered_resp.hits] == ["doc-vector"]

    # Lexical-only and vector-only modes
    lex_resp, _, _ = service.hybrid_search(
        principal,
        HybridSearchQuery(query="BM25 lexical", mode=SearchMode.LEXICAL),
    )
    assert lex_resp.mode_used == SearchMode.LEXICAL
    assert all(h.vector_score == 0.0 for h in lex_resp.hits)

    vec_resp, _, _ = service.hybrid_search(
        principal,
        HybridSearchQuery(
            query="ignored",
            query_embedding=[0.96, 0.18, 0.09, 0.04],
            mode=SearchMode.VECTOR,
        ),
    )
    assert vec_resp.mode_used == SearchMode.VECTOR
    assert vec_resp.hits[0].document_id in {"doc-vector", "doc-hybrid"}

    # Verify direct RRF formula 1 / (k + rank)
    fused = fuse_rrf(
        {"a": 5.0, "b": 2.0},
        {"b": 0.9, "a": 0.8},
        rrf_k=60,
        lexical_weight=0.5,
        vector_weight=0.5,
    )
    assert len(fused) == 2
    expected_score = round(0.5 * (1.0 / 61.0) + 0.5 * (1.0 / 62.0), 8)
    assert fused[0][1] == expected_score


def test_zero_cross_tenant_leakage_and_idor_403(
    asgi_app: ASGIApp,
    tenant_a_token: str,
    tenant_b_token: str,
) -> None:
    headers_a = {"Authorization": f"Bearer {tenant_a_token}"}
    headers_b = {"Authorization": f"Bearer {tenant_b_token}"}

    # Both tenants index documents with identical search terms and embeddings
    status_a, _, _ = call_asgi(
        asgi_app,
        "POST",
        ENDPOINT_PATH,
        headers=headers_a,
        body={
            "action": "index_document",
            "document": {
                "document_id": "secret-a",
                "title": "Confidential Merger Plan",
                "body": "Project Aurora confidential roadmap for tenant A.",
                "embedding": [1.0, 0.0, 0.0],
            },
        },
    )
    status_b, _, _ = call_asgi(
        asgi_app,
        "POST",
        ENDPOINT_PATH,
        headers=headers_b,
        body={
            "action": "index_document",
            "document": {
                "document_id": "secret-b",
                "title": "Confidential Merger Plan",
                "body": "Project Aurora confidential roadmap for tenant B.",
                "embedding": [1.0, 0.0, 0.0],
            },
        },
    )
    assert status_a == 201
    assert status_b == 201

    # Tenant A search must NEVER return tenant B documents
    search_status, _, search_body = call_asgi(
        asgi_app,
        "POST",
        ENDPOINT_PATH,
        headers=headers_a,
        body={
            "action": "hybrid_search",
            "search": {
                "query": "Confidential Merger Plan Aurora",
                "query_embedding": [1.0, 0.0, 0.0],
                "top_k": 10,
            },
        },
    )
    assert search_status == 200
    search_data = json.loads(search_body)
    assert len(search_data["hits"]) == 1
    assert search_data["hits"][0]["document_id"] == "secret-a"
    assert all(hit["tenant_id"] == "tenant-a" for hit in search_data["hits"])

    # Tenant A creates a sync checkpoint
    chk_status, _, chk_body = call_asgi(
        asgi_app,
        "POST",
        ENDPOINT_PATH,
        headers=headers_a,
        body={
            "action": "sync_checkpoint",
            "checkpoint": {
                "record_id": "chk-tenant-a-001",
                "watermark": "2026-12-18T00:00:00Z",
                "cursor": "offset-100",
                "documents_synced": 100,
            },
        },
    )
    assert chk_status == 201
    assert json.loads(chk_body)["record_id"] == "chk-tenant-a-001"

    # Tenant B attempting IDOR GET, audit verify, or overwrite on Tenant A checkpoint gets HTTP 403
    idor_get_status, _, _ = call_asgi(asgi_app, "GET", f"{ENDPOINT_PATH}/chk-tenant-a-001", headers=headers_b)
    assert idor_get_status == 403

    idor_verify_status, _, _ = call_asgi(asgi_app, "GET", f"{ENDPOINT_PATH}/chk-tenant-a-001/verify", headers=headers_b)
    assert idor_verify_status == 403

    idor_overwrite_status, _, _ = call_asgi(
        asgi_app,
        "POST",
        ENDPOINT_PATH,
        headers=headers_b,
        body={
            "action": "sync_checkpoint",
            "checkpoint": {
                "record_id": "chk-tenant-a-001",
                "watermark": "2026-12-18T01:00:00Z",
                "cursor": "hijack",
                "documents_synced": 999,
            },
        },
    )
    assert idor_overwrite_status == 403


def test_sync_checkpoint_persistence_across_store_reload(
    tmp_db_path: str,
    hmac_secret: str,
) -> None:
    store1 = SQLiteFallbackStateStore(db_path=tmp_db_path)
    adapter1 = MeiliHybridSearchAdapter(store=store1)
    rbac = LocalRBACPolicy(secret=hmac_secret)
    svc1 = HybridSearchAdapterService(store=store1, adapter=adapter1, rbac=rbac)
    sync_token = sign_bearer_token("sync-bot", "tenant-a", ["sync_worker"], hmac_secret)
    principal = rbac.authenticate_header(f"Bearer {sync_token}")

    rec1, code1, _ = svc1.upsert_checkpoint(
        principal,
        SyncCheckpointRequest(
            record_id="chk-persist-1",
            watermark="2026-12-18T00:10:00Z",
            cursor="cur-001",
            documents_synced=42,
        ),
    )
    assert code1 == 201
    assert rec1.documents_synced == 42

    rec2, code2, _ = svc1.upsert_checkpoint(
        principal,
        SyncCheckpointRequest(
            record_id="chk-persist-1",
            watermark="2026-12-18T00:20:00Z",
            cursor="cur-002",
            documents_synced=84,
            status=CheckpointStatus.SYNCING,
        ),
    )
    assert code2 == 200
    assert rec2.cursor == "cur-002"
    store1.close()

    # Reopen SQLite file from disk and verify persisted row
    store2 = SQLiteFallbackStateStore(db_path=tmp_db_path)
    try:
        reloaded = store2.get_checkpoint("chk-persist-1")
        assert reloaded is not None
        assert reloaded["cursor"] == "cur-002"
        assert reloaded["documents_synced"] == 84
        assert reloaded["status"] == CheckpointStatus.SYNCING.value
    finally:
        store2.close()


def test_hybrid_search_p95_sla_under_45ms(
    service: HybridSearchAdapterService,
    rbac_policy: LocalRBACPolicy,
    tenant_a_token: str,
) -> None:
    principal = rbac_policy.authenticate_header(f"Bearer {tenant_a_token}")
    for i in range(60):
        service.index_document(
            principal,
            DocumentUpsertRequest(
                document_id=f"sla-doc-{i}",
                title=f"Architecture Note {i} Hybrid Search Engine",
                body=f"Document {i} discusses Meilisearch BM25 ranking, int8 quantization, and RRF fusion.",
                embedding=[0.1 * ((i % 9) + 1), 0.2 * ((i % 5) + 1), 0.3, 0.4, 0.5, 0.6, 0.7, 0.8],
                tags=["sla", f"batch-{i % 4}"],
            ),
        )

    for q_idx in range(25):
        resp, status_code, _ = service.hybrid_search(
            principal,
            HybridSearchQuery(
                query=f"Hybrid Search Meilisearch BM25 Note {q_idx}",
                query_embedding=[0.5, 0.4, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8],
                top_k=10,
            ),
        )
        assert status_code == 200
        assert resp.sla_met is True
        assert resp.latency_ms < HYBRID_SEARCH_SLA_P95_MS

    metrics = service.get_metrics_snapshot()
    assert metrics.total_searches == 25
    assert metrics.latency_p95_ms < HYBRID_SEARCH_SLA_P95_MS
    assert metrics.sla_breach_count == 0


def test_idempotency_replay_and_409_conflict(
    asgi_app: ASGIApp,
    service: HybridSearchAdapterService,
    tenant_a_token: str,
) -> None:
    payload = {
        "action": "sync_checkpoint",
        "checkpoint": {
            "record_id": "chk-idem-1",
            "watermark": "2026-12-18T00:30:00Z",
            "cursor": "cur-idem-1",
            "documents_synced": 10,
        },
    }
    headers = {
        "Authorization": f"Bearer {tenant_a_token}",
        "Idempotency-Key": "idem-key-123",
    }

    s1, h1, b1 = call_asgi(asgi_app, "POST", ENDPOINT_PATH, headers=headers, body=payload)
    assert s1 == 201
    assert h1.get("x-idempotency-replayed") == "false"

    # Exact replay returns cached response with replayed header
    s2, h2, b2 = call_asgi(asgi_app, "POST", ENDPOINT_PATH, headers=headers, body=payload)
    assert s2 == 201
    assert h2.get("x-idempotency-replayed") == "true"
    assert json.loads(b1) == json.loads(b2)
    assert service.get_metrics_snapshot().idempotency_replays == 1

    # Conflicting payload with same Idempotency-Key returns HTTP 409
    conflicting_payload = {
        "action": "sync_checkpoint",
        "checkpoint": {
            "record_id": "chk-idem-1",
            "watermark": "2026-12-18T00:35:00Z",
            "cursor": "cur-different",
            "documents_synced": 99,
        },
    }
    s3, _, b3 = call_asgi(asgi_app, "POST", ENDPOINT_PATH, headers=headers, body=conflicting_payload)
    assert s3 == 409
    assert json.loads(b3)["error"] == "idempotency_conflict"


def test_audit_chain_verification_and_tamper_detection(
    asgi_app: ASGIApp,
    tmp_db_path: str,
    tenant_a_token: str,
) -> None:
    headers = {"Authorization": f"Bearer {tenant_a_token}"}

    # Create and update checkpoint to build a 2-entry hash chain
    for idx in (1, 2):
        status_code, _, _ = call_asgi(
            asgi_app,
            "POST",
            ENDPOINT_PATH,
            headers=headers,
            body={
                "action": "sync_checkpoint",
                "checkpoint": {
                    "record_id": "chk-audit-1",
                    "watermark": f"2026-12-18T00:0{idx}:00Z",
                    "cursor": f"cur-{idx}",
                    "documents_synced": idx * 10,
                },
            },
        )
        assert status_code in (200, 201)

    v_status, _, v_body = call_asgi(asgi_app, "GET", f"{ENDPOINT_PATH}/chk-audit-1/verify", headers=headers)
    assert v_status == 200
    v_data = json.loads(v_body)
    assert v_data["valid"] is True
    assert v_data["entries_checked"] == 2
    assert v_data["head_hash"] is not None

    # Tamper directly with the SQLite audit table row
    conn = sqlite3.connect(tmp_db_path)
    try:
        conn.execute(
            f"UPDATE {AUDIT_TABLE_NAME} SET payload_hash = ? WHERE record_id = ? AND sequence = 1",
            ("f" * 64, "chk-audit-1"),
        )
        conn.commit()
    finally:
        conn.close()

    t_status, _, t_body = call_asgi(asgi_app, "GET", f"{ENDPOINT_PATH}/chk-audit-1/verify", headers=headers)
    assert t_status == 200
    t_data = json.loads(t_body)
    assert t_data["valid"] is False
    assert t_data["tampered_entry_id"] is not None
    assert "hash verification failed" in str(t_data["reason"]).lower()


def test_degraded_lexical_fallback_and_healthz(
    asgi_app: ASGIApp,
    adapter: MeiliHybridSearchAdapter,
    tenant_a_token: str,
) -> None:
    headers = {"Authorization": f"Bearer {tenant_a_token}"}

    # Index while healthy
    call_asgi(
        asgi_app,
        "POST",
        ENDPOINT_PATH,
        headers=headers,
        body={
            "action": "index_document",
            "document": {
                "document_id": "fallback-doc-1",
                "title": "Disaster Recovery Runbook",
                "body": "SQLite fallback lexical search keeps queries online during Meilisearch outage.",
                "embedding": [0.5, 0.5, 0.5],
            },
        },
    )

    # Simulate Meilisearch/ANN backend outage
    adapter.set_available(False)

    h_status, _, h_body = call_asgi(asgi_app, "GET", f"{ENDPOINT_PATH}/healthz")
    assert h_status == 200
    h_data = json.loads(h_body)
    assert h_data["status"] == "degraded"
    assert h_data["backend_available"] is False
    assert h_data["degraded_mode"] is True
    assert h_data["sqlite_ok"] is True

    # Search falls back to degraded_lexical using SQLite documents
    s_status, _, s_body = call_asgi(
        asgi_app,
        "POST",
        ENDPOINT_PATH,
        headers=headers,
        body={
            "action": "hybrid_search",
            "search": {
                "query": "Disaster Recovery SQLite fallback",
                "query_embedding": [0.5, 0.5, 0.5],
            },
        },
    )
    assert s_status == 200
    s_data = json.loads(s_body)
    assert s_data["degraded_mode"] is True
    assert s_data["mode_used"] == "degraded_lexical"
    assert s_data["hits"][0]["document_id"] == "fallback-doc-1"

    # Checkpoint written during outage records degraded status
    c_status, _, c_body = call_asgi(
        asgi_app,
        "POST",
        ENDPOINT_PATH,
        headers=headers,
        body={
            "action": "sync_checkpoint",
            "checkpoint": {
                "record_id": "chk-degraded-1",
                "watermark": "2026-12-18T00:40:00Z",
                "cursor": "cur-deg-1",
                "documents_synced": 1,
            },
        },
    )
    assert c_status == 201
    c_data = json.loads(c_body)
    assert c_data["degraded_mode"] is True
    assert c_data["status"] == "degraded"


def test_sse_streaming_cloudevents_and_asgi_error_routes(
    asgi_app: ASGIApp,
    tenant_a_token: str,
) -> None:
    headers = {"Authorization": f"Bearer {tenant_a_token}"}

    call_asgi(
        asgi_app,
        "POST",
        ENDPOINT_PATH,
        headers=headers,
        body={
            "action": "sync_checkpoint",
            "checkpoint": {
                "record_id": "chk-sse-1",
                "watermark": "2026-12-18T00:50:00Z",
                "cursor": "cur-sse-1",
                "documents_synced": 5,
            },
        },
    )

    # JSON list checkpoints
    list_status, _, list_body = call_asgi(asgi_app, "GET", ENDPOINT_PATH, headers=headers)
    assert list_status == 200
    list_data = json.loads(list_body)
    assert list_data["feature_id"] == FEATURE_ID
    assert len(list_data["items"]) == 1

    # SSE stream via Accept header
    sse_status, sse_headers, sse_body = call_asgi(
        asgi_app,
        "GET",
        ENDPOINT_PATH,
        headers={**headers, "Accept": "text/event-stream"},
    )
    assert sse_status == 200
    assert "text/event-stream" in sse_headers["content-type"]
    sse_text = sse_body.decode("utf-8")
    assert f"event: {CLOUDEVENT_TYPE}" in sse_text
    assert '"specversion": "1.0"' in sse_text
    assert "chk-sse-1" in sse_text

    # Error routes: 401, 400 invalid JSON, 400 incompatible SemVer, 404, 405
    assert call_asgi(asgi_app, "GET", ENDPOINT_PATH)[0] == 401
    assert call_asgi(asgi_app, "POST", ENDPOINT_PATH, headers=headers, body=b"{bad json")[0] == 400
    assert (
        call_asgi(
            asgi_app,
            "POST",
            ENDPOINT_PATH,
            headers=headers,
            body={"action": "hybrid_search", "contract_version": "2.0.0", "search": {"query": "x"}},
        )[0]
        == 400
    )
    assert call_asgi(asgi_app, "GET", f"{ENDPOINT_PATH}/nonexistent-id", headers=headers)[0] == 404
    assert call_asgi(asgi_app, "GET", f"{ENDPOINT_PATH}/a/b/c", headers=headers)[0] == 404
    assert call_asgi(asgi_app, "DELETE", ENDPOINT_PATH, headers=headers)[0] == 405
    assert call_asgi(asgi_app, "POST", f"{ENDPOINT_PATH}/healthz")[0] == 405


def test_schema_helpers_and_exception_mapping() -> None:
    assert canonical_json({"b": 1, "a": 2}) == '{"a":2,"b":1}'
    assert len(sha256_hex("hello")) == 64
    assert compute_payload_hash({"x": 1}) == compute_payload_hash({"x": 1})

    assert map_exception_to_http(AuthenticationError("bad"))[0] == 401
    assert map_exception_to_http(AuthorizationError("no"))[0] == 403
    assert map_exception_to_http(TenantIsolationError())[0] == 403
    assert map_exception_to_http(NotFoundDomainError("missing"))[0] == 404
    assert map_exception_to_http(IdempotencyConflictError("k"))[0] == 409
    assert map_exception_to_http(ValidationDomainError("invalid"))[0] == 400
    assert map_exception_to_http(BackendUnavailableError())[0] == 503
    assert map_exception_to_http(ValueError("bad val"))[0] == 400
    assert map_exception_to_http(RuntimeError("boom"))[0] == 500

    renderer = ServerSentEventRenderer()
    assert renderer.media_type == "text/event-stream"
    assert renderer.render(None) == b""
    assert renderer.render(b"raw") == b"raw"
    assert renderer.render("line") == b"line"
    assert renderer.render({"k": 1}) == b'data: {"k": 1}\n\n'

    # Exercise default service accessor
    set_default_service(None)
    default_svc = get_default_service()
    assert default_svc.get_health().sqlite_ok is True
    set_default_service(None)

    op = AdapterOperationRequest(action=ActionType.HYBRID_SEARCH, contract_version=CONTRACT_VERSION)
    assert op.search is None


def test_drf_viewset_and_spectacular_schema(
    service: HybridSearchAdapterService,
    tenant_a_token: str,
) -> None:
    django = pytest.importorskip("django")
    pytest.importorskip("rest_framework")
    from django.conf import settings  # noqa: PLC0415

    if not settings.configured:
        settings.configure(
            SECRET_KEY="r07-f14-test-secret",
            DEBUG=True,
            ALLOWED_HOSTS=["*"],
            INSTALLED_APPS=[
                "django.contrib.contenttypes",
                "django.contrib.auth",
                "rest_framework",
            ],
            REST_FRAMEWORK={
                "DEFAULT_SCHEMA_CLASS": "drf_spectacular.openapi.AutoSchema",
                "UNAUTHENTICATED_USER": None,
            },
            MIDDLEWARE=[],
        )
        django.setup()

    reloaded_api = importlib.reload(api_module)
    reloaded_urls = importlib.reload(urls_module)
    assert reloaded_api.DRF_AVAILABLE is True
    assert len(reloaded_urls.urlpatterns) == 4

    from rest_framework.test import APIRequestFactory  # noqa: PLC0415

    factory = APIRequestFactory()
    reloaded_api.set_default_service(service)
    try:
        viewset_cls: Any = reloaded_api.HybridSearchAdapterViewSet
        assert viewset_cls is not None

        # healthz via DRF ViewSet
        health_view = viewset_cls.as_view({"get": "healthz"})
        health_req = factory.get("/healthz/")
        health_resp = health_view(health_req)
        assert health_resp.status_code == 200
        assert health_resp.data["feature_id"] == FEATURE_ID

        # create checkpoint via DRF ViewSet
        create_view = viewset_cls.as_view({"post": "create"})
        create_req = factory.post(
            "/",
            data={
                "action": "sync_checkpoint",
                "checkpoint": {
                    "record_id": "chk-drf-1",
                    "watermark": "2026-12-18T01:00:00Z",
                    "cursor": "drf-cur-1",
                    "documents_synced": 7,
                },
            },
            format="json",
            HTTP_AUTHORIZATION=f"Bearer {tenant_a_token}",
        )
        create_resp = create_view(create_req)
        assert create_resp.status_code == 201
        assert create_resp.data["record_id"] == "chk-drf-1"

        # retrieve & verify via DRF ViewSet
        retrieve_view = viewset_cls.as_view({"get": "retrieve"})
        ret_resp = retrieve_view(
            factory.get("/chk-drf-1/", HTTP_AUTHORIZATION=f"Bearer {tenant_a_token}"),
            record_id="chk-drf-1",
        )
        assert ret_resp.status_code == 200

        verify_view = viewset_cls.as_view({"get": "verify"})
        ver_resp = verify_view(
            factory.get("/chk-drf-1/verify/", HTTP_AUTHORIZATION=f"Bearer {tenant_a_token}"),
            record_id="chk-drf-1",
        )
        assert ver_resp.status_code == 200
        assert ver_resp.data["valid"] is True

        # Optional drf-spectacular OpenAPI schema generation check
        if reloaded_api.SPECTACULAR_AVAILABLE:
            from drf_spectacular.generators import SchemaGenerator  # noqa: PLC0415

            generator = SchemaGenerator(patterns=reloaded_urls.urlpatterns)
            schema = generator.get_schema(request=None, public=True)
            assert isinstance(schema, dict)
            assert "paths" in schema
            assert len(schema["paths"]) >= 1
    finally:
        reloaded_api.set_default_service(None)
        assert time.time() > 0
