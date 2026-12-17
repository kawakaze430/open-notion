from __future__ import annotations

import json
import time
import asyncio
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest

from core.zero_pii.api import DRF_AVAILABLE, SPECTACULAR_AVAILABLE, ASGIApp
from core.zero_pii.auth import LocalRBACPolicy, Permission, Principal, TenantAuthorizationError, extract_bearer_token
from core.zero_pii.contracts import (
    FROZEN_CONTRACTS,
    export_json_schemas,
    generate_openapi_schema,
    validate_semver_compatibility,
)
from core.zero_pii.zero_pii_edge_ingress_scrubbing_adapter import (
    PerTargetCircuitBreakerRegistry,
    SQLiteFallbackStateStore,
    ZeroPiiEdgeScrubbingAdapter,
)
from core.zero_pii.zero_pii_edge_ingress_scrubbing_schema import (
    BASE_ROUTE_PATH,
    DOMAIN_EVENT_TYPE,
    ENTITY_TABLE_NAME,
    QUEUE_TABLE_NAME,
    CircuitState,
    CloudEventEnvelope,
    DeliveryStatus,
    DownstreamTarget,
    IdempotencyConflictError,
    PiiCategory,
    ProviderUnavailableError,
    RecordNotFoundError,
    RedactionMode,
    ScrubbingStatus,
    ScrubIngressRequest,
    canonical_json_bytes,
)
from core.zero_pii.zero_pii_edge_ingress_scrubbing_service import (
    BoundedOTelSpanBuffer,
    LocalFeatureFlagEvaluator,
    ZeroPiiEdgeScrubbingService,
    is_valid_luhn,
)


async def _call_asgi(
    app: ASGIApp,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes = b"",
    query_string: str = "",
) -> tuple[int, dict[str, str], bytes]:
    raw_headers = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in (headers or {}).items()]
    scope: dict[str, Any] = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "path": path,
        "query_string": query_string.encode("latin-1"),
        "headers": raw_headers,
    }
    body_sent = False

    async def receive() -> dict[str, Any]:
        nonlocal body_sent
        if not body_sent:
            body_sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    status_code = 500
    response_headers: dict[str, str] = {}
    response_chunks: list[bytes] = []

    async def send(message: dict[str, Any]) -> None:
        nonlocal status_code
        if message["type"] == "http.response.start":
            status_code = int(message["status"])
            for hk, hv in message.get("headers", []):
                response_headers[hk.decode("latin-1").lower()] = hv.decode("latin-1")
        elif message["type"] == "http.response.body":
            chunk = message.get("body", b"")
            if chunk:
                response_chunks.append(bytes(chunk))

    await app(scope, receive, send)
    return status_code, response_headers, b"".join(response_chunks)


def _run_asgi(
    app: ASGIApp,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
    raw_body: bytes | None = None,
    query_string: str = "",
) -> tuple[int, dict[str, str], bytes]:
    payload_bytes = (
        raw_body if raw_body is not None else (canonical_json_bytes(json_body) if json_body is not None else b"")
    )
    return asyncio.run(
        _call_asgi(
            app,
            method,
            path,
            headers=headers,
            body=payload_bytes,
            query_string=query_string,
        )
    )


class _FailingPrimaryStore:
    def upsert_state(self, record: dict[str, Any]) -> None:
        del record
        raise RuntimeError("Primary database connection refused")

    def get_by_id(self, tenant_id: str, record_id: str) -> dict[str, Any] | None:
        del tenant_id, record_id
        raise RuntimeError("Primary database connection refused")

    def get_by_idempotency_key(
        self,
        tenant_id: str,
        idempotency_key: str,
    ) -> dict[str, Any] | None:
        del tenant_id, idempotency_key
        raise RuntimeError("Primary database connection refused")

    def list_by_tenant(
        self,
        tenant_id: str,
        limit: int = 50,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        del tenant_id, limit, offset
        raise RuntimeError("Primary database connection refused")


# ---------------------------------------------------------------------------
# FR01: Idempotency create / replay / 409 conflict / cross-tenant isolation
# ---------------------------------------------------------------------------


def test_fr01_idempotency_create_replay_conflict_and_cross_tenant(
    service: ZeroPiiEdgeScrubbingService,
) -> None:
    req = ScrubIngressRequest(
        payload={"event": "signup", "email": "user@example.com"},
        targets=[
            DownstreamTarget(
                target_id="webhook-analytics",
                endpoint_url="https://analytics.example.internal/events",
            )
        ],
    )
    first, status1 = service.execute_scrub_and_dispatch(
        tenant_id="tenant-a",
        idempotency_key="idem-fr01-001",
        request=req,
    )
    assert status1 == 201
    assert first.replayed is False
    assert first.status == ScrubbingStatus.COMPLETED

    replay, status2 = service.execute_scrub_and_dispatch(
        tenant_id="tenant-a",
        idempotency_key="idem-fr01-001",
        request=req,
    )
    assert status2 == 200
    assert replay.replayed is True
    assert replay.id == first.id
    assert replay.audit_checksum == first.audit_checksum

    modified_req = ScrubIngressRequest(
        payload={"event": "signup", "email": "different@example.com"},
    )
    with pytest.raises(IdempotencyConflictError) as exc_info:
        service.execute_scrub_and_dispatch(
            tenant_id="tenant-a",
            idempotency_key="idem-fr01-001",
            request=modified_req,
        )
    assert exc_info.value.status_code == 409
    assert exc_info.value.error_code == "OWN14_IDEMPOTENCY_CONFLICT"

    # Cross-tenant isolation: same idempotency_key in tenant-b creates a separate record
    other_tenant_rec, status3 = service.execute_scrub_and_dispatch(
        tenant_id="tenant-b",
        idempotency_key="idem-fr01-001",
        request=req,
    )
    assert status3 == 201
    assert other_tenant_rec.id != first.id
    assert other_tenant_rec.tenant_id == "tenant-b"

    with pytest.raises(RecordNotFoundError):
        service.get_record("tenant-b", first.id)


# ---------------------------------------------------------------------------
# Deterministic Zero-PII Scrubber & Zero Raw PII in SQLite
# ---------------------------------------------------------------------------


def test_pii_scrubbing_all_categories_and_zero_raw_pii_persisted(
    service: ZeroPiiEdgeScrubbingService,
    tmp_db_path: Path,
) -> None:
    raw_email = "alice.smith@example.com"
    raw_phone = "+1-415-555-0199"
    raw_ssn = "123-45-6789"
    raw_valid_cc = "4532-0151-1283-0366"
    raw_invalid_luhn = "4532-0151-1283-0367"
    raw_ipv4 = "192.168.10.42"
    raw_ipv6 = "2001:0db8:85a3:0000:0000:8a2e:0370:7334"
    raw_bearer = "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload123"
    raw_api_key = "sk_live_9876543210abcdef1234"

    assert is_valid_luhn(raw_valid_cc) is True
    assert is_valid_luhn(raw_invalid_luhn) is False

    req = ScrubIngressRequest(
        payload={
            "user": {
                "email": raw_email,
                "phone": raw_phone,
                "ssn": raw_ssn,
                "timestamp": "12:34:56",
            },
            "billing": {
                "cards": [
                    {"number": raw_valid_cc, "non_luhn_ref": raw_invalid_luhn},
                ]
            },
            "network": {
                "client_ipv4": raw_ipv4,
                "client_ipv6": raw_ipv6,
            },
            "headers": {
                "Authorization": raw_bearer,
                "x_api_key": raw_api_key,
            },
        },
        redaction_mode=RedactionMode.REDACT,
        targets=[
            DownstreamTarget(
                target_id="downstream-siem",
                endpoint_url="https://siem.example.internal/ingest",
            )
        ],
    )

    record, status_code = service.execute_scrub_and_dispatch(
        tenant_id="tenant-a",
        idempotency_key="idem-pii-all-001",
        request=req,
    )
    assert status_code == 201
    report = record.scrubbing_report
    assert report.total_redactions == 8
    assert report.counts_by_category[PiiCategory.EMAIL.value] == 1
    assert report.counts_by_category[PiiCategory.PHONE.value] == 1
    assert report.counts_by_category[PiiCategory.SSN.value] == 1
    assert report.counts_by_category[PiiCategory.CREDIT_CARD.value] == 1
    assert report.counts_by_category[PiiCategory.IPV4.value] == 1
    assert report.counts_by_category[PiiCategory.IPV6.value] == 1
    assert report.counts_by_category[PiiCategory.BEARER_TOKEN.value] == 1
    assert report.counts_by_category[PiiCategory.API_KEY.value] == 1
    assert "$.user.email" in report.redacted_paths
    assert "$.billing.cards[0].number" in report.redacted_paths

    # Non-PII timestamp and non-Luhn reference must stay intact
    assert record.scrubbed_payload["user"]["timestamp"] == "12:34:56"
    assert record.scrubbed_payload["billing"]["cards"][0]["non_luhn_ref"] == raw_invalid_luhn

    # Verify ZERO raw PII exists anywhere in SQLite state table or delivery queue
    raw_secrets = [
        raw_email,
        raw_phone,
        raw_ssn,
        raw_valid_cc,
        raw_ipv4,
        raw_ipv6,
        raw_bearer,
        raw_api_key,
    ]
    conn = sqlite3.connect(str(tmp_db_path))
    try:
        state_rows = conn.execute(f"SELECT payload_json FROM {ENTITY_TABLE_NAME}").fetchall()
        queue_rows = conn.execute(f"SELECT event_json FROM {QUEUE_TABLE_NAME}").fetchall()
    finally:
        conn.close()

    assert len(state_rows) == 1
    assert len(queue_rows) == 1
    combined_db_dump = state_rows[0][0] + queue_rows[0][0]
    for secret in raw_secrets:
        assert secret not in combined_db_dump


def test_pii_pseudonymization_mode_is_deterministic_per_tenant(
    service: ZeroPiiEdgeScrubbingService,
) -> None:
    req = ScrubIngressRequest(
        payload={"contact": "bob@example.org", "backup": "bob@example.org"},
        redaction_mode=RedactionMode.PSEUDONYMIZE,
    )
    rec_a, _ = service.execute_scrub_and_dispatch(
        tenant_id="tenant-a",
        idempotency_key="idem-pseudo-a",
        request=req,
    )
    rec_b, _ = service.execute_scrub_and_dispatch(
        tenant_id="tenant-b",
        idempotency_key="idem-pseudo-b",
        request=req,
    )
    val_a1 = rec_a.scrubbed_payload["contact"]
    val_a2 = rec_a.scrubbed_payload["backup"]
    val_b1 = rec_b.scrubbed_payload["contact"]
    assert val_a1.startswith("PSEUDO_EMAIL_")
    assert val_a1 == val_a2
    assert val_a1 != val_b1


# ---------------------------------------------------------------------------
# Per-Target Circuit-Breaker Isolation & Single-Probe HALF_OPEN
# ---------------------------------------------------------------------------


def test_per_target_circuit_breaker_isolation_and_single_probe_half_open(
    tmp_db_path: Path,
) -> None:
    now = [100.0]

    def fake_clock() -> float:
        return now[0]

    registry = PerTargetCircuitBreakerRegistry(
        failure_threshold=5,
        window_seconds=30.0,
        probe_seconds=15.0,
        clock=fake_clock,
    )
    delivered_to: list[str] = []

    def dispatcher(
        target: DownstreamTarget,
        cloud_event: CloudEventEnvelope,
        delivery_key: str,
        timeout_seconds: float,
    ) -> None:
        del cloud_event, delivery_key, timeout_seconds
        if target.target_id == "target-a":
            raise ProviderUnavailableError("target-a down")
        delivered_to.append(target.target_id)

    store = SQLiteFallbackStateStore(tmp_db_path)
    try:
        adapter = ZeroPiiEdgeScrubbingAdapter(
            fallback_store=store,
            circuit_registry=registry,
            webhook_dispatcher=dispatcher,
            max_retries=1,
            base_backoff_seconds=0.0,
            clock=fake_clock,
        )
        svc = ZeroPiiEdgeScrubbingService(adapter=adapter)
        target_a = DownstreamTarget(
            target_id="target-a",
            endpoint_url="https://target-a.example.internal/hook",
        )
        target_b = DownstreamTarget(
            target_id="target-b",
            endpoint_url="https://target-b.example.internal/hook",
        )

        # Trip target-a circuit with 5 failures while target-b keeps succeeding
        for idx in range(5):
            rec, _ = svc.execute_scrub_and_dispatch(
                tenant_id="tenant-a",
                idempotency_key=f"cb-trip-{idx}",
                request=ScrubIngressRequest(
                    payload={"seq": idx},
                    targets=[target_a, target_b],
                    allow_degraded_fallback=True,
                ),
            )
            assert rec.status == ScrubbingStatus.DEGRADED_COMPLETED
            by_target = {d.target_id: d for d in rec.deliveries}
            assert by_target["target-a"].status == DeliveryStatus.DEGRADED_QUEUED
            assert by_target["target-b"].status == DeliveryStatus.DELIVERED

        assert registry.get_state("target-a") == CircuitState.OPEN
        assert registry.get_state("target-b") == CircuitState.CLOSED
        assert len(delivered_to) == 5

        # While OPEN, target-a is rejected without calling dispatcher; target-b still succeeds
        assert registry.allow_request("target-a") is False
        assert registry.allow_request("target-b") is True

        # Advance past 15s probe window -> single-probe HALF_OPEN
        now[0] += 16.0
        assert registry.get_state("target-a") == CircuitState.HALF_OPEN
        assert registry.allow_request("target-a") is True
        # Second concurrent probe MUST be rejected while first probe is in flight
        assert registry.allow_request("target-a") is False

        # Probe failure re-opens circuit
        assert registry.record_failure("target-a") == CircuitState.OPEN
        assert registry.allow_request("target-a") is False

        # Advance again and succeed probe -> closes circuit
        now[0] += 16.0
        assert registry.allow_request("target-a") is True
        assert registry.record_success("target-a") == CircuitState.CLOSED
    finally:
        store.close()


# ---------------------------------------------------------------------------
# Zero Duplicate Side Effects Under Retry
# ---------------------------------------------------------------------------


def test_zero_duplicate_deliveries_under_retry_and_redelivery(
    tmp_db_path: Path,
) -> None:
    call_count = 0

    def flaky_then_ok_dispatcher(
        target: DownstreamTarget,
        cloud_event: CloudEventEnvelope,
        delivery_key: str,
        timeout_seconds: float,
    ) -> None:
        nonlocal call_count
        del target, cloud_event, delivery_key, timeout_seconds
        call_count += 1
        if call_count == 1:
            raise ProviderUnavailableError("transient network blip")

    store = SQLiteFallbackStateStore(tmp_db_path)
    try:
        adapter = ZeroPiiEdgeScrubbingAdapter(
            fallback_store=store,
            webhook_dispatcher=flaky_then_ok_dispatcher,
            max_retries=3,
            base_backoff_seconds=0.0,
        )
        svc = ZeroPiiEdgeScrubbingService(adapter=adapter)
        target = DownstreamTarget(
            target_id="billing-hook",
            endpoint_url="https://billing.example.internal/events",
        )
        rec, status_code = svc.execute_scrub_and_dispatch(
            tenant_id="tenant-a",
            idempotency_key="idem-retry-001",
            request=ScrubIngressRequest(
                payload={"amount": 99},
                targets=[target],
            ),
        )
        assert status_code == 201
        assert rec.deliveries[0].status == DeliveryStatus.DELIVERED
        assert rec.deliveries[0].attempts == 2
        assert call_count == 2

        # Re-invoking dispatch_to_target for the same record + target executes 0 extra calls
        second_result = adapter.dispatch_to_target(
            tenant_id="tenant-a",
            record_id=rec.id,
            target=target,
            cloud_event=rec.cloud_event,
        )
        assert second_result.status == DeliveryStatus.DELIVERED
        assert call_count == 2
    finally:
        store.close()


# ---------------------------------------------------------------------------
# FR03: Chained SHA-256 Audit Checksum & Tamper Detection + Fallback / 503
# ---------------------------------------------------------------------------


def test_fr03_sha256_audit_chain_and_tamper_detection(
    service: ZeroPiiEdgeScrubbingService,
    tmp_db_path: Path,
) -> None:
    rec, _ = service.execute_scrub_and_dispatch(
        tenant_id="tenant-a",
        idempotency_key="idem-audit-001",
        request=ScrubIngressRequest(payload={"note": "hello@example.com"}),
    )
    assert [t.to_status for t in rec.audit_trail] == [
        ScrubbingStatus.PENDING.value,
        ScrubbingStatus.SCRUBBING.value,
        ScrubbingStatus.ENQUEUED.value,
        ScrubbingStatus.COMPLETED.value,
    ]
    verified = service.verify_record_integrity("tenant-a", rec.id)
    assert verified.valid is True
    assert verified.transitions_verified == 4
    assert verified.expected_checksum == rec.audit_checksum

    # Tamper with payload_json in SQLite directly
    conn = sqlite3.connect(str(tmp_db_path))
    try:
        row = conn.execute(
            f"SELECT payload_json FROM {ENTITY_TABLE_NAME} WHERE id = ?",
            (rec.id,),
        ).fetchone()
        assert row is not None
        tampered = json.loads(row[0])
        tampered["scrubbed_payload"]["note"] = "TAMPERED"
        conn.execute(
            f"UPDATE {ENTITY_TABLE_NAME} SET payload_json = ? WHERE id = ?",
            (json.dumps(tampered), rec.id),
        )
        conn.commit()
    finally:
        conn.close()

    tamper_check = service.verify_record_integrity("tenant-a", rec.id)
    assert tamper_check.valid is False
    assert tamper_check.reason is not None


def test_fr03_sqlite_fallback_under_500ms_and_strict_503_mode(
    tmp_db_path: Path,
) -> None:
    store = SQLiteFallbackStateStore(tmp_db_path)
    try:
        adapter = ZeroPiiEdgeScrubbingAdapter(
            fallback_store=store,
            primary_store=_FailingPrimaryStore(),
            base_backoff_seconds=0.0,
        )
        svc = ZeroPiiEdgeScrubbingService(adapter=adapter)

        t0 = time.perf_counter()
        degraded_rec, status_code = svc.execute_scrub_and_dispatch(
            tenant_id="tenant-a",
            idempotency_key="idem-fallback-ok",
            request=ScrubIngressRequest(
                payload={"email": "ops@example.com"},
                allow_degraded_fallback=True,
            ),
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert status_code == 201
        assert degraded_rec.status == ScrubbingStatus.DEGRADED_COMPLETED
        assert degraded_rec.degraded is True
        assert elapsed_ms < 500.0
        assert svc.verify_record_integrity("tenant-a", degraded_rec.id).valid is True

        # Strict mode raises 503 OWN14_PROVIDER_UNAVAILABLE
        with pytest.raises(ProviderUnavailableError) as exc_info:
            svc.execute_scrub_and_dispatch(
                tenant_id="tenant-a",
                idempotency_key="idem-fallback-strict",
                request=ScrubIngressRequest(
                    payload={"email": "ops@example.com"},
                    allow_degraded_fallback=False,
                ),
            )
        assert exc_info.value.status_code == 503
        assert exc_info.value.error_code == "OWN14_PROVIDER_UNAVAILABLE"
    finally:
        store.close()


# ---------------------------------------------------------------------------
# SES-3: BoundedOTelSpanBuffer(1000) & LocalFeatureFlagEvaluator (4 flags)
# ---------------------------------------------------------------------------


def test_ses3_otel_buffer_cap_and_local_feature_flags() -> None:
    buf = BoundedOTelSpanBuffer(maxlen=1000)
    for idx in range(1200):
        buf.record_span(
            name=f"span-{idx}",
            status="OK",
            duration_ms=1.25,
            attributes={"seq": idx},
        )
    assert buf.size() == 1000
    snap = buf.snapshot()
    assert len(snap) == 1000
    assert snap[0]["name"] == "span-200"
    assert snap[-1]["name"] == "span-1199"

    flags = LocalFeatureFlagEvaluator()
    all_flags = flags.evaluate_all()
    assert len(all_flags) == 4
    assert all(val is True for val in all_flags.values())
    flags.set_override("zero_pii.enable_sse_streaming", False)
    assert flags.is_enabled("zero_pii.enable_sse_streaming") is False


# ---------------------------------------------------------------------------
# Auth & RBAC Tests
# ---------------------------------------------------------------------------


def test_auth_bearer_extraction_and_rbac_hashing() -> None:
    assert extract_bearer_token(None) is None
    assert extract_bearer_token("Basic abc123") is None
    assert extract_bearer_token("Bearer   my-secret-token  ") == "my-secret-token"

    policy = LocalRBACPolicy()
    principal = Principal(
        subject="user-1",
        tenant_id="tenant-x",
        roles=("operator",),
        permissions=frozenset({Permission.INGRESS_READ}),
    )
    token_hash = policy.register_token("raw-tok-1", principal)
    assert token_hash != "raw-tok-1"
    assert len(token_hash) == 64

    authed = policy.authenticate("raw-tok-1")
    assert authed.subject == "user-1"

    with pytest.raises(TenantAuthorizationError) as exc_401:
        policy.authenticate("wrong-token")
    assert exc_401.value.status_code == 401

    with pytest.raises(TenantAuthorizationError) as exc_403:
        policy.authorize(authed, Permission.INGRESS_WRITE)
    assert exc_403.value.status_code == 403


# ---------------------------------------------------------------------------
# ASGI Endpoint Tests (201/200/409/422/401/403/404/SSE/healthz)
# ---------------------------------------------------------------------------


def test_asgi_full_lifecycle_status_codes_and_sse(
    asgi_app: ASGIApp,
    tenant_a_token: str,
    readonly_token: str,
) -> None:
    # healthz -> 200
    st, _, body = _run_asgi(asgi_app, "GET", f"{BASE_ROUTE_PATH}/healthz")
    assert st == 200
    health_data = json.loads(body.decode("utf-8"))
    assert health_data["status"] == "ok"
    assert len(health_data["feature_flags"]) == 4

    # 401 missing token
    st, _, _ = _run_asgi(
        asgi_app,
        "POST",
        BASE_ROUTE_PATH,
        headers={"Idempotency-Key": "k-401"},
        json_body={"payload": {"a": 1}},
    )
    assert st == 401

    # 403 insufficient permission (readonly token trying POST)
    st, _, _ = _run_asgi(
        asgi_app,
        "POST",
        BASE_ROUTE_PATH,
        headers={
            "Authorization": f"Bearer {readonly_token}",
            "Idempotency-Key": "k-403",
        },
        json_body={"payload": {"a": 1}},
    )
    assert st == 403

    # 403 cross-tenant X-Tenant-Id header
    st, _, _ = _run_asgi(
        asgi_app,
        "POST",
        BASE_ROUTE_PATH,
        headers={
            "Authorization": f"Bearer {tenant_a_token}",
            "X-Tenant-Id": "tenant-b",
            "Idempotency-Key": "k-403-tenant",
        },
        json_body={"payload": {"a": 1}},
    )
    assert st == 403

    # 422 missing Idempotency-Key header
    st, _, _ = _run_asgi(
        asgi_app,
        "POST",
        BASE_ROUTE_PATH,
        headers={"Authorization": f"Bearer {tenant_a_token}"},
        json_body={"payload": {"a": 1}},
    )
    assert st == 422

    # 422 extra forbidden field in strict Pydantic v2 schema
    st, _, _ = _run_asgi(
        asgi_app,
        "POST",
        BASE_ROUTE_PATH,
        headers={
            "Authorization": f"Bearer {tenant_a_token}",
            "Idempotency-Key": "k-422-schema",
        },
        json_body={"payload": {"a": 1}, "unexpected_field": True},
    )
    assert st == 422

    # 201 create
    req_body = {"payload": {"email": "edge@example.com"}}
    st, _, body = _run_asgi(
        asgi_app,
        "POST",
        BASE_ROUTE_PATH,
        headers={
            "Authorization": f"Bearer {tenant_a_token}",
            "Idempotency-Key": "k-asgi-001",
        },
        json_body=req_body,
    )
    assert st == 201
    created = json.loads(body.decode("utf-8"))
    record_id = created["id"]
    assert created["scrubbed_payload"]["email"] == "[REDACTED:EMAIL]"
    assert created["cloud_event"]["type"] == DOMAIN_EVENT_TYPE

    # 200 identical replay
    st, _, body = _run_asgi(
        asgi_app,
        "POST",
        BASE_ROUTE_PATH,
        headers={
            "Authorization": f"Bearer {tenant_a_token}",
            "Idempotency-Key": "k-asgi-001",
        },
        json_body=req_body,
    )
    assert st == 200
    assert json.loads(body.decode("utf-8"))["replayed"] is True

    # 409 conflict
    st, _, body = _run_asgi(
        asgi_app,
        "POST",
        BASE_ROUTE_PATH,
        headers={
            "Authorization": f"Bearer {tenant_a_token}",
            "Idempotency-Key": "k-asgi-001",
        },
        json_body={"payload": {"email": "other@example.com"}},
    )
    assert st == 409
    assert json.loads(body.decode("utf-8"))["error_code"] == "OWN14_IDEMPOTENCY_CONFLICT"

    # GET detail & verify -> 200; unknown -> 404
    st, _, body = _run_asgi(
        asgi_app,
        "GET",
        f"{BASE_ROUTE_PATH}/{record_id}",
        headers={"Authorization": f"Bearer {tenant_a_token}"},
    )
    assert st == 200
    assert json.loads(body.decode("utf-8"))["id"] == record_id

    st, _, body = _run_asgi(
        asgi_app,
        "GET",
        f"{BASE_ROUTE_PATH}/{record_id}/verify",
        headers={"Authorization": f"Bearer {tenant_a_token}"},
    )
    assert st == 200
    assert json.loads(body.decode("utf-8"))["valid"] is True

    st, _, _ = _run_asgi(
        asgi_app,
        "GET",
        f"{BASE_ROUTE_PATH}/zpii_nonexistent",
        headers={"Authorization": f"Bearer {tenant_a_token}"},
    )
    assert st == 404

    # GET list -> 200
    st, _, body = _run_asgi(
        asgi_app,
        "GET",
        BASE_ROUTE_PATH,
        headers={"Authorization": f"Bearer {tenant_a_token}"},
    )
    assert st == 200
    assert len(json.loads(body.decode("utf-8"))["items"]) >= 1

    # SSE stream via Accept: text/event-stream
    st, resp_headers, body = _run_asgi(
        asgi_app,
        "POST",
        BASE_ROUTE_PATH,
        headers={
            "Authorization": f"Bearer {tenant_a_token}",
            "Idempotency-Key": "k-asgi-sse-001",
            "Accept": "text/event-stream",
        },
        json_body={"payload": {"ip": "10.0.0.1"}},
    )
    assert st == 200
    assert "text/event-stream" in resp_headers["content-type"]
    sse_text = body.decode("utf-8")
    assert "event: progress" in sse_text
    assert f"event: {DOMAIN_EVENT_TYPE}" in sse_text
    assert "[REDACTED:IPV4]" in sse_text


# ---------------------------------------------------------------------------
# Throughput / Dispatch-Lag SLA Benchmark & 10-Thread Concurrency Race
# ---------------------------------------------------------------------------


def test_sla_throughput_and_dispatch_lag_under_1500ms(
    service: ZeroPiiEdgeScrubbingService,
) -> None:
    target = DownstreamTarget(
        target_id="sla-sink",
        endpoint_url="https://sink.example.internal/events",
    )
    max_lag_ms = 0.0
    for idx in range(50):
        rec, status_code = service.execute_scrub_and_dispatch(
            tenant_id="tenant-a",
            idempotency_key=f"sla-batch-{idx}",
            request=ScrubIngressRequest(
                payload={
                    "idx": idx,
                    "email": f"user{idx}@example.com",
                    "ip": f"10.0.1.{idx % 250 + 1}",
                },
                targets=[target],
            ),
        )
        assert status_code == 201
        max_lag_ms = max(max_lag_ms, rec.dispatch_lag_ms)

    assert max_lag_ms < 1500.0


def test_ten_thread_concurrency_race_zero_duplicate_side_effects(
    service: ZeroPiiEdgeScrubbingService,
    delivered_events: list[tuple[str, str, CloudEventEnvelope]],
) -> None:
    barrier = threading.Barrier(10)
    req = ScrubIngressRequest(
        payload={"email": "race@example.com", "ssn": "123-45-6789"},
        targets=[
            DownstreamTarget(
                target_id="race-target",
                endpoint_url="https://race.example.internal/hook",
            )
        ],
    )

    def _worker() -> tuple[str, int, bool]:
        barrier.wait(timeout=5.0)
        rec, code = service.execute_scrub_and_dispatch(
            tenant_id="tenant-a",
            idempotency_key="idem-race-10-threads",
            request=req,
        )
        return rec.id, code, rec.replayed

    with ThreadPoolExecutor(max_workers=10) as pool:
        results = list(pool.map(lambda _: _worker(), range(10)))

    record_ids = {r[0] for r in results}
    statuses = [r[1] for r in results]
    assert len(record_ids) == 1
    assert statuses.count(201) == 1
    assert statuses.count(200) == 9
    assert len(delivered_events) == 1


# ---------------------------------------------------------------------------
# OWN-14 Contracts & OpenAPI / JSON Schemas / SemVer
# ---------------------------------------------------------------------------


def test_own14_contracts_openapi_json_schemas_and_semver() -> None:
    assert FROZEN_CONTRACTS["ownership_domain"] == "OWN-14"
    assert FROZEN_CONTRACTS["freeze_window"] == "Q1-27"
    assert "contracts.telemetry.otel.v1" in FROZEN_CONTRACTS["contracts"]
    assert "contracts.flags.eval.v1" in FROZEN_CONTRACTS["contracts"]

    openapi = generate_openapi_schema()
    assert openapi["openapi"] == "3.1.0"
    assert BASE_ROUTE_PATH in openapi["paths"]
    assert "ScrubIngressRequest" in openapi["components"]["schemas"]

    schemas = export_json_schemas()
    assert "ScrubRecordResponse" in schemas
    assert "CloudEventEnvelope" in schemas

    assert validate_semver_compatibility("1.0.0", "1.0.0") is True
    assert validate_semver_compatibility("1.0.0", "1.2.3") is True
    assert validate_semver_compatibility("1.2.0", "1.1.9") is False
    assert validate_semver_compatibility("1.0.0", "2.0.0") is False
    with pytest.raises(ValueError):
        validate_semver_compatibility("1.0", "1.0.0")


# ---------------------------------------------------------------------------
# SES-5: DRF ViewSet, ServerSentEventRenderer & drf-spectacular Schema Tests
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not DRF_AVAILABLE, reason="DRF/Django not available in environment")
def test_drf_viewset_and_sse_renderer_error_handling(
    service: ZeroPiiEdgeScrubbingService,
    rbac_policy: LocalRBACPolicy,
    tenant_a_token: str,
) -> None:
    from rest_framework.response import Response as DRFResponse  # noqa: PLC0415
    from rest_framework.test import APIRequestFactory  # noqa: PLC0415

    from core.zero_pii.api import ServerSentEventRenderer, ZeroPiiEdgeScrubbingViewSet  # noqa: PLC0415
    from core.zero_pii.urls import urlpatterns  # noqa: PLC0415

    assert len(urlpatterns) == 3

    renderer = ServerSentEventRenderer()
    err_response = DRFResponse({"error_code": "OWN14_VALIDATION_ERROR"}, status=422)
    rendered_err = renderer.render(
        {"error_code": "OWN14_VALIDATION_ERROR"},
        renderer_context={"response": err_response},
    )
    assert rendered_err.startswith(b"event: error\n")

    ok_response = DRFResponse({"ok": True}, status=200)
    rendered_ok = renderer.render(
        {"ok": True},
        renderer_context={"response": ok_response},
    )
    assert f"event: {DOMAIN_EVENT_TYPE}\n".encode() in rendered_ok

    class _BoundViewSet(ZeroPiiEdgeScrubbingViewSet):
        pass

    _BoundViewSet.service = service
    _BoundViewSet.rbac_policy = rbac_policy

    factory = APIRequestFactory()
    post_view = _BoundViewSet.as_view({"post": "create", "get": "list"})
    detail_view = _BoundViewSet.as_view({"get": "retrieve"})
    health_view = _BoundViewSet.as_view({"get": "healthz"})

    req = factory.post(
        "/",
        data={"payload": {"email": "drf@example.com"}},
        format="json",
        HTTP_AUTHORIZATION=f"Bearer {tenant_a_token}",
        HTTP_IDEMPOTENCY_KEY="drf-idem-001",
    )
    resp = post_view(req)
    assert resp.status_code == 201
    created_id = resp.data["id"]
    assert resp.data["scrubbed_payload"]["email"] == "[REDACTED:EMAIL]"

    get_req = factory.get(
        f"/{created_id}/",
        HTTP_AUTHORIZATION=f"Bearer {tenant_a_token}",
    )
    get_resp = detail_view(get_req, pk=created_id)
    assert get_resp.status_code == 200
    assert get_resp.data["id"] == created_id

    health_resp = health_view(factory.get("/healthz/"))
    assert health_resp.status_code == 200
    assert health_resp.data["status"] == "ok"


@pytest.mark.skipif(
    not (DRF_AVAILABLE and SPECTACULAR_AVAILABLE),
    reason="DRF and drf-spectacular not both available",
)
def test_drf_spectacular_schema_generation() -> None:
    from drf_spectacular.generators import SchemaGenerator  # noqa: PLC0415

    generator = SchemaGenerator()
    schema = generator.get_schema(request=None, public=True)
    assert schema is not None
    assert "paths" in schema
