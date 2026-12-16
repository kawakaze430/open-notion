from __future__ import annotations

import time
import sqlite3
from pathlib import Path

import pytest

from core.clickhouse.clickhouse_s3_cold_storage_tiering_adapter import (
    CircuitBreaker,
    CircuitState,
    ClickHouseS3TieringAdapter,
    SignedWebhookDispatcher,
    SQLiteFallbackStateStore,
    validate_webhook_url,
)
from core.clickhouse.clickhouse_s3_cold_storage_tiering_schema import (
    DOMAIN_EVENT_TYPE,
    DomainEventEnvelope,
    OpenNotionCoreF04StateRecord,
    ProviderUnavailableError,
    StateStatus,
    StateTransitionRecord,
    TieringAnalysisRequest,
    compute_audit_checksum,
    compute_sha256_hex,
)
from core.clickhouse.clickhouse_s3_cold_storage_tiering_service import (
    GENESIS_AUDIT_CHECKSUM,
    ClickHouseS3TieringService,
)


def _make_record(
    *,
    record_id: str,
    tenant_id: str = "tenant-alpha",
    idempotency_key: str = "idem-rec-1",
) -> OpenNotionCoreF04StateRecord:
    payload_sha = compute_sha256_hex(f"{tenant_id}:{idempotency_key}")
    checksum = compute_audit_checksum(
        tenant_id=tenant_id,
        idempotency_key=idempotency_key,
        status=StateStatus.COMPLETED,
        payload_sha256=payload_sha,
        previous_audit_checksum=GENESIS_AUDIT_CHECKSUM,
        version=1,
    )
    return OpenNotionCoreF04StateRecord(
        id=record_id,
        tenant_id=tenant_id,
        idempotency_key=idempotency_key,
        status=StateStatus.COMPLETED,
        payload_json={"marker": record_id},
        payload_sha256=payload_sha,
        audit_checksum=checksum,
        previous_audit_checksum=GENESIS_AUDIT_CHECKSUM,
        version=1,
        degraded_fallback_used=False,
        correlation_id="corr-test",
        transitions=[
            StateTransitionRecord(
                from_status=None,
                to_status=StateStatus.COMPLETED,
                timestamp="2026-12-16T00:00:00Z",
                previous_audit_checksum=GENESIS_AUDIT_CHECKSUM,
                audit_checksum=checksum,
                reason="test_record",
            )
        ],
        created_at="2026-12-16T00:00:00Z",
        updated_at="2026-12-16T00:00:00Z",
    )


def _make_event(
    *,
    event_id: str = "evt-001",
    tenant_id: str = "tenant-alpha",
) -> DomainEventEnvelope:
    return DomainEventEnvelope(
        id=event_id,
        type=DOMAIN_EVENT_TYPE,
        subject=f"tenant/{tenant_id}/record/f04-1",
        time="2026-12-16T00:00:00Z",
        tenant_id=tenant_id,
        correlation_id="corr-evt-001",
        audit_checksum="a" * 64,
        data={"status": "completed"},
    )


class _FlakyPrimaryBackend:
    def __init__(self, fail_times: int = 2) -> None:
        self._remaining_failures = fail_times
        self.attempts = 0
        self.records: dict[str, OpenNotionCoreF04StateRecord] = {}
        self.events: list[DomainEventEnvelope] = []

    def _maybe_fail(self) -> None:
        self.attempts += 1
        if self._remaining_failures > 0:
            self._remaining_failures -= 1
            raise TimeoutError("transient primary clickhouse pool timeout")

    def upsert_record(
        self,
        record: OpenNotionCoreF04StateRecord,
    ) -> OpenNotionCoreF04StateRecord:
        self._maybe_fail()
        self.records[record.id] = record
        return record

    def get_by_idempotency_key(
        self,
        tenant_id: str,
        idempotency_key: str,
    ) -> OpenNotionCoreF04StateRecord | None:
        self._maybe_fail()
        for rec in self.records.values():
            if rec.tenant_id == tenant_id and rec.idempotency_key == idempotency_key:
                return rec
        return None

    def get_by_id(
        self,
        tenant_id: str,
        record_id: str,
    ) -> OpenNotionCoreF04StateRecord | None:
        self._maybe_fail()
        rec = self.records.get(record_id)
        return rec if rec is not None and rec.tenant_id == tenant_id else None

    def list_records(
        self,
        tenant_id: str,
        limit: int = 50,
    ) -> list[OpenNotionCoreF04StateRecord]:
        self._maybe_fail()
        return [r for r in self.records.values() if r.tenant_id == tenant_id][:limit]

    def append_domain_event(self, event: DomainEventEnvelope) -> DomainEventEnvelope:
        self._maybe_fail()
        self.events.append(event)
        return event

    def list_domain_events(
        self,
        tenant_id: str,
        limit: int = 50,
    ) -> list[DomainEventEnvelope]:
        self._maybe_fail()
        return [e for e in self.events if e.tenant_id == tenant_id][:limit]

    def healthz(self) -> bool:
        return self._remaining_failures <= 0


def test_sqlite_fallback_store_crud_unique_constraint_events_and_sqli_immunity(
    tmp_path: Path,
) -> None:
    store = SQLiteFallbackStateStore(db_path=tmp_path / "store.sqlite3")
    try:
        assert store.healthz() is True
        rec1 = _make_record(record_id="f04-1", tenant_id="tenant-alpha", idempotency_key="k1")
        store.upsert_record(rec1)

        fetched_by_id = store.get_by_id("tenant-alpha", "f04-1")
        assert fetched_by_id is not None
        assert fetched_by_id.id == "f04-1"

        fetched_by_key = store.get_by_idempotency_key("tenant-alpha", "k1")
        assert fetched_by_key is not None
        assert fetched_by_key.id == "f04-1"

        # UNIQUE(tenant_id, idempotency_key) prevents duplicate key under new record ID
        duplicate_key_rec = _make_record(
            record_id="f04-2",
            tenant_id="tenant-alpha",
            idempotency_key="k1",
        )
        with pytest.raises(sqlite3.IntegrityError):
            store.upsert_record(duplicate_key_rec)

        # Different tenant can reuse same idempotency_key
        beta_rec = _make_record(
            record_id="f04-beta",
            tenant_id="tenant-beta",
            idempotency_key="k1",
        )
        store.upsert_record(beta_rec)
        assert len(store.list_records("tenant-alpha")) == 1
        assert len(store.list_records("tenant-beta")) == 1

        # Domain events persistence
        evt = _make_event(event_id="evt-100", tenant_id="tenant-alpha")
        store.append_domain_event(evt)
        events = store.list_domain_events("tenant-alpha")
        assert len(events) == 1
        assert events[0].id == "evt-100"

        # Parameterized SQLi immunity
        sqli = "' OR '1'='1' --"
        assert store.get_by_id(sqli, "f04-1") is None
        assert store.get_by_idempotency_key(sqli, sqli) is None
        assert store.list_records(sqli) == []
    finally:
        store.close()
    assert store.healthz() is False


def test_circuit_breaker_sliding_window_open_half_open_and_recovery() -> None:
    now = [100.0]

    def fake_clock() -> float:
        return now[0]

    cb = CircuitBreaker(
        failure_threshold=5,
        window_seconds=30.0,
        probe_interval_seconds=15.0,
        clock=fake_clock,
    )
    assert cb.state == CircuitState.CLOSED
    for _ in range(4):
        assert cb.allow_request() is True
        cb.record_failure()
    assert cb.state == CircuitState.CLOSED

    # 5th failure trips breaker to OPEN
    cb.record_failure()
    assert cb.state == CircuitState.OPEN
    assert cb.allow_request() is False

    # Before 15s probe interval elapses, remains OPEN
    now[0] += 10.0
    assert cb.allow_request() is False

    # After 15s probe interval, transitions to HALF_OPEN with single-probe gate
    now[0] += 5.1
    assert cb.allow_request() is True
    assert cb.state == CircuitState.HALF_OPEN
    # Concurrent second request blocked while probe is in flight
    assert cb.allow_request() is False

    # Failed probe re-opens circuit
    cb.record_failure()
    assert cb.state == CircuitState.OPEN

    # Advance 15s again, allow single probe, then succeed -> CLOSED
    now[0] += 15.1
    assert cb.allow_request() is True
    assert cb.state == CircuitState.HALF_OPEN
    cb.record_success()
    assert cb.state == CircuitState.CLOSED
    snap = cb.snapshot()
    assert snap["state"] == "CLOSED"
    assert snap["failures_in_window"] == 0

    with pytest.raises(ValueError):
        CircuitBreaker(failure_threshold=0)


def test_adapter_retries_fallback_and_strict_503_error(tmp_path: Path) -> None:
    # 1. Transient retry succeeds on attempt 3
    flaky = _FlakyPrimaryBackend(fail_times=2)
    store = SQLiteFallbackStateStore(db_path=tmp_path / "retry.sqlite3")
    adapter_retry = ClickHouseS3TieringAdapter(
        primary_backend=flaky,
        fallback_store=store,
        allow_fallback=True,
        max_retries=3,
        sleep_fn=lambda _: None,
    )
    try:
        rec = _make_record(record_id="f04-retry-ok")
        res = adapter_retry.save_record(rec)
        assert res.degraded_fallback_used is False
        assert res.value.id == "f04-retry-ok"
        assert flaky.attempts == 3
        health = adapter_retry.healthz()
        assert health["status"] == "ok"
        assert health["primary_healthy"] is True
    finally:
        adapter_retry.close()

    # 2. Persistent primary failure falls back to SQLite in <500ms when allow_fallback=True
    always_fail = _FlakyPrimaryBackend(fail_times=99)
    store_fb = SQLiteFallbackStateStore(db_path=tmp_path / "fallback.sqlite3")
    adapter_fb = ClickHouseS3TieringAdapter(
        primary_backend=always_fail,
        fallback_store=store_fb,
        allow_fallback=True,
        max_retries=2,
        sleep_fn=lambda _: None,
    )
    try:
        started = time.perf_counter()
        fb_res = adapter_fb.save_record(_make_record(record_id="f04-fb-1"))
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        assert fb_res.degraded_fallback_used is True
        assert elapsed_ms < 500.0
        assert adapter_fb.get_by_id("tenant-alpha", "f04-fb-1").value is not None
        evt_res = adapter_fb.publish_domain_event(_make_event(event_id="evt-fb-1"))
        assert evt_res.degraded_fallback_used is True
        assert len(adapter_fb.list_domain_events("tenant-alpha").value) == 1
    finally:
        adapter_fb.close()

    # 3. Persistent failure raises 503 OWN14_PROVIDER_UNAVAILABLE when allow_fallback=False
    strict_fail = _FlakyPrimaryBackend(fail_times=99)
    store_strict = SQLiteFallbackStateStore(db_path=tmp_path / "strict.sqlite3")
    adapter_strict = ClickHouseS3TieringAdapter(
        primary_backend=strict_fail,
        fallback_store=store_strict,
        allow_fallback=False,
        max_retries=2,
        sleep_fn=lambda _: None,
    )
    try:
        with pytest.raises(ProviderUnavailableError) as err:
            adapter_strict.save_record(_make_record(record_id="f04-strict-1"))
        assert err.value.http_status == 503
        assert err.value.code == "OWN14_PROVIDER_UNAVAILABLE"
        envelope = err.value.to_envelope()
        assert envelope.code == "OWN14_PROVIDER_UNAVAILABLE"
        assert envelope.retryable is True
        assert adapter_strict.healthz()["status"] == "degraded"
    finally:
        adapter_strict.close()


def test_signed_webhook_dispatcher_hmac_ssrf_retries_and_service_integration(
    adapter: ClickHouseS3TieringAdapter,
    sample_request: TieringAnalysisRequest,
) -> None:
    body = b'{"event":"tiering"}'
    secret = "super-secret-signing-key"
    sig = SignedWebhookDispatcher.compute_signature(body, secret)
    assert sig.startswith("sha256=")
    assert SignedWebhookDispatcher.verify_signature(body, secret, sig) is True
    assert SignedWebhookDispatcher.verify_signature(body, "wrong-key", sig) is False
    assert SignedWebhookDispatcher.verify_signature(b"{}", secret, sig) is False

    # SSRF protection blocks loopback, private, metadata, and non-HTTP schemes
    for blocked_url in (
        "http://127.0.0.1/callback",
        "http://localhost:8080/callback",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/internal",
        "http://192.168.1.10/hook",
        "ftp://hooks.example.com/callback",
    ):
        with pytest.raises(ValueError):
            validate_webhook_url(blocked_url, allow_private_targets=False)

    # Retries on 503 and 429, succeeds on 3rd attempt with valid signature
    statuses = [503, 429, 200]
    captured_headers: list[dict[str, str]] = []
    captured_bodies: list[bytes] = []

    def mock_transport(
        url: str,
        body_bytes: bytes,
        headers: dict[str, str],
        timeout_s: float,
    ) -> int:
        captured_headers.append(dict(headers))
        captured_bodies.append(body_bytes)
        return statuses.pop(0)

    dispatcher = SignedWebhookDispatcher(
        signing_secret=secret,
        max_retries=3,
        allow_private_targets=False,
        transport=mock_transport,
        sleep_fn=lambda _: None,
    )
    event = _make_event(event_id="evt-hook-1")
    receipt = dispatcher.dispatch("https://93.184.216.34/webhooks/tiering", event)
    assert receipt.delivered is True
    assert receipt.status_code == 200
    assert receipt.attempts == 3
    assert receipt.error is None
    assert SignedWebhookDispatcher.verify_signature(
        captured_bodies[-1],
        secret,
        captured_headers[-1]["X-OpenNotion-Signature-256"],
    )

    # Non-transient 400 stops after 1 attempt
    dispatcher_400 = SignedWebhookDispatcher(
        signing_secret=secret,
        max_retries=3,
        allow_private_targets=True,
        transport=lambda url, b, h, t: 400,
        sleep_fn=lambda _: None,
    )
    failed_receipt = dispatcher_400.dispatch("http://127.0.0.1/hook", event)
    assert failed_receipt.delivered is False
    assert failed_receipt.status_code == 400
    assert failed_receipt.attempts == 1

    # End-to-end service integration with SignedWebhookDispatcher
    delivered_urls: list[str] = []

    def service_transport(
        url: str,
        body_bytes: bytes,
        headers: dict[str, str],
        timeout_s: float,
    ) -> int:
        delivered_urls.append(url)
        return 202

    svc_dispatcher = SignedWebhookDispatcher(
        signing_secret=secret,
        allow_private_targets=False,
        transport=service_transport,
        sleep_fn=lambda _: None,
    )
    svc = ClickHouseS3TieringService(
        persistence=adapter,
        webhook_dispatcher=svc_dispatcher,
    )
    req_with_hook = sample_request.model_copy(
        update={
            "webhook_url": "https://93.184.216.34/hooks/clickhouse",
            "webhook_secret": "per-request-secret",
        }
    )
    resp = svc.execute_tiering(
        tenant_id="tenant-alpha",
        idempotency_key="idem-webhook-svc",
        request=req_with_hook,
    )
    assert resp.webhook_receipt is not None
    assert resp.webhook_receipt.delivered is True
    assert resp.webhook_receipt.status_code == 202
    assert delivered_urls == ["https://93.184.216.34/hooks/clickhouse"]
