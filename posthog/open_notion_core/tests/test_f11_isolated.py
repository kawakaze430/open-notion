"""Exercise the production routes with migrated PostgreSQL and real credentials."""

from __future__ import annotations

from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from typing import Any

import pytest
import time_machine
from unittest.mock import patch

from django.db import connection, connections
from django.http import StreamingHttpResponse

from rest_framework.test import APIClient

from posthog.open_notion_core.auth_guard import AuthGuardError
from posthog.open_notion_core.feature_models.f11_models import OpenNotionF11TelemetrySloState
from posthog.open_notion_core.features.f11_telemetry_metering_hook import EXPORT_LEASE_SECONDS, export_pending
from posthog.open_notion_core.models import OpenNotionApiKey, OpenNotionIdempotencyRecord, OpenNotionUsageLedger
from posthog.open_notion_core.tests.test_usage_views import key_for, new_client, write

pytestmark = pytest.mark.django_db
URL = "/api/v2/open_notion/f11/telemetry-hooks/"
ALIAS = "/api/v2/open_notion/r07-telemetry-error-usage-metering-hook/"
DATA: dict[str, Any] = {
    "service_name": "agent",
    "traces": [{"trace_id": "a", "duration_ms": 50, "is_error": True}],
}


@pytest.fixture(autouse=True)
def stream_cap(settings: Any) -> None:
    settings.SSE_MAX_CONCURRENT_STREAMS_PER_PROCESS = 8


def _stream_chunks(response: object) -> list[bytes]:
    assert isinstance(response, StreamingHttpResponse)
    chunks = response.streaming_content
    assert isinstance(chunks, Iterator)
    return list(chunks)


def test_authenticated_stream_respects_capacity(settings: Any) -> None:
    settings.SSE_MAX_CONCURRENT_STREAMS_PER_PROCESS = 0
    response = new_client(key_for()).get(URL, HTTP_ACCEPT="text/event-stream")
    assert response.status_code == 503
    assert response.has_header("Retry-After")


def test_authentication_and_scopes() -> None:
    response = APIClient().get(URL)
    assert response.status_code == 401
    assert response["Cache-Control"] == "no-store"
    assert new_client(key_for(grant="unrelated:read")).get(URL).status_code == 403
    assert write(new_client(key_for(grant="r07:read")), DATA, url=URL).status_code == 403
    assert new_client(key_for()).get(URL + "?project_id=88").status_code == 403


def test_replay_scopes_versioned_edits_and_deletion() -> None:
    client = new_client(key_for())
    created = write(client, DATA, url=URL)
    assert created.status_code == 201
    row = created.json()["record"]
    assert row["version"] == 1
    assert row["actor_id"] == "alice"
    assert row["payload_json"]["cloudevent"]["type"] == "com.strataiq.r07.r07_telemetry_error_usage_metering_hook.v1"
    assert write(client, DATA, url=ALIAS).json() == created.json()
    assert write(client, {**DATA, "schema_version": 1}, url=URL).status_code == 409
    assert write(new_client(key_for(actor="bob")), DATA, url=URL).json()["record"]["id"] != row["id"]
    assert OpenNotionUsageLedger.objects.count() == 2
    page = client.get(URL + "?limit=1").json()
    assert page["count"] == 1 and page["next_cursor"]
    assert client.get(URL, {"cursor": page["next_cursor"]}).json()["count"] == 1
    detail = URL + row["id"] + "/"
    assert client.get(URL, {"id": row["id"]}).json()["record"] == row
    assert new_client(key_for(tenant="99")).get(detail).status_code == 404
    assert write(client, {"status": "reviewed"}, "bad", detail, "patch").status_code == 400
    update = {"expected_version": 1, "status": "reviewed"}
    edited = write(client, update, "edit", detail, "patch")
    assert edited.status_code == 200 and edited.json()["record"]["version"] == 2
    assert write(client, update, "edit", detail, "patch").json() == edited.json()
    assert write(client, update, "stale", detail, "patch").status_code == 409
    assert write(client, {"expected_version": 1}, "old", detail, "delete").status_code == 409
    deleted = write(client, {"expected_version": 2}, "remove", detail, "delete")
    assert deleted.status_code == 200 and deleted.json()["id"] == row["id"]
    assert write(client, {"expected_version": 2}, "remove", detail, "delete").json() == deleted.json()
    assert client.get(detail).status_code == 404
    assert OpenNotionUsageLedger.objects.count() == 4
    assert OpenNotionIdempotencyRecord.objects.count() == 4
    OpenNotionApiKey.objects.filter(actor_id="alice").update(is_active=False)
    assert write(client, DATA, url=URL).status_code == 401


@pytest.mark.parametrize(
    ("suffix", "accept"),
    [("?stream=1", "application/json"), ("?stream=true", "application/json"), ("", "text/event-stream")],
)
def test_production_stream(suffix: str, accept: str) -> None:
    client = new_client(key_for())
    row = write(client, DATA, url=URL).json()["record"]
    response = client.get(ALIAS + row["id"] + "/" + suffix, HTTP_ACCEPT=accept)
    assert response.status_code == 200
    assert response["Content-Type"] == "text/event-stream"
    assert response["Cache-Control"] == "no-store"
    assert b"event: completed" in b"".join(_stream_chunks(response))


def test_ledger_failure_rolls_back_every_write() -> None:
    client = new_client(key_for())
    with (
        patch("posthog.open_notion_core.feature_api.append_usage_ledger", side_effect=RuntimeError("unavailable")),
        pytest.raises(RuntimeError, match="unavailable"),
    ):
        write(client, DATA, url=URL)
    assert not OpenNotionF11TelemetrySloState.objects.exists()
    assert not OpenNotionUsageLedger.objects.exists()
    assert not OpenNotionIdempotencyRecord.objects.exists()
    assert write(client, DATA, url=URL).status_code == 201


@pytest.mark.django_db(transaction=True)
def test_concurrent_create() -> None:
    key = key_for()
    barrier = Barrier(2, timeout=15)

    def send(_: int) -> str:
        try:
            client = new_client(key)
            barrier.wait()
            response = write(client, DATA, url=URL)
            assert response.status_code == 201
            return str(response.json()["record"]["id"])
        finally:
            connections.close_all()

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert len(set(pool.map(send, range(2)))) == 1
    assert OpenNotionF11TelemetrySloState.objects.count() == 1
    assert OpenNotionUsageLedger.objects.count() == 1
    assert OpenNotionIdempotencyRecord.objects.count() == 1


def test_collector_recovery_and_unsampled_billing() -> None:
    client = new_client(key_for())
    window = {
        "service_name": "agent",
        "traces": [{"trace_id": "err", "is_error": True}, {"trace_id": "ok", "cost_usd_micros": 12}],
        "baseline_sample_bps": 0,
    }
    result = write(client, window, url=URL)
    assert result.status_code == 201
    assert result.json()["record"]["payload_json"]["kept_count"] == 1
    with patch("posthog.open_notion_core.features.f11_telemetry_metering_hook.partner_post") as publish:
        publish.side_effect = AuthGuardError(503, "offline", "Offline.")
        assert export_pending("17") == 0
        first = publish.call_args
        publish.side_effect = None
        publish.return_value = {"partialSuccess": {"rejectedSpans": "1"}}
        assert export_pending("17") == 0
        publish.return_value = {}
        assert export_pending("99") == 0
        assert export_pending("17") == 1
        assert publish.call_args == first
        assert export_pending("17") == 0
    assert write(client, window, url=URL).json() == result.json()
    usage = OpenNotionUsageLedger.objects.get()
    assert usage.units_consumed == 2 and usage.cost_usd_micros == 12


@pytest.mark.django_db(transaction=True)
def test_collector_crash_and_malformed_replies_preserve_pending_spans() -> None:
    client = new_client(key_for())
    window = {"service_name": "agent", "traces": [{"trace_id": "err", "is_error": True}]}
    assert write(client, window, url=URL).status_code == 201

    def crash(*args: Any) -> None:
        assert not connection.in_atomic_block
        assert export_pending("17") == 0
        raise RuntimeError("lost acknowledgement")

    with (
        patch("posthog.open_notion_core.features.f11_telemetry_metering_hook.partner_post") as publish,
        time_machine.travel(1800000000, tick=False) as clock,
    ):
        publish.side_effect = crash
        with pytest.raises(RuntimeError, match="lost acknowledgement"):
            export_pending("17")
        original = publish.call_args
        assert export_pending("17") == 0
        clock.shift(EXPORT_LEASE_SECONDS)
        publish.side_effect = None
        replies: list[object] = [None, [], {"rejectedSpans": False}, {"rejectedSpans": 1}]
        for invalid in replies:
            publish.return_value = {"partialSuccess": invalid}
            assert export_pending("17") == 0
            assert publish.call_args == original
        publish.return_value = {"partialSuccess": {"rejectedSpans": "0"}}
        assert export_pending("17") == 1
        assert publish.call_args == original
        assert export_pending("17") == 0
    assert OpenNotionUsageLedger.objects.count() == 1


def test_tenant_buffer_refuses_critical_overflow_without_charging_and_recovers() -> None:
    client = new_client(key_for())
    window = {"service_name": "agent", "traces": [{"trace_id": str(i), "is_error": True} for i in range(1000)]}
    accepted = write(client, window, "fill", URL)
    assert accepted.status_code == 201
    assert accepted.json()["record"]["payload_json"]["kept_count"] == 1000
    assert write(client, DATA, "overflow", URL).status_code == 429
    assert list(OpenNotionUsageLedger.objects.values_list("units_consumed", flat=True)) == [1000]
    assert OpenNotionIdempotencyRecord.objects.count() == 1
    assert write(new_client(key_for(tenant="18")), DATA, "overflow", URL).status_code == 201
    with patch("posthog.open_notion_core.features.f11_telemetry_metering_hook.partner_post", return_value={}):
        assert export_pending("17") == 1
    recovered = write(client, DATA, "overflow", URL)
    assert recovered.status_code == 201
    assert write(client, DATA, "overflow", URL).json() == recovered.json()
    units = (
        OpenNotionUsageLedger.objects.filter(tenant_id="17")
        .order_by("sequence")
        .values_list("units_consumed", flat=True)
    )
    assert list(units) == [1000, 1]
