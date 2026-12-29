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

from posthog.open_notion_core.feature_models.f13_models import OpenNotionF13CloudEventsOutboxState
from posthog.open_notion_core.features.f13_cloudevents_workflow_bridge import LEASE_SECONDS, dispatch_pending
from posthog.open_notion_core.models import OpenNotionApiKey, OpenNotionIdempotencyRecord, OpenNotionUsageLedger
from posthog.open_notion_core.tests.test_usage_views import key_for, new_client, write

pytestmark = pytest.mark.django_db
URL = "/api/v2/open_notion/f13/cloudevents-bridge/"
ALIAS = "/api/v2/open_notion/r03-cloudevents-durable-workflow-bridge/"
DATA: dict[str, Any] = {
    "workflow_id": "pipeline",
    "event_type": "project.created",
    "event_source": "project",
    "event_data": {"id": 1},
}
MODULE = "posthog.open_notion_core.features.f13_cloudevents_workflow_bridge"


@pytest.fixture(autouse=True)
def configure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPEN_NOTION_R03_SIGNING_KEY", "k" * 32)
    monkeypatch.setenv("OPEN_NOTION_R03_URL", "https://r03.example/events")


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
    assert row["payload_json"]["cloudevent"]["type"] == "com.strataiq.r07.r03_cloudevents_durable_workflow_bridge.v1"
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
    assert not OpenNotionF13CloudEventsOutboxState.objects.exists()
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
    assert OpenNotionF13CloudEventsOutboxState.objects.count() == 1
    assert OpenNotionUsageLedger.objects.count() == 1
    assert OpenNotionIdempotencyRecord.objects.count() == 1


@pytest.mark.django_db(transaction=True)
def test_crash_after_send_reuses_receiver_key_and_prevents_duplicate_enqueue() -> None:
    client = new_client(key_for())
    data = {**DATA, "event_id": "evt_12"}
    record = write(client, data, url=URL).json()["record"]
    event_id = record["payload_json"]["outbound_cloudevent"]["id"]
    assert write(client, data, "other", URL).status_code == 409
    assert OpenNotionUsageLedger.objects.count() == 1
    with patch(MODULE + ".requests.post") as send, time_machine.travel(1800000000, tick=False) as clock:
        send.return_value.status_code = 200
        send.return_value.json.return_value = {"id": event_id, "accepted": True}
        assert dispatch_pending("other") == 0
        with (
            patch(MODULE + ".outcome", side_effect=RuntimeError("crash")),
            pytest.raises(RuntimeError, match="crash"),
        ):
            dispatch_pending("17")
        assert dispatch_pending("17") == 0
        clock.shift(LEASE_SECONDS)
        assert dispatch_pending("17") == 1
        assert dispatch_pending("17") == 0
        first, second = send.call_args_list
        assert first == second
        assert first.kwargs["headers"]["Idempotency-Key"] == event_id
        assert first.kwargs["headers"]["X-Open-Notion-Signature"].startswith("sha256=")
    assert OpenNotionUsageLedger.objects.count() == 1


def test_dead_letter_and_versioned_replay() -> None:
    client = new_client(key_for())
    row = write(client, {**DATA, "max_retries": 0}, url=URL).json()["record"]
    with patch(MODULE + ".requests.post") as send:
        send.return_value.status_code = 200
        send.return_value.json.return_value = {"id": "wrong", "accepted": True}
        assert dispatch_pending("17") == 0
        detail = URL + row["id"] + "/"
        event = client.get(detail).json()["record"]
        assert event["payload_json"]["outbox_state"] == "dead_letter"
        retry = {"action": "replay", "expected_version": event["version"]}
        stale = {**retry, "expected_version": 1}
        assert write(client, stale, "wrong", detail, "patch").status_code == 409
        assert write(client, retry, "again", detail, "patch").status_code == 200
        assert write(client, retry, "again", detail, "patch").status_code == 200
        assert write(client, retry, "new", detail, "patch").status_code == 409
        event_id = event["payload_json"]["outbound_cloudevent"]["id"]
        send.return_value.json.return_value = {"id": event_id, "accepted": True}
        assert dispatch_pending("17") == 1
        assert send.call_count == 2


@pytest.mark.django_db(transaction=True)
def test_late_failure_cannot_overwrite_recovered_delivery() -> None:
    client = new_client(key_for())
    row = write(client, DATA, url=URL).json()["record"]
    with time_machine.travel(1800000000, tick=False) as clock:

        def late_response(payload: dict[str, Any]) -> bool:
            assert not connection.in_atomic_block
            assert dispatch_pending("17", 1) == 0
            clock.shift(LEASE_SECONDS)
            with patch(MODULE + "._send", return_value=True) as retry:
                assert dispatch_pending("17", 1) == 1
                assert retry.call_args.args[0]["outbound_cloudevent"] == payload["outbound_cloudevent"]
            return False

        with patch(MODULE + "._send", side_effect=late_response):
            assert dispatch_pending("17", 1) == 0
    final = client.get(URL + row["id"] + "/").json()["record"]["payload_json"]
    assert final["outbox_state"] == "delivered"
    assert final["attempts"] == 1
    assert "lease" not in final
    assert OpenNotionUsageLedger.objects.count() == 1
