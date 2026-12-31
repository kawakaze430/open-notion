"""Exercise the production routes with migrated PostgreSQL and real credentials."""

from __future__ import annotations

import json
import secrets
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from typing import Any

import pytest
from unittest.mock import MagicMock, patch

from django.db import connections
from django.http import StreamingHttpResponse

from rest_framework.test import APIClient

from posthog.open_notion_core.feature_models.f07_models import OpenNotionF07PiiScrubState
from posthog.open_notion_core.features.f07_dispatch import dispatch_due, kafka_publisher, replay_dead_letter
from posthog.open_notion_core.models import OpenNotionApiKey, OpenNotionIdempotencyRecord, OpenNotionUsageLedger
from posthog.open_notion_core.tests.test_usage_views import key_for, new_client, write

pytestmark = pytest.mark.django_db
URL = "/api/v2/open_notion/f07/pii-scrubbing/"
ALIAS = "/api/v2/open_notion/zero-pii-edge-ingress-scrubbing/"
DATA: dict[str, Any] = {"source_stream": "api", "records": [{"data": "a@example.org"}]}


@pytest.fixture(autouse=True)
def pii_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPEN_NOTION_PII_KEY", secrets.token_urlsafe(48))


def test_missing_redaction_key_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OPEN_NOTION_PII_KEY")
    assert write(new_client(key_for()), DATA, url=URL).status_code == 503
    assert not OpenNotionF07PiiScrubState.objects.exists()
    assert not OpenNotionUsageLedger.objects.exists()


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
    assert row["payload_json"]["cloudevent"]["type"] == "com.strataiq.r07.zero_pii_edge_ingress_scrubbing.v1"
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
    assert not OpenNotionF07PiiScrubState.objects.exists()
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
    assert OpenNotionF07PiiScrubState.objects.count() == 1
    assert OpenNotionUsageLedger.objects.count() == 1
    assert OpenNotionIdempotencyRecord.objects.count() == 1


def test_redaction_precedes_database_and_kafka() -> None:
    client = new_client(key_for())
    created = write(client, DATA, url=URL)
    assert created.status_code == 201
    sent: list[bytes] = []

    def publish(topic: str, key: str, data: bytes) -> bool:
        assert topic == "clean"
        assert key == json.loads(data)["id"]
        sent.append(data)
        return True

    assert dispatch_due("99", {"default": "clean"}, publish) == 0
    assert dispatch_due("17", {"default": "clean"}, publish) == 1
    assert dispatch_due("17", {"default": "clean"}, publish) == 0
    assert len(sent) == 1
    assert b"a@example.org" not in sent[0]
    assert "a@example.org" not in json.dumps(OpenNotionF07PiiScrubState.objects.get().payload_json)
    assert "a@example.org" not in json.dumps(OpenNotionIdempotencyRecord.objects.get().response_body)


def test_dead_letter_replay_preserves_redaction_identity_and_usage() -> None:
    body = {"source_stream": "api", "records": [{"data": "a@example.org", "p%2561ssword": "private-fixture"}]}
    row = write(new_client(key_for()), body, url=URL).json()["record"]
    assert "private-fixture" not in json.dumps(row)
    assert "private-fixture" not in json.dumps(OpenNotionIdempotencyRecord.objects.get().response_body)
    routes = {"default": "clean"}
    attempts: list[tuple[str, bytes]] = []

    def outage(topic: str, key: str, data: bytes) -> bool:
        attempts.append((key, data))
        raise BufferError

    with patch("posthog.open_notion_core.features.f07_dispatch.time") as clock:
        now = 100000
        for _ in range(6):
            clock.time.return_value = now
            assert dispatch_due("17", routes, outage) == 1
            now += 600
        assert dispatch_due("17", routes, outage) == 0
        saved = OpenNotionF07PiiScrubState.objects.get()
        assert saved.payload_json["delivery"]["state"] == "dead_letter"
        event = attempts[0][0]
        assert not replay_dead_letter("99", row["id"], event_id=event, expected_version=saved.version)
        assert not replay_dead_letter("17", row["id"], event_id=event, expected_version=1)
        assert replay_dead_letter("17", row["id"], event_id=event, expected_version=saved.version)
        assert not replay_dead_letter("17", row["id"], event_id=event, expected_version=saved.version)
        assert dispatch_due("17", routes, lambda topic, key, data: (key, data) == attempts[0]) == 1
    saved.refresh_from_db()
    assert saved.payload_json["delivery"]["state"] == "acknowledged"
    assert len(set(attempts)) == 1
    assert b"a@example.org" not in attempts[0][1]
    assert b"private-fixture" not in attempts[0][1]
    assert "private-fixture" not in json.dumps(saved.payload_json)
    assert OpenNotionUsageLedger.objects.count() == 1


def test_kafka_batch_updates_only_confirmed_events() -> None:
    client = new_client(key_for())
    for index in range(3):
        assert write(client, DATA, key=f"batch-{index}", url=URL).status_code == 201
    producer = MagicMock()
    callbacks: dict[bytes, Any] = {}

    def enqueue(topic: str, *, key: bytes, value: bytes, on_delivery: Any) -> None:
        assert b"a@example.org" not in value
        if len(callbacks) == 2:
            raise BufferError
        callbacks[key] = on_delivery

    def flush(timeout: float) -> int:
        first, second = callbacks.values()
        second(None, None)
        first(RuntimeError("delivery failed"), None)
        return 0

    producer.produce.side_effect = enqueue
    producer.flush.side_effect = flush
    assert dispatch_due("17", {"default": "clean"}, kafka_publisher(producer)) == 3
    producer.flush.assert_called_once()
    states = [r.payload_json["delivery"] for r in OpenNotionF07PiiScrubState.objects.order_by("created_at", "id")]
    assert [s["state"] for s in states] == ["retry", "acknowledged", "retry"]
    assert states[1]["event_id"].encode() == list(callbacks)[1]
    assert OpenNotionUsageLedger.objects.count() == 3
