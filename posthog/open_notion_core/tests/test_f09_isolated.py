"""Exercise the production routes with migrated PostgreSQL and real credentials."""

from __future__ import annotations

from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from typing import Any

import pytest
from unittest.mock import MagicMock, patch

from django.db import connections
from django.http import StreamingHttpResponse

from rest_framework.test import APIClient

from posthog.open_notion_core.auth_guard import AuthGuardError
from posthog.open_notion_core.feature_models.f09_models import OpenNotionF09OutboxEvent, OpenNotionF09RebacIncidentState
from posthog.open_notion_core.features.f09_rebac_tenant_isolation import SERVICE, authorize, replay_tenant_outbox
from posthog.open_notion_core.models import (
    OpenNotionApiKey,
    OpenNotionIdempotencyRecord,
    OpenNotionRateLimitBucket,
    OpenNotionUsageLedger,
)
from posthog.open_notion_core.tests.test_usage_views import key_for, new_client, write

pytestmark = pytest.mark.django_db
URL = "/api/v2/open_notion/f09/rebac/"
ALIAS = "/api/v2/open_notion/r22-authzed-rebac-tenant-isolation/"
DATA: dict[str, Any] = {"resource": "workspace", "relation": "view"}


@pytest.fixture(autouse=True)
def r22() -> Iterator[MagicMock]:
    with patch("posthog.open_notion_core.features.f09_rebac_tenant_isolation.partner_post") as call:
        call.return_value = {
            "permissionship": "PERMISSIONSHIP_HAS_PERMISSION",
            "checkedAt": {"token": "revision"},
            "writtenAt": {"token": "committed"},
        }
        yield call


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
    assert row["payload_json"]["cloudevent"]["type"] == "com.strataiq.r07.r22_authzed_rebac_tenant_isolation.v1"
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
    assert not OpenNotionF09RebacIncidentState.objects.exists()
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
    assert OpenNotionF09RebacIncidentState.objects.count() == 1
    assert OpenNotionUsageLedger.objects.count() == 1
    assert OpenNotionIdempotencyRecord.objects.count() == 1


def test_revocation_precedes_cached_replay(r22: MagicMock) -> None:
    client = new_client(key_for())
    assert write(client, DATA, url=URL).status_code == 201
    r22.return_value = {"permissionship": "PERMISSIONSHIP_NO_PERMISSION", "checkedAt": {"token": "newer"}}
    assert write(client, DATA, url=URL).status_code == 403
    r22.side_effect = AuthGuardError(503, "offline", "Offline.")
    assert write(client, DATA, url=URL).status_code == 503
    assert OpenNotionUsageLedger.objects.count() == 1


def test_transactional_outbox_replay_after_outage(r22: MagicMock) -> None:
    client = new_client(key_for())
    update = {**DATA, "operation": "grant", "subject": "bob"}
    with (
        patch("posthog.open_notion_core.feature_api.append_usage_ledger", side_effect=RuntimeError("offline")),
        pytest.raises(RuntimeError, match="offline"),
    ):
        write(client, update, url=URL)
    assert not OpenNotionF09OutboxEvent.objects.exists()
    response = write(client, update, url=URL)
    assert response.status_code == 201
    assert write(client, update, url=URL).json() == response.json()
    assert OpenNotionF09OutboxEvent.objects.count() == 1
    r22.side_effect = AuthGuardError(503, "offline", "Offline.")
    assert replay_tenant_outbox("17") == {"delivered": 0, "failed": 1, "remaining_pending": 1}
    r22.side_effect = None
    assert replay_tenant_outbox("99")["delivered"] == 0
    assert replay_tenant_outbox("17")["delivered"] == 1
    assert replay_tenant_outbox("17")["delivered"] == 0
    assert OpenNotionF09OutboxEvent.objects.get().attempts == 2
    assert OpenNotionUsageLedger.objects.count() == 1


def test_r22_adapts_before_remote_call_and_isolates_tenants(r22: MagicMock) -> None:
    r22.side_effect = AuthGuardError(503, "offline", "Offline.")
    with pytest.raises(AuthGuardError):
        authorize("17", "alice", "workspace", "view")
    bucket = OpenNotionRateLimitBucket.objects.get(tenant_id="17", bucket_key=SERVICE)
    bucket.tokens = 1
    bucket.refill_per_sec = 0
    bucket.save(update_fields=["tokens", "refill_per_sec"])
    r22.side_effect = None
    with pytest.raises(AuthGuardError) as limited:
        authorize("17", "alice", "workspace", "view")
    assert limited.value.status_code == 429
    assert r22.call_count == 1
    assert authorize("18", "alice", "workspace", "view") == "revision"


def test_interleaved_success_does_not_erase_the_breaker_window(r22: MagicMock) -> None:
    for index in range(5):
        r22.side_effect = AuthGuardError(503, "offline", "Offline.")
        with pytest.raises(AuthGuardError) as failed:
            authorize("17", "alice", "workspace", "view")
        assert failed.value.status_code == 503
        r22.side_effect = None
        if index < 4:
            assert authorize("17", "alice", "workspace", "view") == "revision"
    with pytest.raises(AuthGuardError) as opened:
        authorize("17", "alice", "workspace", "view")
    assert opened.value.code == "circuit_breaker_open"
    assert r22.call_count == 9
