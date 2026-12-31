"""Exercise the production routes with migrated PostgreSQL and real credentials."""

from __future__ import annotations

import json
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from typing import Any

import pytest
from unittest.mock import patch

from django.db import connections
from django.http import StreamingHttpResponse

from rest_framework.test import APIClient

from posthog.open_notion_core.feature_models.f12_models import OpenNotionF12McpInvocationState
from posthog.open_notion_core.models import OpenNotionApiKey, OpenNotionIdempotencyRecord, OpenNotionUsageLedger
from posthog.open_notion_core.tests.test_f12_approval import POLICY
from posthog.open_notion_core.tests.test_usage_views import key_for, new_client, write

pytestmark = pytest.mark.django_db
URL = "/api/v2/open_notion/f12/mcp-tools/"
ALIAS = "/api/v2/open_notion/typed-mcp-server-tool-schema-contract/"
DATA: dict[str, Any] = {"tool_name": "search", "arguments": {"query": "launch"}}

MODULE = "posthog.open_notion_core.features.f12_mcp_tool_contract"
ALLOW = {"permissionship": "PERMISSIONSHIP_HAS_PERMISSION", "checkedAt": {"token": "rev-1"}}


@pytest.fixture(autouse=True)
def partners(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[dict[str, Any]]]:
    monkeypatch.setenv("OPEN_NOTION_MCP_TOOLS", json.dumps({"search": POLICY}))
    monkeypatch.setenv("OPEN_NOTION_MCP_RECEIPT_KEY", "x" * 32)
    calls: list[dict[str, Any]] = []

    def provider(service: str, path: str, data: dict[str, Any], key: str = "") -> dict[str, Any]:
        if service == "R22":
            assert data["consistency"]["fullyConsistent"]
            return ALLOW
        assert service == "R38" and path == "/v1/mcp/invoke"
        calls.append(data)
        return {"invocation_id": key, "binding": data["receipt"]["data"]["binding"], "result": "ok"}

    with patch(MODULE + ".partner_post", side_effect=provider):
        yield calls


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
    assert row["payload_json"]["cloudevent"]["type"] == "com.strataiq.r07.typed_mcp_server_tool_schema_contract.v1"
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
    assert not OpenNotionF12McpInvocationState.objects.exists()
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
    assert OpenNotionF12McpInvocationState.objects.count() == 1
    assert OpenNotionUsageLedger.objects.count() == 1
    assert OpenNotionIdempotencyRecord.objects.count() == 1


def test_grant_binds_actor_arguments_and_execution(partners: list[dict[str, Any]]) -> None:
    client = new_client(key_for())
    assert write(client, {**DATA, "approved": True}, "forged", URL).status_code == 400
    row = write(client, DATA, url=URL).json()["record"]
    assert "launch" not in json.dumps(row)
    assert row["payload_json"]["approval_state"] == "awaiting_approval"
    detail = URL + row["id"] + "/"
    approval = {"decision": "approved", "expected_version": 1}
    run = {**DATA, "approval_id": row["id"]}
    assert write(client, run, "early", URL).status_code == 409
    approved = write(client, approval, "decide", detail, "patch")
    assert approved.status_code == 200
    assert write(client, approval, "decide", detail, "patch").json() == approved.json()
    assert write(client, approval, "repeat", detail, "patch").status_code == 409
    assert write(client, {**run, "arguments": {"query": "changed"}}, "wrong", URL).status_code == 403
    assert write(new_client(key_for(actor="bob")), run, "other", URL).status_code == 403
    assert not partners
    response = write(client, run, "execute", URL)
    assert response.status_code == 201 and partners[0]["arguments"] == DATA["arguments"]
    assert write(client, run, "execute", URL).json() == response.json()
    assert write(client, run, "new-key", URL).status_code == 409
    with patch(MODULE + ".partner_post", return_value={}):
        assert write(client, run, "execute", URL).status_code == 403
    assert len(partners) == 1


def test_expired_approval(partners: list[dict[str, Any]]) -> None:
    client = new_client(key_for())
    row = write(client, DATA, url=URL).json()["record"]
    detail = URL + row["id"] + "/"
    grant = OpenNotionF12McpInvocationState.objects.get(pk=row["id"])
    grant.payload_json["expires_at"] = 1
    grant.save()
    decision = {"decision": "approved", "expected_version": 1}
    assert write(client, decision, "late", detail, "patch").status_code == 409
    assert not partners


@pytest.mark.parametrize(("grant_id", "status"), [(None, 400), (123, 400), ("not-a-uuid", 404)])
def test_invalid_grant_never_executes_or_reserves_key(
    partners: list[dict[str, Any]], grant_id: object, status: int
) -> None:
    client = new_client(key_for())
    assert write(client, {**DATA, "approval_id": grant_id}, url=URL).status_code == status
    assert not partners
    assert not OpenNotionF12McpInvocationState.objects.exists()
    assert not OpenNotionUsageLedger.objects.exists()
    assert not OpenNotionIdempotencyRecord.objects.exists()
    assert write(client, DATA, url=URL).status_code == 201
