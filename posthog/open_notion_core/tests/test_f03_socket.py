"""Exercise authenticated WebSocket events against the same ledger as the REST API."""

import asyncio
from threading import Barrier
from typing import Any

import pytest

from asgiref.sync import async_to_sync

from posthog.open_notion_core.features import f03_socket
from posthog.open_notion_core.features.f03_frames import BinaryFrameType, decode_binary_frame, encode_binary_frame
from posthog.open_notion_core.features.f03_socket import PATH, application
from posthog.open_notion_core.models import OpenNotionApiKey, OpenNotionUsageLedger
from posthog.open_notion_core.tests.test_usage_views import key_for


def _session(auth: str, *frames: bytes) -> list[dict[str, Any]]:
    scope = {"type": "websocket", "path": PATH, "headers": [(b"authorization", auth.encode())]}
    messages: list[dict[str, Any]] = [{"type": "websocket.connect"}]
    messages.extend({"type": "websocket.receive", "bytes": frame} for frame in frames)
    messages.append({"type": "websocket.disconnect"})
    incoming = iter(messages)
    sent: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        return next(incoming)

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    async_to_sync(application)(scope, receive, send)
    return sent


@pytest.mark.django_db(transaction=True)
def test_reconnect_recovers_committed_snapshot_and_rechecks_access(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPEN_NOTION_FINOPS_RATES", '{"17":{"model":2}}')
    auth = key_for()
    data = {
        "tenant_id": "17",
        "session_id": "sess",
        "vector_clock": {"x": 1},
        "lamport_clock": 1,
        "payload": {"period": "2026-01"},
    }
    resume = encode_binary_frame(BinaryFrameType.RECONNECT_CATCHUP, data, tenant="17")
    payload = {
        "period": "2026-01",
        "deltas": [{"node_id": "x", "provider": "model", "event_id": "one", "lamport_clock": 1, "tokens": 4}],
        "revenue_usd_micros": 100,
        "idempotency_key": "first",
    }
    delta = encode_binary_frame(BinaryFrameType.DELTA_PUSH, {**data, "payload": payload}, tenant="17")
    assert _session(key_for("reader", grant="r07:read"), delta)[-1]["code"] == 1008
    assert _session(key_for(tenant="18"), delta)[-1]["code"] == 1007
    assert not OpenNotionUsageLedger.objects.exists()
    opened, first, replay = _session(auth, delta, delta)
    assert opened == {"type": "websocket.accept"}
    assert first == replay
    kind, ack = decode_binary_frame(first["bytes"], tenant="17")
    assert kind == BinaryFrameType.DELTA_ACK
    assert ack["payload"]["total_cost_usd_micros"] == 8
    assert "receipts" not in ack["payload"]
    assert OpenNotionUsageLedger.objects.get().cost_usd_micros == 8
    sync = _session(auth, resume)[-1]
    assert decode_binary_frame(sync["bytes"], tenant="17") == (BinaryFrameType.SNAPSHOT_SYNC, ack)
    OpenNotionApiKey.objects.filter(actor_id="alice").update(is_active=False)
    assert _session(auth, resume) == [{"type": "websocket.close", "code": 1008}]


@pytest.mark.django_db(transaction=True)
def test_independent_sessions_do_not_share_a_single_exchange_thread(monkeypatch: pytest.MonkeyPatch) -> None:
    credentials = [key_for(tenant=tenant) for tenant in ("17", "18")]
    exchange = f03_socket._exchange
    concurrent = Barrier(2, timeout=10)

    def synchronize(auth: str, data: bytes | None, tenant: str | None) -> tuple[str, bytes]:
        concurrent.wait()
        return exchange(auth, data, tenant)

    monkeypatch.setattr(f03_socket, "_exchange", synchronize)

    async def connect(auth: str) -> None:
        messages = iter([{"type": "websocket.connect"}, {"type": "websocket.disconnect"}])
        replies: list[dict[str, Any]] = []

        async def receive() -> dict[str, Any]:
            return next(messages)

        async def send(reply: dict[str, Any]) -> None:
            replies.append(reply)

        scope = {"type": "websocket", "path": PATH, "headers": [(b"authorization", auth.encode())]}
        await application(scope, receive, send)
        assert replies == [{"type": "websocket.accept"}]

    async def connect_both() -> None:
        await asyncio.gather(*(connect(auth) for auth in credentials))

    async_to_sync(connect_both)()
