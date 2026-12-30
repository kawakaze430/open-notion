"""FinOps binary WebSocket adapter. Authenticate at upgrade and again on every frame."""

from __future__ import annotations

import io
import json
from collections.abc import Awaitable, Callable
from typing import Any

from django.core.handlers.wsgi import WSGIRequest
from django.db import close_old_connections

from asgiref.sync import sync_to_async
from rest_framework.request import Request

from posthog.open_notion_core.auth_guard import AuthGuardError, authenticate_request, enforce_rate_limit
from posthog.open_notion_core.feature_models.f03_models import OpenNotionF03FinOpsState
from posthog.open_notion_core.features.f03_finops_margin import PerTenantAiCostMarginFinOpsView
from posthog.open_notion_core.features.f03_frames import BinaryFrameType, decode_binary_frame, encode_binary_frame
from posthog.open_notion_core.features.f03_reconcile import _name

PATH = "/api/v2/open_notion/f03/finops/stream/"
Message = dict[str, Any]


def _request(auth: str, key: str = "", body: bytes = b"") -> WSGIRequest:
    return WSGIRequest(
        {
            "REQUEST_METHOD": "POST" if body else "GET",
            "PATH_INFO": "/api/v2/open_notion/f03/finops/",
            "CONTENT_TYPE": "application/json",
            "CONTENT_LENGTH": str(len(body)),
            "HTTP_AUTHORIZATION": auth,
            "HTTP_IDEMPOTENCY_KEY": key,
            "wsgi.input": io.BytesIO(body),
            "wsgi.url_scheme": "https",
        }
    )


def _snapshot(payload: Message) -> Message:
    return {key: value for key, value in payload.items() if key not in ("receipts", "annotations")}


def _exchange(auth: str, data: bytes | None, tenant: str | None) -> tuple[str, bytes]:
    close_old_connections()
    try:
        who = authenticate_request(Request(_request(auth)), required_permission="r07:read", target_tenant_id=tenant)
        tenant = who.tenant_id
        enforce_rate_limit(tenant, "R07-F03:read")
        if data is None:
            return tenant, b""
        kind, frame = decode_binary_frame(data, tenant=tenant)
        payload = frame["payload"]
        if kind == BinaryFrameType.DELTA_PUSH:
            key = payload.pop("idempotency_key", None)
            if not isinstance(key, str):
                raise ValueError("Missing request key.")
            body = json.dumps(payload, allow_nan=False).encode()
            response = PerTenantAiCostMarginFinOpsView.as_view()(_request(auth, key, body))
            if response.status_code != 201:
                raise AuthGuardError(response.status_code, "write_denied", "Write declined.")
            result = _snapshot(response.data["record"]["payload_json"])
            reply = BinaryFrameType.DELTA_ACK
        elif kind == BinaryFrameType.RECONNECT_CATCHUP:
            record = (
                OpenNotionF03FinOpsState.objects.filter(tenant_id=tenant, domain_ref=_name(payload.get("period")))
                .order_by("-created_at", "-id")
                .first()
            )
            if record is None or record.is_deleted:
                raise ValueError("Unknown period.")
            result = _snapshot(record.payload_json)
            reply = BinaryFrameType.SNAPSHOT_SYNC
        elif kind == BinaryFrameType.HEARTBEAT:
            result = {}
            reply = kind
        else:
            raise ValueError("Invalid client frame type.")
        vector = result.get("vector_clock", {})
        frame.update(vector_clock=vector, lamport_clock=max(vector.values(), default=0), payload=result)
        return tenant, encode_binary_frame(reply, frame, tenant=tenant)
    finally:
        close_old_connections()


async def application(
    scope: Message, receive: Callable[[], Awaitable[Message]], send: Callable[[Message], Awaitable[None]]
) -> None:
    if scope["type"] != "websocket":
        raise ValueError("Only WebSockets are supported.")
    if (await receive())["type"] != "websocket.connect":
        return
    keys = [value for name, value in scope["headers"] if name.lower() == b"authorization"]
    if scope["path"] != PATH or len(keys) != 1 or not keys[0] or scope.get("query_string"):
        await send({"type": "websocket.close", "code": 1008})
        return
    try:
        auth = keys[0].decode("ascii")
        # Each exchange owns its database work. Only bytes and tenant IDs cross the thread boundary.
        exchange = sync_to_async(_exchange, thread_sensitive=False)
        tenant, _ = await exchange(auth, None, None)
        await send({"type": "websocket.accept"})
        while True:
            event = await receive()
            if event["type"] == "websocket.disconnect":
                return
            data = event.get("bytes")
            if not isinstance(data, bytes):
                raise ValueError("Expected a binary frame.")
            _, reply = await exchange(auth, data, tenant)
            await send({"type": "websocket.send", "bytes": reply})
    except AuthGuardError as exc:
        await send({"type": "websocket.close", "code": 1013 if exc.status_code in (429, 503) else 1008})
    except (ValueError, OverflowError, RecursionError):
        await send({"type": "websocket.close", "code": 1007})
