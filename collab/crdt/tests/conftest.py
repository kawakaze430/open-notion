from __future__ import annotations

import json
import asyncio
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from ..api import ASGIApp, create_standalone_asgi_app
from ..auth import AuthPrincipal, HMACTokenAuth
from ..contracts import Role
from ..r11_crdt_multiplayer_co_editing_presence_adapter import (
    OTelMetricsCollector,
    R11WebSocketRelayClient,
    SQLiteFallbackStateStore,
)
from ..r11_crdt_multiplayer_co_editing_presence_service import R11CRDTService

ASGIInvoker = Callable[..., tuple[int, dict[str, str], bytes]]


@pytest.fixture()
def auth_handler() -> HMACTokenAuth:
    return HMACTokenAuth(secret="test-r07-f22-secret-key")


@pytest.fixture()
def tenant_a_token(auth_handler: HMACTokenAuth) -> str:
    return auth_handler.issue_token(
        subject="user-alice",
        tenant_id="tenant-alpha",
        workspace_id="ws-alpha",
        roles=(Role.EDITOR, Role.ADMIN),
    )


@pytest.fixture()
def tenant_b_token(auth_handler: HMACTokenAuth) -> str:
    return auth_handler.issue_token(
        subject="user-bob",
        tenant_id="tenant-beta",
        workspace_id="ws-beta",
        roles=(Role.EDITOR,),
    )


@pytest.fixture()
def viewer_token(auth_handler: HMACTokenAuth) -> str:
    return auth_handler.issue_token(
        subject="user-viewer",
        tenant_id="tenant-alpha",
        workspace_id="ws-alpha",
        roles=(Role.VIEWER,),
    )


@pytest.fixture()
def principal_a(auth_handler: HMACTokenAuth, tenant_a_token: str) -> AuthPrincipal:
    return auth_handler.verify_token(tenant_a_token)


@pytest.fixture()
def principal_b(auth_handler: HMACTokenAuth, tenant_b_token: str) -> AuthPrincipal:
    return auth_handler.verify_token(tenant_b_token)


@pytest.fixture()
def principal_viewer(auth_handler: HMACTokenAuth, viewer_token: str) -> AuthPrincipal:
    return auth_handler.verify_token(viewer_token)


@pytest.fixture()
def sqlite_store(tmp_path: Path) -> Iterator[SQLiteFallbackStateStore]:
    store = SQLiteFallbackStateStore(db_path=str(tmp_path / "r07_f22_test.sqlite3"))
    yield store
    store.close()


@pytest.fixture()
def relay_client() -> R11WebSocketRelayClient:
    return R11WebSocketRelayClient(available=True)


@pytest.fixture()
def crdt_service(
    sqlite_store: SQLiteFallbackStateStore,
    relay_client: R11WebSocketRelayClient,
) -> R11CRDTService:
    return R11CRDTService(
        store=sqlite_store,
        relay=relay_client,
        metrics=OTelMetricsCollector(),
        presence_ttl_ms=5_000,
    )


@pytest.fixture()
def asgi_app(crdt_service: R11CRDTService, auth_handler: HMACTokenAuth) -> ASGIApp:
    return create_standalone_asgi_app(service=crdt_service, auth=auth_handler)


@pytest.fixture()
def invoke_asgi(asgi_app: ASGIApp) -> ASGIInvoker:
    def _call(
        method: str,
        path: str,
        *,
        body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        query_string: str = "",
    ) -> tuple[int, dict[str, str], bytes]:
        raw_body = json.dumps(body).encode("utf-8") if body is not None else b""
        req_headers = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in (headers or {}).items()]
        scope: dict[str, Any] = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "method": method.upper(),
            "path": path,
            "query_string": query_string.encode("utf-8"),
            "headers": req_headers,
        }
        sent_messages: list[dict[str, Any]] = []
        body_sent = False

        async def _receive() -> dict[str, Any]:
            nonlocal body_sent
            if not body_sent:
                body_sent = True
                return {"type": "http.request", "body": raw_body, "more_body": False}
            return {"type": "http.request", "body": b"", "more_body": False}

        async def _send(message: dict[str, Any]) -> None:
            sent_messages.append(message)

        async def _invoke() -> None:
            await asgi_app(scope, _receive, _send)

        asyncio.run(_invoke())

        status_code = 500
        resp_headers: dict[str, str] = {}
        chunks: list[bytes] = []
        for msg in sent_messages:
            if msg["type"] == "http.response.start":
                status_code = int(msg["status"])
                for raw_k, raw_v in msg.get("headers", []):
                    resp_headers[raw_k.decode("latin-1").lower()] = raw_v.decode("latin-1")
            elif msg["type"] == "http.response.body":
                chunks.append(msg.get("body", b""))
        return status_code, resp_headers, b"".join(chunks)

    return _call
