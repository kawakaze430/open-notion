from __future__ import annotations

import json
import asyncio
from collections.abc import Awaitable, Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from ..api import create_standalone_asgi_app
from ..auth import LocalRBACPolicy, sign_bearer_token
from ..r24_hybrid_lexical_vector_search_adapter_adapter import MeiliHybridSearchAdapter, SQLiteFallbackStateStore
from ..r24_hybrid_lexical_vector_search_adapter_service import HybridSearchAdapterService

ASGIApp = Callable[
    [
        dict[str, Any],
        Callable[[], Awaitable[dict[str, Any]]],
        Callable[[dict[str, Any]], Awaitable[None]],
    ],
    Awaitable[None],
]


@pytest.fixture
def tmp_db_path(tmp_path: Path) -> str:
    return str(tmp_path / "r07_f14_test.sqlite3")


@pytest.fixture
def hmac_secret() -> str:
    return "test-r07-f14-super-secret-key"


@pytest.fixture
def rbac_policy(hmac_secret: str) -> LocalRBACPolicy:
    return LocalRBACPolicy(secret=hmac_secret)


@pytest.fixture
def state_store(tmp_db_path: str) -> Iterator[SQLiteFallbackStateStore]:
    store = SQLiteFallbackStateStore(db_path=tmp_db_path)
    yield store
    store.close()


@pytest.fixture
def adapter(state_store: SQLiteFallbackStateStore) -> MeiliHybridSearchAdapter:
    return MeiliHybridSearchAdapter(store=state_store, available=True)


@pytest.fixture
def service(
    state_store: SQLiteFallbackStateStore,
    adapter: MeiliHybridSearchAdapter,
    rbac_policy: LocalRBACPolicy,
) -> HybridSearchAdapterService:
    return HybridSearchAdapterService(store=state_store, adapter=adapter, rbac=rbac_policy)


@pytest.fixture
def tenant_a_token(hmac_secret: str) -> str:
    return sign_bearer_token("alice@tenant-a", "tenant-a", ["editor"], hmac_secret)


@pytest.fixture
def tenant_b_token(hmac_secret: str) -> str:
    return sign_bearer_token("bob@tenant-b", "tenant-b", ["editor"], hmac_secret)


@pytest.fixture
def viewer_a_token(hmac_secret: str) -> str:
    return sign_bearer_token("viewer@tenant-a", "tenant-a", ["viewer"], hmac_secret)


@pytest.fixture
def asgi_app(service: HybridSearchAdapterService) -> ASGIApp:
    return create_standalone_asgi_app(service=service)


def call_asgi(
    app: ASGIApp,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: dict[str, Any] | bytes | None = None,
    query_string: str = "",
) -> tuple[int, dict[str, str], bytes]:
    """Synchronously invoke an ASGI 3.0 app via asyncio.run(_invoke())."""
    if isinstance(body, dict):
        body_bytes = json.dumps(body).encode("utf-8")
    elif isinstance(body, bytes):
        body_bytes = body
    else:
        body_bytes = b""

    raw_headers: list[tuple[bytes, bytes]] = []
    if headers:
        for key, value in headers.items():
            raw_headers.append((key.lower().encode("latin1"), value.encode("latin1")))

    scope: dict[str, Any] = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "path": path,
        "query_string": query_string.encode("utf-8"),
        "headers": raw_headers,
    }

    sent_body = False
    response_status = 500
    response_headers: dict[str, str] = {}
    response_chunks: list[bytes] = []

    async def receive() -> dict[str, Any]:
        nonlocal sent_body
        if not sent_body:
            sent_body = True
            return {"type": "http.request", "body": body_bytes, "more_body": False}
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: dict[str, Any]) -> None:
        nonlocal response_status, response_headers
        if message["type"] == "http.response.start":
            response_status = int(message["status"])
            response_headers = {k.decode("latin1").lower(): v.decode("latin1") for k, v in message.get("headers", [])}
        elif message["type"] == "http.response.body":
            chunk = message.get("body", b"")
            if chunk:
                response_chunks.append(bytes(chunk))

    async def _invoke() -> None:
        await app(scope, receive, send)

    asyncio.run(_invoke())
    return (response_status, response_headers, b"".join(response_chunks))
