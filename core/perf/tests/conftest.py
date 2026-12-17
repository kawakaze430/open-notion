from __future__ import annotations

import json
import asyncio
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any

import pytest

from ..api import ASGIApp, create_standalone_asgi_app
from ..auth import HmacTokenAuthenticator
from ..contracts import Role
from ..edge_caching_streaming_latency_optimization_adapter import (
    AdaptiveTenantLRUCache,
    SingleflightGroup,
    SQLiteFallbackStateStore,
)
from ..edge_caching_streaming_latency_optimization_service import EdgeCachingStreamingLatencyOptimizationService


@dataclass(frozen=True, slots=True)
class AsgiHttpResponse:
    """Captured response from invoking the standalone ASGI application."""

    status_code: int
    headers: dict[str, str]
    body: bytes

    def json(self) -> Any:
        return json.loads(self.body.decode("utf-8"))

    @property
    def text(self) -> str:
        return self.body.decode("utf-8")


AsgiRequestFn = Callable[
    [str, str, dict[str, Any] | None, dict[str, str] | None, str],
    AsgiHttpResponse,
]


@pytest.fixture
def authenticator() -> HmacTokenAuthenticator:
    return HmacTokenAuthenticator(secret="test-secret-r07-f21-hmac-key")


@pytest.fixture
def tenant_a_token(authenticator: HmacTokenAuthenticator) -> str:
    return authenticator.issue_token(subject="user-a", tenant_id="tenant-a", role=Role.OPERATOR)


@pytest.fixture
def tenant_b_token(authenticator: HmacTokenAuthenticator) -> str:
    return authenticator.issue_token(subject="user-b", tenant_id="tenant-b", role=Role.OPERATOR)


@pytest.fixture
def viewer_a_token(authenticator: HmacTokenAuthenticator) -> str:
    return authenticator.issue_token(subject="viewer-a", tenant_id="tenant-a", role=Role.VIEWER)


@pytest.fixture
def admin_a_token(authenticator: HmacTokenAuthenticator) -> str:
    return authenticator.issue_token(subject="admin-a", tenant_id="tenant-a", role=Role.ADMIN)


@pytest.fixture
def state_store() -> Iterator[SQLiteFallbackStateStore]:
    store = SQLiteFallbackStateStore(db_path=":memory:")
    yield store
    store.close()


@pytest.fixture
def cache_backend() -> AdaptiveTenantLRUCache:
    return AdaptiveTenantLRUCache(capacity=64, rng_seed=42)


@pytest.fixture
def service(
    cache_backend: AdaptiveTenantLRUCache,
    state_store: SQLiteFallbackStateStore,
    authenticator: HmacTokenAuthenticator,
) -> EdgeCachingStreamingLatencyOptimizationService:
    return EdgeCachingStreamingLatencyOptimizationService(
        cache=cache_backend,
        singleflight=SingleflightGroup(),
        store=state_store,
        authenticator=authenticator,
    )


@pytest.fixture
def asgi_app(service: EdgeCachingStreamingLatencyOptimizationService) -> ASGIApp:
    return create_standalone_asgi_app(service=service)


def call_asgi(
    app: ASGIApp,
    method: str,
    path: str,
    *,
    json_body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    query_string: str = "",
) -> AsgiHttpResponse:
    """Invoke an ASGI app synchronously for unit and integration testing."""
    raw_body = json.dumps(json_body).encode("utf-8") if json_body is not None else b""
    raw_headers: list[tuple[bytes, bytes]] = []
    if headers:
        for key, value in headers.items():
            raw_headers.append((key.lower().encode("latin-1"), value.encode("latin-1")))
    if json_body is not None and "content-type" not in {k.lower() for k in (headers or {})}:
        raw_headers.append((b"content-type", b"application/json"))

    scope: dict[str, Any] = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("utf-8"),
        "query_string": query_string.encode("utf-8"),
        "headers": raw_headers,
    }
    sent_body = False
    status_code = 500
    resp_headers: dict[str, str] = {}
    body_chunks: list[bytes] = []

    async def receive() -> dict[str, Any]:
        nonlocal sent_body
        if not sent_body:
            sent_body = True
            return {"type": "http.request", "body": raw_body, "more_body": False}
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: dict[str, Any]) -> None:
        nonlocal status_code
        msg_type = message.get("type")
        if msg_type == "http.response.start":
            status_code = int(message["status"])
            for k, v in message.get("headers", []):
                resp_headers[k.decode("latin-1").lower()] = v.decode("latin-1")
        elif msg_type == "http.response.body":
            chunk = message.get("body", b"")
            if isinstance(chunk, bytes):
                body_chunks.append(chunk)

    async def _invoke() -> None:
        await app(scope, receive, send)

    asyncio.run(_invoke())
    return AsgiHttpResponse(status_code=status_code, headers=resp_headers, body=b"".join(body_chunks))
