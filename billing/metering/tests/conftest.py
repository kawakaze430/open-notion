"""Shared pytest fixtures and ASGI test helper for R07-F20."""

from __future__ import annotations

import json
import asyncio
from collections.abc import Iterator
from typing import Any

import pytest

from ..api import ASGIApp, create_standalone_asgi_app
from ..auth import HMACTokenAuthenticator
from ..contracts import BillingRole
from ..stripe_usage_metering_self_serve_billing_adapter import InMemoryStripeBillingAdapter, SQLiteFallbackStateStore
from ..stripe_usage_metering_self_serve_billing_service import StripeUsageMeteringSelfServeBillingService


def call_asgi_app(
    app: ASGIApp,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
    raw_body: bytes | None = None,
    query_string: str = "",
) -> tuple[int, dict[str, str], bytes]:
    """Invoke an ASGI 3.0 HTTP application synchronously in tests."""
    if raw_body is not None:
        body_bytes = raw_body
    elif json_body is not None:
        body_bytes = json.dumps(json_body).encode("utf-8")
    else:
        body_bytes = b""

    raw_headers: list[tuple[bytes, bytes]] = []
    if headers:
        for key, value in headers.items():
            raw_headers.append((key.lower().encode("latin-1"), value.encode("latin-1")))
    if body_bytes and not any(k == b"content-type" for k, _ in raw_headers):
        raw_headers.append((b"content-type", b"application/json"))

    scope: dict[str, Any] = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": path,
        "query_string": query_string.encode("utf-8"),
        "headers": raw_headers,
    }

    sent_body = False
    status_code = 500
    response_headers: dict[str, str] = {}
    chunks: list[bytes] = []

    async def _receive() -> dict[str, Any]:
        nonlocal sent_body
        if not sent_body:
            sent_body = True
            return {"type": "http.request", "body": body_bytes, "more_body": False}
        return {"type": "http.disconnect"}

    async def _send(message: dict[str, Any]) -> None:
        nonlocal status_code
        msg_type = message.get("type")
        if msg_type == "http.response.start":
            status_code = int(message.get("status", 500))
            for raw_k, raw_v in message.get("headers", []):
                k = raw_k.decode("latin-1").lower() if isinstance(raw_k, bytes) else str(raw_k).lower()
                v = raw_v.decode("latin-1") if isinstance(raw_v, bytes) else str(raw_v)
                response_headers[k] = v
        elif msg_type == "http.response.body":
            chunk = message.get("body", b"")
            if isinstance(chunk, bytes):
                chunks.append(chunk)

    async def _invoke() -> None:
        await app(scope, _receive, _send)

    asyncio.run(_invoke())
    return status_code, response_headers, b"".join(chunks)


@pytest.fixture
def authenticator() -> HMACTokenAuthenticator:
    """Return an isolated HMAC-SHA256 authenticator for tests."""
    return HMACTokenAuthenticator(secret_key="test-r07-f20-secret-key")


@pytest.fixture
def stripe_adapter() -> InMemoryStripeBillingAdapter:
    """Return an in-memory Stripe billing adapter."""
    return InMemoryStripeBillingAdapter(available=True)


@pytest.fixture
def sqlite_store() -> Iterator[SQLiteFallbackStateStore]:
    """Return an in-memory SQLiteFallbackStateStore and close it after each test."""
    store = SQLiteFallbackStateStore(db_path=":memory:")
    yield store
    store.close()


@pytest.fixture
def billing_service(
    sqlite_store: SQLiteFallbackStateStore,
    stripe_adapter: InMemoryStripeBillingAdapter,
    authenticator: HMACTokenAuthenticator,
) -> StripeUsageMeteringSelfServeBillingService:
    """Return a wired R07-F20 billing and metering service."""
    return StripeUsageMeteringSelfServeBillingService(
        store=sqlite_store,
        stripe_client=stripe_adapter,
        authenticator=authenticator,
        cache_ttl_seconds=30.0,
    )


@pytest.fixture
def asgi_app(billing_service: StripeUsageMeteringSelfServeBillingService) -> ASGIApp:
    """Return a standalone ASGI app backed by the test billing service."""
    return create_standalone_asgi_app(billing_service)


@pytest.fixture
def tenant_a_token(authenticator: HMACTokenAuthenticator) -> str:
    """Return an admin bearer token for tenant-alpha."""
    return authenticator.issue_token(
        subject="user-alpha-admin",
        tenant_id="tenant-alpha",
        roles=[BillingRole.ADMIN],
    )


@pytest.fixture
def tenant_b_token(authenticator: HMACTokenAuthenticator) -> str:
    """Return an operator bearer token for tenant-beta."""
    return authenticator.issue_token(
        subject="user-beta-op",
        tenant_id="tenant-beta",
        roles=[BillingRole.OPERATOR],
    )


@pytest.fixture
def tenant_a_viewer_token(authenticator: HMACTokenAuthenticator) -> str:
    """Return a read-only viewer bearer token for tenant-alpha."""
    return authenticator.issue_token(
        subject="user-alpha-viewer",
        tenant_id="tenant-alpha",
        roles=[BillingRole.VIEWER],
    )
