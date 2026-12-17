"""Pytest fixtures and ASGI invocation helper for R07-F16 tests."""

from __future__ import annotations

import json
import asyncio
from collections.abc import Iterator
from typing import Any

import pytest

from ..api import ASGIApp, create_standalone_asgi_app
from ..auth import HMACTokenSigner, Principal, Role
from ..frozen_v1_0_openapi_grpc_typed_client_sdks_adapter import GatewayRegistryAdapter, SQLiteFallbackStateStore
from ..frozen_v1_0_openapi_grpc_typed_client_sdks_service import FrozenSDKService

TEST_HMAC_SECRET = "r07-f16-test-hmac-signing-secret-2026"


@pytest.fixture()
def signer() -> HMACTokenSigner:
    return HMACTokenSigner(TEST_HMAC_SECRET)


@pytest.fixture()
def store() -> Iterator[SQLiteFallbackStateStore]:
    state_store = SQLiteFallbackStateStore(":memory:")
    yield state_store
    state_store.close()


@pytest.fixture()
def adapter(store: SQLiteFallbackStateStore) -> GatewayRegistryAdapter:
    return GatewayRegistryAdapter(fallback_store=store)


@pytest.fixture()
def service(adapter: GatewayRegistryAdapter) -> FrozenSDKService:
    return FrozenSDKService(adapter=adapter)


@pytest.fixture()
def admin_principal() -> Principal:
    return Principal(
        subject="user-admin-1",
        tenant_id="tenant-alpha",
        roles=(Role.ADMIN,),
        scopes=("*",),
    )


@pytest.fixture()
def other_tenant_principal() -> Principal:
    return Principal(
        subject="user-admin-2",
        tenant_id="tenant-beta",
        roles=(Role.ADMIN,),
        scopes=("*",),
    )


@pytest.fixture()
def viewer_principal() -> Principal:
    return Principal(
        subject="user-viewer-1",
        tenant_id="tenant-alpha",
        roles=(Role.VIEWER,),
    )


@pytest.fixture()
def auditor_principal() -> Principal:
    return Principal(
        subject="user-auditor-1",
        tenant_id="tenant-alpha",
        roles=(Role.AUDITOR,),
    )


@pytest.fixture()
def admin_token(signer: HMACTokenSigner, admin_principal: Principal) -> str:
    return signer.sign(admin_principal, ttl_seconds=3600)


@pytest.fixture()
def other_tenant_token(signer: HMACTokenSigner, other_tenant_principal: Principal) -> str:
    return signer.sign(other_tenant_principal, ttl_seconds=3600)


@pytest.fixture()
def asgi_app(service: FrozenSDKService, signer: HMACTokenSigner) -> ASGIApp:
    return create_standalone_asgi_app(service=service, signer=signer)


def invoke_asgi(
    app: ASGIApp,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: dict[str, Any] | bytes | None = None,
    query_string: str = "",
) -> tuple[int, dict[str, str], bytes]:
    """Synchronously invoke an ASGI 3.0 app using asyncio.run(_invoke())."""
    raw_body: bytes
    if body is None:
        raw_body = b""
    elif isinstance(body, bytes):
        raw_body = body
    else:
        raw_body = json.dumps(body).encode("utf-8")

    encoded_headers: list[tuple[bytes, bytes]] = []
    for k, v in (headers or {}).items():
        encoded_headers.append((k.lower().encode("latin1"), v.encode("latin1")))

    scope: dict[str, Any] = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "path": path,
        "query_string": query_string.encode("latin1"),
        "headers": encoded_headers,
    }

    sent_body = False

    async def receive() -> dict[str, Any]:
        nonlocal sent_body
        if not sent_body:
            sent_body = True
            return {"type": "http.request", "body": raw_body, "more_body": False}
        return {"type": "http.request", "body": b"", "more_body": False}

    status_code = 500
    response_headers: dict[str, str] = {}
    response_chunks: list[bytes] = []

    async def send(message: dict[str, Any]) -> None:
        nonlocal status_code
        if message["type"] == "http.response.start":
            status_code = int(message["status"])
            for k, v in message.get("headers", []):
                response_headers[k.decode("latin1").lower()] = v.decode("latin1")
        elif message["type"] == "http.response.body":
            chunk = message.get("body", b"")
            if isinstance(chunk, bytes):
                response_chunks.append(chunk)

    async def _invoke() -> None:
        await app(scope, receive, send)

    asyncio.run(_invoke())
    return status_code, response_headers, b"".join(response_chunks)
