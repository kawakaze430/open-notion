from __future__ import annotations

import json
import asyncio
from collections.abc import Callable, Generator
from typing import Any

import pytest

from ..api import ASGIApp, create_standalone_asgi_app
from ..auth import HMACBearerTokenCodec, LocalRBACPolicy, Role
from ..typed_mcp_server_tool_schema_contract_adapter import (
    InProcessMCPGatewayClient,
    MCPGatewayThinAdapter,
    SQLiteFallbackStateStore,
)
from ..typed_mcp_server_tool_schema_contract_service import (
    StrictJSONSchemaValidator,
    TypedMCPServerToolSchemaContractService,
    TypedMCPToolRegistry,
)


@pytest.fixture()
def token_codec() -> HMACBearerTokenCodec:
    return HMACBearerTokenCodec(secret="test-r07-f12-hmac-secret-key")


@pytest.fixture()
def state_store() -> Generator[SQLiteFallbackStateStore]:
    store = SQLiteFallbackStateStore(db_path=":memory:")
    yield store
    store.close()


@pytest.fixture()
def gateway_client() -> InProcessMCPGatewayClient:
    return InProcessMCPGatewayClient(available=True)


@pytest.fixture()
def adapter(
    gateway_client: InProcessMCPGatewayClient,
    state_store: SQLiteFallbackStateStore,
) -> MCPGatewayThinAdapter:
    return MCPGatewayThinAdapter(client=gateway_client, store=state_store)


@pytest.fixture()
def service(
    adapter: MCPGatewayThinAdapter,
    token_codec: HMACBearerTokenCodec,
) -> TypedMCPServerToolSchemaContractService:
    return TypedMCPServerToolSchemaContractService(
        adapter=adapter,
        registry=TypedMCPToolRegistry(load_defaults=True),
        validator=StrictJSONSchemaValidator(),
        token_codec=token_codec,
        rbac_policy=LocalRBACPolicy(),
    )


@pytest.fixture()
def tenant_a_operator_token(token_codec: HMACBearerTokenCodec) -> str:
    return token_codec.sign_token(
        subject="user-a-op",
        tenant_id="tenant-a",
        roles=[Role.OPERATOR],
    )


@pytest.fixture()
def tenant_a_approver_token(token_codec: HMACBearerTokenCodec) -> str:
    return token_codec.sign_token(
        subject="user-a-approver",
        tenant_id="tenant-a",
        roles=[Role.APPROVER],
    )


@pytest.fixture()
def tenant_b_operator_token(token_codec: HMACBearerTokenCodec) -> str:
    return token_codec.sign_token(
        subject="user-b-op",
        tenant_id="tenant-b",
        roles=[Role.APPROVER],
    )


@pytest.fixture()
def asgi_app(service: TypedMCPServerToolSchemaContractService) -> ASGIApp:
    return create_standalone_asgi_app(service)


@pytest.fixture()
def make_r22_token(token_codec: HMACBearerTokenCodec) -> Callable[..., str]:
    def _factory(
        *,
        tenant_id: str = "tenant-a",
        tool_name: str = "notion.page.read",
        capability: str = "mcp:notion:read",
        subject: str = "user-a-op",
        ttl_seconds: int = 300,
    ) -> str:
        return token_codec.sign_r22_capability_token(
            subject=subject,
            tenant_id=tenant_id,
            tool_name=tool_name,
            capability=capability,
            ttl_seconds=ttl_seconds,
        )

    return _factory


def run_asgi_request(
    app: ASGIApp,
    *,
    method: str,
    path: str,
    headers: dict[str, str] | None = None,
    body: dict[str, Any] | bytes | None = None,
    query_string: str = "",
) -> tuple[int, dict[str, str], bytes]:
    """Invoke an ASGI 3.0 application synchronously and return (status, headers, body)."""
    raw_body: bytes
    if body is None:
        raw_body = b""
    elif isinstance(body, bytes):
        raw_body = body
    else:
        raw_body = json.dumps(body).encode("utf-8")

    raw_headers = [(key.lower().encode("latin-1"), value.encode("latin-1")) for key, value in (headers or {}).items()]
    scope: dict[str, Any] = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": path,
        "query_string": query_string.encode("latin-1"),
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
            return {"type": "http.request", "body": raw_body, "more_body": False}
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: dict[str, Any]) -> None:
        nonlocal response_status
        if message["type"] == "http.response.start":
            response_status = int(message["status"])
            for k, v in message.get("headers", []):
                response_headers[k.decode("latin-1").lower()] = v.decode("latin-1")
        elif message["type"] == "http.response.body":
            chunk = message.get("body", b"")
            if isinstance(chunk, bytes):
                response_chunks.append(chunk)

    async def _invoke() -> None:
        await app(scope, receive, send)

    asyncio.run(_invoke())
    return response_status, response_headers, b"".join(response_chunks)
