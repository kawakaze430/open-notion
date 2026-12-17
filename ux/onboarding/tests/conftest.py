from __future__ import annotations

import json
import asyncio
from collections.abc import Generator
from typing import Any

import pytest

from ..api import ASGIApp, create_standalone_asgi_app
from ..auth import AuthPrincipal, HMACTokenAuthority
from ..contracts import Role
from ..zero_friction_importer_interactive_templates_adapter import ExternalImporterGateway, SQLiteFallbackStateStore
from ..zero_friction_importer_interactive_templates_service import ZeroFrictionOnboardingService


class ASGIResponse:
    def __init__(self, status_code: int, headers: dict[str, str], body: bytes) -> None:
        self.status_code = status_code
        self.headers = headers
        self.body = body

    def json(self) -> Any:
        return json.loads(self.body.decode("utf-8"))

    @property
    def text(self) -> str:
        return self.body.decode("utf-8")


def invoke_asgi(
    app: ASGIApp,
    *,
    method: str = "GET",
    path: str = "",
    query_string: str = "",
    headers: dict[str, str] | None = None,
    json_body: Any | None = None,
    raw_body: bytes | None = None,
) -> ASGIResponse:
    if raw_body is not None:
        body_bytes = raw_body
    elif json_body is not None:
        body_bytes = json.dumps(json_body).encode("utf-8")
    else:
        body_bytes = b""

    raw_headers = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in (headers or {}).items()]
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
    response_chunks: list[bytes] = []

    async def receive() -> dict[str, Any]:
        nonlocal sent_body
        if not sent_body:
            sent_body = True
            return {"type": "http.request", "body": body_bytes, "more_body": False}
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: dict[str, Any]) -> None:
        nonlocal status_code
        if message["type"] == "http.response.start":
            status_code = int(message["status"])
            for k, v in message.get("headers", []):
                response_headers[k.decode("latin-1").lower()] = v.decode("latin-1")
        elif message["type"] == "http.response.body":
            chunk = message.get("body", b"")
            if isinstance(chunk, bytes):
                response_chunks.append(chunk)

    async def _invoke() -> None:
        await app(scope, receive, send)

    asyncio.run(_invoke())
    return ASGIResponse(status_code=status_code, headers=response_headers, body=b"".join(response_chunks))


@pytest.fixture
def token_authority() -> HMACTokenAuthority:
    return HMACTokenAuthority(secret_key="test-r07-f19-hmac-secret-key-32bytes")


@pytest.fixture
def store() -> Generator[SQLiteFallbackStateStore]:
    sqlite_store = SQLiteFallbackStateStore(":memory:")
    yield sqlite_store
    sqlite_store.close()


@pytest.fixture
def service(
    store: SQLiteFallbackStateStore,
    token_authority: HMACTokenAuthority,
) -> ZeroFrictionOnboardingService:
    return ZeroFrictionOnboardingService(
        store=store,
        gateway=ExternalImporterGateway(),
        token_authority=token_authority,
    )


@pytest.fixture
def asgi_app(service: ZeroFrictionOnboardingService) -> ASGIApp:
    return create_standalone_asgi_app(service=service)


@pytest.fixture
def tenant_a_token(token_authority: HMACTokenAuthority) -> str:
    return token_authority.mint_token(subject="alice@tenant-a", tenant_id="tenant-a", role=Role.EDITOR)


@pytest.fixture
def tenant_a_viewer_token(token_authority: HMACTokenAuthority) -> str:
    return token_authority.mint_token(subject="viewer@tenant-a", tenant_id="tenant-a", role=Role.VIEWER)


@pytest.fixture
def tenant_b_token(token_authority: HMACTokenAuthority) -> str:
    return token_authority.mint_token(subject="bob@tenant-b", tenant_id="tenant-b", role=Role.ADMIN)


@pytest.fixture
def tenant_a_principal(token_authority: HMACTokenAuthority, tenant_a_token: str) -> AuthPrincipal:
    return token_authority.verify_token(tenant_a_token)


@pytest.fixture
def tenant_b_principal(token_authority: HMACTokenAuthority, tenant_b_token: str) -> AuthPrincipal:
    return token_authority.verify_token(tenant_b_token)
