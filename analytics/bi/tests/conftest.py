from __future__ import annotations

import json
import asyncio
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import pytest

from analytics.bi.api import ASGIApp, create_standalone_asgi_app, set_default_service
from analytics.bi.auth import AuthTokenManager, Role
from analytics.bi.r37_embedded_analytics_executive_dashboards_adapter import (
    EmbedJWTKeyProvider,
    R37BIEngineAdapter,
    SQLiteFallbackStateStore,
)
from analytics.bi.r37_embedded_analytics_executive_dashboards_service import R37EmbeddedAnalyticsService


@dataclass(frozen=True)
class ASGIResponse:
    status_code: int
    headers: dict[str, str]
    body: bytes

    def json(self) -> Any:
        return json.loads(self.body.decode("utf-8"))

    @property
    def text(self) -> str:
        return self.body.decode("utf-8")


ASGIRequester = Callable[..., ASGIResponse]


@pytest.fixture()
def auth_manager() -> AuthTokenManager:
    return AuthTokenManager("test-r07-f23-auth-secret-key-2026")


@pytest.fixture()
def jwt_provider() -> EmbedJWTKeyProvider:
    return EmbedJWTKeyProvider(hmac_secret="test-r37-embed-jwt-hmac-secret-2026")


@pytest.fixture()
def state_store() -> SQLiteFallbackStateStore:
    store = SQLiteFallbackStateStore(":memory:")
    return store


@pytest.fixture()
def bi_engine() -> R37BIEngineAdapter:
    return R37BIEngineAdapter()


@pytest.fixture()
def service(
    state_store: SQLiteFallbackStateStore,
    jwt_provider: EmbedJWTKeyProvider,
    bi_engine: R37BIEngineAdapter,
    auth_manager: AuthTokenManager,
) -> R37EmbeddedAnalyticsService:
    svc = R37EmbeddedAnalyticsService(
        state_store=state_store,
        jwt_provider=jwt_provider,
        bi_engine=bi_engine,
        auth_manager=auth_manager,
    )
    set_default_service(svc)
    return svc


@pytest.fixture()
def tenant_a_token(auth_manager: AuthTokenManager) -> str:
    return auth_manager.issue_token(
        subject="exec-alice",
        tenant_id="tenant-alpha",
        roles=[Role.EXECUTIVE],
    )


@pytest.fixture()
def tenant_b_token(auth_manager: AuthTokenManager) -> str:
    return auth_manager.issue_token(
        subject="exec-bob",
        tenant_id="tenant-beta",
        roles=[Role.EXECUTIVE],
    )


@pytest.fixture()
def viewer_token(auth_manager: AuthTokenManager) -> str:
    return auth_manager.issue_token(
        subject="viewer-carol",
        tenant_id="tenant-alpha",
        roles=[Role.VIEWER],
    )


@pytest.fixture()
def asgi_app(service: R37EmbeddedAnalyticsService) -> ASGIApp:
    return create_standalone_asgi_app(service)


@pytest.fixture()
def asgi_request(asgi_app: ASGIApp) -> ASGIRequester:
    def _request(
        method: str,
        path: str,
        *,
        body: dict[str, Any] | bytes | None = None,
        headers: dict[str, str] | None = None,
        token: str | None = None,
    ) -> ASGIResponse:
        raw_headers: list[tuple[bytes, bytes]] = []
        merged_headers = dict(headers or {})
        if token is not None:
            merged_headers["Authorization"] = f"Bearer {token}"
        if isinstance(body, dict):
            raw_body = json.dumps(body).encode("utf-8")
            merged_headers.setdefault("Content-Type", "application/json")
        elif isinstance(body, bytes):
            raw_body = body
        else:
            raw_body = b""

        for key, value in merged_headers.items():
            raw_headers.append((key.lower().encode("latin-1"), value.encode("latin-1")))

        scope: dict[str, Any] = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": method.upper(),
            "scheme": "http",
            "path": path,
            "raw_path": path.encode("ascii"),
            "query_string": b"",
            "headers": raw_headers,
        }

        body_sent = False

        async def _receive() -> dict[str, Any]:
            nonlocal body_sent
            if not body_sent:
                body_sent = True
                return {"type": "http.request", "body": raw_body, "more_body": False}
            return {"type": "http.request", "body": b"", "more_body": False}

        captured_status = 500
        captured_headers: dict[str, str] = {}
        captured_chunks: list[bytes] = []

        async def _send(message: dict[str, Any]) -> None:
            nonlocal captured_status
            msg_type = message.get("type")
            if msg_type == "http.response.start":
                captured_status = int(message.get("status", 500))
                for h_key, h_val in message.get("headers", []):
                    captured_headers[h_key.decode("latin-1").lower()] = h_val.decode("latin-1")
            elif msg_type == "http.response.body":
                chunk = message.get("body", b"")
                if isinstance(chunk, bytes):
                    captured_chunks.append(chunk)

        async def _invoke() -> None:
            await asgi_app(scope, _receive, _send)

        asyncio.run(_invoke())
        return ASGIResponse(
            status_code=captured_status,
            headers=captured_headers,
            body=b"".join(captured_chunks),
        )

    return _request
