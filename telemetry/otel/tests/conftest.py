"""Pytest fixtures and ASGI test harness for R07-F11."""

from __future__ import annotations

import json
import asyncio
from collections.abc import Callable, Iterator
from typing import Any

import pytest

from telemetry.otel.api import ASGIApp, create_standalone_asgi_app
from telemetry.otel.auth import HMACTokenSigner, Principal, Role
from telemetry.otel.r07_telemetry_error_usage_metering_hook_adapter import (
    OtlpTelemetryAdapter,
    SQLiteFallbackStateStore,
)
from telemetry.otel.r07_telemetry_error_usage_metering_hook_service import TelemetryMeteringService

ASGICallFn = Callable[
    [str, str, dict[str, Any] | bytes | None, dict[str, str] | None, str],
    tuple[int, dict[str, str], bytes],
]


@pytest.fixture
def signer() -> HMACTokenSigner:
    """Return a deterministic HMAC-SHA256 bearer token signer."""
    return HMACTokenSigner(secret="test-r07-f11-secret-key-2026")


@pytest.fixture
def state_store() -> Iterator[SQLiteFallbackStateStore]:
    """Yield an in-memory SQLite state store and close it after each test."""
    store = SQLiteFallbackStateStore(db_path=":memory:")
    yield store
    store.close()


@pytest.fixture
def otlp_adapter() -> OtlpTelemetryAdapter:
    """Return a healthy in-memory OTLP exporter adapter."""
    return OtlpTelemetryAdapter(available=True)


@pytest.fixture
def service(
    state_store: SQLiteFallbackStateStore,
    otlp_adapter: OtlpTelemetryAdapter,
) -> TelemetryMeteringService:
    """Return a wired TelemetryMeteringService instance."""
    return TelemetryMeteringService(store=state_store, exporter=otlp_adapter)


@pytest.fixture
def tenant_a_admin() -> Principal:
    """Admin principal scoped to tenant-a."""
    return Principal(subject="alice@tenant-a", tenant_id="tenant-a", roles=(Role.ADMIN.value,))


@pytest.fixture
def tenant_b_admin() -> Principal:
    """Admin principal scoped to tenant-b."""
    return Principal(subject="bob@tenant-b", tenant_id="tenant-b", roles=(Role.ADMIN.value,))


@pytest.fixture
def tenant_a_viewer() -> Principal:
    """Read-only viewer principal scoped to tenant-a."""
    return Principal(subject="viewer@tenant-a", tenant_id="tenant-a", roles=(Role.VIEWER.value,))


@pytest.fixture
def tenant_a_auditor() -> Principal:
    """Auditor principal scoped to tenant-a."""
    return Principal(subject="auditor@tenant-a", tenant_id="tenant-a", roles=(Role.AUDITOR.value,))


@pytest.fixture
def tenant_a_token(signer: HMACTokenSigner, tenant_a_admin: Principal) -> str:
    """Signed bearer token for tenant-a admin."""
    return signer.sign(tenant_a_admin)


@pytest.fixture
def tenant_b_token(signer: HMACTokenSigner, tenant_b_admin: Principal) -> str:
    """Signed bearer token for tenant-b admin."""
    return signer.sign(tenant_b_admin)


@pytest.fixture
def viewer_token(signer: HMACTokenSigner, tenant_a_viewer: Principal) -> str:
    """Signed bearer token for tenant-a viewer."""
    return signer.sign(tenant_a_viewer)


@pytest.fixture
def auditor_token(signer: HMACTokenSigner, tenant_a_auditor: Principal) -> str:
    """Signed bearer token for tenant-a auditor."""
    return signer.sign(tenant_a_auditor)


@pytest.fixture
def asgi_app(service: TelemetryMeteringService, signer: HMACTokenSigner) -> ASGIApp:
    """Return the standalone ASGI app wired to the test service and signer."""
    return create_standalone_asgi_app(service=service, signer=signer)


@pytest.fixture
def asgi_call(asgi_app: ASGIApp) -> ASGICallFn:
    """Return a synchronous helper invoking the standalone ASGI app."""

    def _call(
        method: str,
        path: str,
        body: dict[str, Any] | bytes | None = None,
        headers: dict[str, str] | None = None,
        query_string: str = "",
    ) -> tuple[int, dict[str, str], bytes]:
        if isinstance(body, bytes):
            raw_body = body
        elif body is not None:
            raw_body = json.dumps(body).encode("utf-8")
        else:
            raw_body = b""

        header_list: list[tuple[bytes, bytes]] = []
        if headers:
            for key, value in headers.items():
                header_list.append((key.lower().encode("latin-1"), value.encode("latin-1")))

        scope: dict[str, Any] = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": method.upper(),
            "path": path,
            "query_string": query_string.encode("utf-8"),
            "headers": header_list,
        }
        body_sent = False
        response_status = 500
        response_headers: dict[str, str] = {}
        response_chunks: list[bytes] = []

        async def _receive() -> dict[str, Any]:
            nonlocal body_sent
            if not body_sent:
                body_sent = True
                return {"type": "http.request", "body": raw_body, "more_body": False}
            return {"type": "http.request", "body": b"", "more_body": False}

        async def _send(message: dict[str, Any]) -> None:
            nonlocal response_status
            if message["type"] == "http.response.start":
                response_status = int(message["status"])
                for key, value in message.get("headers", []):
                    response_headers[bytes(key).decode("latin-1").lower()] = bytes(value).decode("latin-1")
            elif message["type"] == "http.response.body":
                response_chunks.append(bytes(message.get("body", b"")))

        async def _invoke() -> None:
            await asgi_app(scope, _receive, _send)

        asyncio.run(_invoke())
        return (response_status, response_headers, b"".join(response_chunks))

    return _call
