"""Pytest fixtures and ASGI test helpers for R07-F13."""

from __future__ import annotations

import json
import asyncio
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from ..api import ASGIApp, create_standalone_asgi_app
from ..auth import HMACBearerTokenCodec, LocalRBACPolicy, Principal, Role
from ..r03_cloudevents_durable_workflow_bridge_adapter import N8nCloudEventsThinAdapter, SQLiteFallbackStateStore
from ..r03_cloudevents_durable_workflow_bridge_schema import DeliveryTransportError
from ..r03_cloudevents_durable_workflow_bridge_service import CloudEventsWorkflowBridgeService

TEST_TOKEN_SECRET = "test-r07-f13-hmac-bearer-token-secret-key"
TEST_WEBHOOK_SECRET = "test-r07-f13-webhook-signature-secret-key"


class MutableClock:
    """Deterministic UTC clock for testing backoff, leases, and token expiry."""

    def __init__(self, start: datetime | None = None) -> None:
        self._now = start or datetime(2026, 12, 18, 12, 0, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self._now

    def advance(self, seconds: float) -> datetime:
        """Advance clock by the specified number of seconds."""
        self._now = self._now + timedelta(seconds=seconds)
        return self._now


@dataclass
class RecordedWebhookCall:
    """Captured outbound webhook call from N8nCloudEventsThinAdapter."""

    target_url: str
    headers: dict[str, str]
    payload: bytes
    timeout_seconds: float


class FakeWebhookTransport:
    """Controllable in-memory webhook transport for deterministic dispatch tests."""

    def __init__(self) -> None:
        self.calls: list[RecordedWebhookCall] = []
        self.scripted: list[tuple[int, str] | Exception] = []
        self.default_response: tuple[int, str] = (200, '{"ok":true}')
        self.delivery_counts_by_ce_id: dict[str, int] = {}

    def send(
        self,
        target_url: str,
        headers: dict[str, str],
        payload: bytes,
        timeout_seconds: float,
    ) -> tuple[int, str]:
        """Record call and return next scripted outcome or default response."""
        self.calls.append(
            RecordedWebhookCall(
                target_url=target_url,
                headers=dict(headers),
                payload=payload,
                timeout_seconds=timeout_seconds,
            )
        )
        outcome: tuple[int, str] | Exception = self.scripted.pop(0) if self.scripted else self.default_response
        if isinstance(outcome, Exception):
            raise outcome
        status_code, body = outcome
        if 200 <= status_code < 300:
            ce_id = headers.get("ce-id", "")
            self.delivery_counts_by_ce_id[ce_id] = self.delivery_counts_by_ce_id.get(ce_id, 0) + 1
        return status_code, body


def invoke_asgi(
    app: ASGIApp,
    *,
    method: str,
    path: str,
    headers: dict[str, str] | None = None,
    query_string: str = "",
    json_body: dict[str, Any] | None = None,
    raw_body: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    """Synchronously invoke an ASGI 3.0 application and return (status, headers, body)."""
    body_bytes = raw_body if raw_body is not None else (json.dumps(json_body).encode("utf-8") if json_body else b"")
    encoded_headers = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in (headers or {}).items()]
    scope: dict[str, Any] = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": path,
        "query_string": query_string.encode("utf-8"),
        "headers": encoded_headers,
    }

    sent_body = False

    async def receive() -> dict[str, Any]:
        nonlocal sent_body
        if not sent_body:
            sent_body = True
            return {"type": "http.request", "body": body_bytes, "more_body": False}
        return {"type": "http.disconnect"}

    response_status = 500
    response_headers: dict[str, str] = {}
    response_chunks: list[bytes] = []

    async def send(message: dict[str, Any]) -> None:
        nonlocal response_status
        msg_type = message.get("type")
        if msg_type == "http.response.start":
            response_status = int(message["status"])
            for k, v in message.get("headers", []):
                response_headers[bytes(k).decode("latin-1").lower()] = bytes(v).decode("latin-1")
        elif msg_type == "http.response.body":
            chunk = bytes(message.get("body", b""))
            if chunk:
                response_chunks.append(chunk)

    async def _invoke() -> None:
        await app(scope, receive, send)

    asyncio.run(_invoke())
    return response_status, response_headers, b"".join(response_chunks)


@pytest.fixture
def clock() -> MutableClock:
    """Return a deterministic UTC clock."""
    return MutableClock()


@pytest.fixture
def sqlite_store(tmp_path: Path) -> Iterator[SQLiteFallbackStateStore]:
    """Create a file-backed SQLiteFallbackStateStore in tmp_path."""
    store = SQLiteFallbackStateStore(db_path=tmp_path / "r07_f13_outbox.sqlite3")
    yield store
    store.close()


@pytest.fixture
def fake_transport() -> FakeWebhookTransport:
    """Return a controllable fake webhook transport."""
    return FakeWebhookTransport()


@pytest.fixture
def thin_adapter(fake_transport: FakeWebhookTransport) -> N8nCloudEventsThinAdapter:
    """Return an N8nCloudEventsThinAdapter wired to FakeWebhookTransport."""
    return N8nCloudEventsThinAdapter(
        transport=fake_transport,
        timeout_seconds=2.0,
        base_backoff_seconds=2.0,
        max_backoff_seconds=60.0,
        jitter_ratio=0.25,
    )


@pytest.fixture
def token_codec() -> HMACBearerTokenCodec:
    """Return an HMACBearerTokenCodec for test authentication."""
    return HMACBearerTokenCodec(secret=TEST_TOKEN_SECRET)


@pytest.fixture
def rbac_policy() -> LocalRBACPolicy:
    """Return a LocalRBACPolicy instance."""
    return LocalRBACPolicy()


@pytest.fixture
def bridge_service(
    sqlite_store: SQLiteFallbackStateStore,
    thin_adapter: N8nCloudEventsThinAdapter,
    rbac_policy: LocalRBACPolicy,
    clock: MutableClock,
) -> CloudEventsWorkflowBridgeService:
    """Return a fully wired CloudEventsWorkflowBridgeService."""
    return CloudEventsWorkflowBridgeService(
        store=sqlite_store,
        adapter=thin_adapter,
        rbac_policy=rbac_policy,
        webhook_secret=TEST_WEBHOOK_SECRET,
        clock=clock,
    )


@pytest.fixture
def admin_principal() -> Principal:
    """Return an admin principal in tenant-alpha."""
    return Principal(subject="alice@alpha.test", tenant_id="tenant-alpha", roles=(Role.ADMIN,))


@pytest.fixture
def tenant_b_principal() -> Principal:
    """Return an admin principal in tenant-beta for cross-tenant isolation tests."""
    return Principal(subject="bob@beta.test", tenant_id="tenant-beta", roles=(Role.ADMIN,))


@pytest.fixture
def viewer_principal() -> Principal:
    """Return a read-only viewer principal in tenant-alpha."""
    return Principal(subject="viewer@alpha.test", tenant_id="tenant-alpha", roles=(Role.VIEWER,))


@pytest.fixture
def admin_token(token_codec: HMACBearerTokenCodec, admin_principal: Principal) -> str:
    """Return a signed bearer token for admin_principal."""
    return token_codec.issue_token(admin_principal, ttl_seconds=3600)


@pytest.fixture
def tenant_b_token(token_codec: HMACBearerTokenCodec, tenant_b_principal: Principal) -> str:
    """Return a signed bearer token for tenant_b_principal."""
    return token_codec.issue_token(tenant_b_principal, ttl_seconds=3600)


@pytest.fixture
def viewer_token(token_codec: HMACBearerTokenCodec, viewer_principal: Principal) -> str:
    """Return a signed bearer token for viewer_principal."""
    return token_codec.issue_token(viewer_principal, ttl_seconds=3600)


@pytest.fixture
def asgi_app(
    bridge_service: CloudEventsWorkflowBridgeService,
    token_codec: HMACBearerTokenCodec,
) -> ASGIApp:
    """Return the standalone ASGI application bound to bridge_service."""
    return create_standalone_asgi_app(service=bridge_service, token_codec=token_codec)


__all__ = [
    "DeliveryTransportError",
    "FakeWebhookTransport",
    "MutableClock",
    "RecordedWebhookCall",
    "TEST_TOKEN_SECRET",
    "TEST_WEBHOOK_SECRET",
    "invoke_asgi",
]
