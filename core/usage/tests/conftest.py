from __future__ import annotations

import json
import time
import asyncio
import importlib.util
from collections.abc import Callable, Iterator
from typing import Any

import pytest

try:
    import django
    from django.conf import settings

    if not settings.configured:
        installed_apps = [
            "django.contrib.contenttypes",
            "django.contrib.auth",
        ]
        rest_framework_cfg: dict[str, Any] = {"UNAUTHENTICATED_USER": None}
        if importlib.util.find_spec("rest_framework") is not None:
            installed_apps.append("rest_framework")
        if importlib.util.find_spec("drf_spectacular") is not None:
            installed_apps.append("drf_spectacular")
            rest_framework_cfg["DEFAULT_SCHEMA_CLASS"] = "drf_spectacular.openapi.AutoSchema"

        settings.configure(
            DEBUG=True,
            SECRET_KEY="r07-f08-test-secret-key",
            ALLOWED_HOSTS=["*"],
            ROOT_URLCONF="core.usage.urls",
            INSTALLED_APPS=installed_apps,
            REST_FRAMEWORK=rest_framework_cfg,
            SPECTACULAR_SETTINGS={
                "TITLE": "R07-F08 Usage Metering & Billing Pipeline API",
                "VERSION": "2.0.0",
            },
            DATABASES={
                "default": {
                    "ENGINE": "django.db.backends.sqlite3",
                    "NAME": ":memory:",
                }
            },
        )
        django.setup()
except ImportError:
    pass

from core.usage.api import ASGIApp, create_standalone_asgi_app  # noqa: E402
from core.usage.auth import sign_bearer_token  # noqa: E402
from core.usage.usage_metering_billing_pipeline_adapter import BillingMeteringAdapter, SQLiteFallbackStateStore  # noqa: E402
from core.usage.usage_metering_billing_pipeline_service import UsageMeteringBillingPipelineService  # noqa: E402

ASGIResponse = tuple[int, dict[str, str], bytes]
ASGICaller = Callable[..., ASGIResponse]


@pytest.fixture()
def signing_secret() -> str:
    return "test-r07-f08-hmac-signing-secret"


@pytest.fixture()
def sqlite_store() -> Iterator[SQLiteFallbackStateStore]:
    store = SQLiteFallbackStateStore(db_path=":memory:")
    yield store
    store.close()


@pytest.fixture()
def adapter(sqlite_store: SQLiteFallbackStateStore) -> BillingMeteringAdapter:
    return BillingMeteringAdapter(state_store=sqlite_store)


@pytest.fixture()
def service(adapter: BillingMeteringAdapter, signing_secret: str) -> UsageMeteringBillingPipelineService:
    return UsageMeteringBillingPipelineService(adapter=adapter, signing_secret=signing_secret)


@pytest.fixture()
def tenant_a_token(signing_secret: str) -> str:
    return sign_bearer_token(
        subject="user-a",
        tenant_id="tenant-alpha",
        roles=("operator",),
        secret=signing_secret,
    )


@pytest.fixture()
def tenant_b_token(signing_secret: str) -> str:
    return sign_bearer_token(
        subject="user-b",
        tenant_id="tenant-beta",
        roles=("operator",),
        secret=signing_secret,
    )


@pytest.fixture()
def viewer_token(signing_secret: str) -> str:
    return sign_bearer_token(
        subject="viewer-a",
        tenant_id="tenant-alpha",
        roles=("viewer",),
        secret=signing_secret,
    )


@pytest.fixture()
def expired_token(signing_secret: str) -> str:
    return sign_bearer_token(
        subject="expired-a",
        tenant_id="tenant-alpha",
        roles=("operator",),
        secret=signing_secret,
        ttl_seconds=10,
        now=int(time.time()) - 3600,
    )


@pytest.fixture()
def asgi_app(service: UsageMeteringBillingPipelineService, signing_secret: str) -> ASGIApp:
    return create_standalone_asgi_app(service=service, signing_secret=signing_secret)


@pytest.fixture()
def asgi_call(asgi_app: ASGIApp) -> ASGICaller:
    def _call(
        method: str,
        path: str,
        *,
        body: dict[str, Any] | bytes | None = None,
        headers: dict[str, str] | None = None,
        query_string: str = "",
    ) -> ASGIResponse:
        raw_body: bytes
        if body is None:
            raw_body = b""
        elif isinstance(body, bytes):
            raw_body = body
        else:
            raw_body = json.dumps(body).encode("utf-8")

        asgi_headers = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in (headers or {}).items()]
        scope: dict[str, Any] = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": method.upper(),
            "path": path,
            "query_string": query_string.encode("utf-8"),
            "headers": asgi_headers,
        }

        sent_body = False

        async def receive() -> dict[str, Any]:
            nonlocal sent_body
            if not sent_body:
                sent_body = True
                return {"type": "http.request", "body": raw_body, "more_body": False}
            return {"type": "http.request", "body": b"", "more_body": False}

        status_holder: list[int] = [500]
        resp_headers: dict[str, str] = {}
        resp_chunks: list[bytes] = []

        async def send(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                status_holder[0] = int(message["status"])
                for k_bytes, v_bytes in message.get("headers", []):
                    resp_headers[k_bytes.decode("latin-1").lower()] = v_bytes.decode("latin-1")
            elif message["type"] == "http.response.body":
                chunk = message.get("body", b"")
                if chunk:
                    resp_chunks.append(chunk)

        async def _invoke() -> None:
            await asgi_app(scope, receive, send)

        asyncio.run(_invoke())
        return status_holder[0], resp_headers, b"".join(resp_chunks)

    return _call
