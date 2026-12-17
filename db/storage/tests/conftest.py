from __future__ import annotations

import json
import asyncio
from collections.abc import Iterator
from typing import Any

import pytest

from db.storage.api import ASGIApp, create_standalone_asgi_app
from db.storage.auth import Principal, Role, sign_bearer_token
from db.storage.contracts import ObjectStoreBackendProtocol, PostgresBackendProtocol
from db.storage.postgres_object_store_partitioning_backup_adapter import (
    PostgresObjectStoreAdapter,
    SQLiteFallbackStateStore,
)
from db.storage.postgres_object_store_partitioning_backup_schema import sha256_hex
from db.storage.postgres_object_store_partitioning_backup_service import PartitionBackupService

TEST_HMAC_SECRET: str = "r07-f17-unit-test-secret"


class InMemoryPostgresBackend(PostgresBackendProtocol):
    """Healthy in-memory Postgres double for testing primary mode."""

    def __init__(self, *, healthy: bool = True, fail_ddl: bool = False) -> None:
        self.healthy = healthy
        self.fail_ddl = fail_ddl
        self.executed_ddls: list[list[str]] = []
        self.records: dict[str, dict[str, Any]] = {}

    def execute_partition_ddl(self, statements: list[str]) -> bool:
        if not self.healthy:
            raise ConnectionError("Primary Postgres unreachable")
        if self.fail_ddl:
            return False
        self.executed_ddls.append(list(statements))
        return True

    def save_catalog_record(self, record_id: str, tenant_id: str, payload: dict[str, Any]) -> None:
        if not self.healthy:
            raise ConnectionError("Primary Postgres unreachable")
        self.records[record_id] = dict(payload)

    def get_catalog_record(self, record_id: str) -> dict[str, Any] | None:
        if not self.healthy:
            raise ConnectionError("Primary Postgres unreachable")
        rec = self.records.get(record_id)
        return dict(rec) if rec is not None else None

    def list_catalog_records(self, tenant_id: str) -> list[dict[str, Any]]:
        if not self.healthy:
            raise ConnectionError("Primary Postgres unreachable")
        return [dict(r) for r in self.records.values() if r.get("tenant_id") == tenant_id]

    def delete_catalog_record(self, record_id: str, tenant_id: str) -> bool:
        if not self.healthy:
            raise ConnectionError("Primary Postgres unreachable")
        rec = self.records.get(record_id)
        if rec is not None and rec.get("tenant_id") == tenant_id:
            del self.records[record_id]
            return True
        return False

    def health_check(self) -> bool:
        return self.healthy


class InMemoryObjectStoreBackend(ObjectStoreBackendProtocol):
    """Healthy in-memory S3 object-store double for testing primary backup mode."""

    def __init__(self, *, healthy: bool = True) -> None:
        self.healthy = healthy
        self.objects: dict[str, tuple[bytes, str]] = {}

    def put_snapshot(self, uri: str, manifest_bytes: bytes, checksum_sha256: str) -> dict[str, Any]:
        if not self.healthy:
            raise ConnectionError("S3 object store unreachable")
        self.objects[uri] = (manifest_bytes, checksum_sha256)
        return {"uri": uri, "etag": checksum_sha256}

    def get_snapshot(self, uri: str) -> bytes | None:
        if not self.healthy:
            raise ConnectionError("S3 object store unreachable")
        item = self.objects.get(uri)
        return item[0] if item is not None else None

    def verify_snapshot_checksum(self, uri: str, expected_checksum_sha256: str) -> bool:
        if not self.healthy:
            raise ConnectionError("S3 object store unreachable")
        item = self.objects.get(uri)
        if item is None:
            return False
        return sha256_hex(item[0]) == expected_checksum_sha256

    def health_check(self) -> bool:
        return self.healthy


def call_asgi(
    app: ASGIApp,
    method: str,
    path: str,
    *,
    body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    query_string: str = "",
) -> tuple[int, dict[str, str], bytes]:
    """Synchronously invoke an ASGI 3.0 app using asyncio.run(_invoke())."""
    raw_body = json.dumps(body).encode("utf-8") if body is not None else b""
    hdr_list: list[tuple[bytes, bytes]] = []
    if headers:
        for k, v in headers.items():
            hdr_list.append((k.lower().encode("latin-1"), v.encode("latin-1")))
    if body is not None and not any(k == b"content-type" for k, _ in hdr_list):
        hdr_list.append((b"content-type", b"application/json"))

    scope: dict[str, Any] = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "path": path,
        "query_string": query_string.encode("utf-8"),
        "headers": hdr_list,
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
        return {"type": "http.disconnect"}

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
    return (response_status, response_headers, b"".join(response_chunks))


@pytest.fixture
def sqlite_store() -> Iterator[SQLiteFallbackStateStore]:
    store = SQLiteFallbackStateStore(":memory:")
    yield store
    store.close()


@pytest.fixture
def fallback_service(sqlite_store: SQLiteFallbackStateStore) -> PartitionBackupService:
    adapter = PostgresObjectStoreAdapter(fallback_store=sqlite_store)
    return PartitionBackupService(adapter=adapter)


@pytest.fixture
def primary_backends() -> tuple[InMemoryPostgresBackend, InMemoryObjectStoreBackend]:
    return (InMemoryPostgresBackend(), InMemoryObjectStoreBackend())


@pytest.fixture
def primary_service(
    sqlite_store: SQLiteFallbackStateStore,
    primary_backends: tuple[InMemoryPostgresBackend, InMemoryObjectStoreBackend],
) -> PartitionBackupService:
    pg, s3 = primary_backends
    adapter = PostgresObjectStoreAdapter(
        fallback_store=sqlite_store,
        postgres_backend=pg,
        object_store_backend=s3,
    )
    return PartitionBackupService(adapter=adapter)


@pytest.fixture
def tenant_a_principal() -> Principal:
    return Principal(
        subject="user-alice",
        tenant_id="tenant-alpha",
        roles=frozenset({Role.OPERATOR}),
    )


@pytest.fixture
def tenant_b_principal() -> Principal:
    return Principal(
        subject="user-bob",
        tenant_id="tenant-beta",
        roles=frozenset({Role.OPERATOR}),
    )


@pytest.fixture
def viewer_principal() -> Principal:
    return Principal(
        subject="user-viewer",
        tenant_id="tenant-alpha",
        roles=frozenset({Role.VIEWER}),
    )


@pytest.fixture
def tenant_a_token() -> str:
    return sign_bearer_token(
        subject="user-alice",
        tenant_id="tenant-alpha",
        roles=[Role.OPERATOR.value],
        secret=TEST_HMAC_SECRET,
    )


@pytest.fixture
def tenant_b_token() -> str:
    return sign_bearer_token(
        subject="user-bob",
        tenant_id="tenant-beta",
        roles=[Role.OPERATOR.value],
        secret=TEST_HMAC_SECRET,
    )


@pytest.fixture
def asgi_app(fallback_service: PartitionBackupService) -> ASGIApp:
    return create_standalone_asgi_app(fallback_service, token_secret=TEST_HMAC_SECRET)
