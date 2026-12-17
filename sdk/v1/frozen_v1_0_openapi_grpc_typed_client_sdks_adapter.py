"""SQLite fallback state store and frozen v1.0 OpenAPI/gRPC registry adapter for R07-F16."""

from __future__ import annotations

import copy
import json
import sqlite3
import threading
from typing import Any

from .contracts import FROZEN_API_VERSION, GRPC_PROTO_SYNTAX, OPENAPI_SPEC_VERSION, PRIMARY_TABLE
from .frozen_v1_0_openapi_grpc_typed_client_sdks_schema import (
    APIKeyGrantRecord,
    AuditLogEntry,
    FrozenSchemaDescriptor,
    ProtocolKind,
    StoreMode,
    canonical_sha256,
)

GENESIS_HASH = "0" * 64

FROZEN_V1_0_OPENAPI_SPEC: dict[str, Any] = {
    "openapi": OPENAPI_SPEC_VERSION,
    "info": {
        "title": "Open Notion Frozen v1.0 Public API",
        "version": FROZEN_API_VERSION,
        "x-feature-id": "R07-F16",
        "x-contract-namespace": "internal.core.v1",
        "x-frozen": True,
    },
    "paths": {
        "/v1/pages": {
            "get": {
                "operationId": "listPagesV1",
                "x-required-scope": "pages:read",
                "responses": {"200": {"description": "Paginated pages list"}},
            },
            "post": {
                "operationId": "createPageV1",
                "x-required-scope": "pages:write",
                "responses": {"201": {"description": "Created page"}},
            },
        },
        "/v1/databases": {
            "get": {
                "operationId": "listDatabasesV1",
                "x-required-scope": "databases:read",
                "responses": {"200": {"description": "Paginated databases list"}},
            },
            "post": {
                "operationId": "queryDatabaseV1",
                "x-required-scope": "databases:read",
                "responses": {"200": {"description": "Database query result"}},
            },
        },
        "/v1/grants": {
            "get": {
                "operationId": "listApiKeyGrantsV1",
                "x-required-scope": "grants:read",
                "responses": {"200": {"description": "Tenant API key grants"}},
            },
            "post": {
                "operationId": "mintApiKeyGrantV1",
                "x-required-scope": "grants:write",
                "responses": {"201": {"description": "Minted API key grant"}},
            },
        },
        "/v1/healthz": {
            "get": {
                "operationId": "healthCheckV1",
                "x-required-scope": "public",
                "responses": {"200": {"description": "Gateway health status"}},
            }
        },
    },
    "components": {
        "securitySchemes": {
            "ApiKeyAuth": {"type": "apiKey", "in": "header", "name": "X-Open-Notion-API-Key"},
            "BearerAuth": {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"},
        }
    },
}

FROZEN_V1_0_GRPC_DESCRIPTOR: dict[str, Any] = {
    "syntax": GRPC_PROTO_SYNTAX,
    "package": "open_notion.v1",
    "version": FROZEN_API_VERSION,
    "frozen": True,
    "service": "OpenNotionGatewayService",
    "methods": [
        {
            "name": "ValidateKey",
            "input_type": "ValidateKeyRequest",
            "output_type": "ValidateKeyResponse",
            "client_streaming": False,
            "server_streaming": False,
            "sla_ms": 15,
        },
        {
            "name": "MintGrant",
            "input_type": "MintGrantRequest",
            "output_type": "MintGrantResponse",
            "client_streaming": False,
            "server_streaming": False,
        },
        {
            "name": "RotateGrant",
            "input_type": "RotateGrantRequest",
            "output_type": "RotateGrantResponse",
            "client_streaming": False,
            "server_streaming": False,
        },
        {
            "name": "RevokeGrant",
            "input_type": "RevokeGrantRequest",
            "output_type": "RevokeGrantResponse",
            "client_streaming": False,
            "server_streaming": False,
        },
        {
            "name": "GetFrozenSchema",
            "input_type": "GetFrozenSchemaRequest",
            "output_type": "GetFrozenSchemaResponse",
            "client_streaming": False,
            "server_streaming": False,
        },
        {
            "name": "StreamGrantEvents",
            "input_type": "StreamGrantEventsRequest",
            "output_type": "GrantCloudEvent",
            "client_streaming": False,
            "server_streaming": True,
        },
    ],
}

FROZEN_V1_0_OPENAPI_DIGEST: str = canonical_sha256(FROZEN_V1_0_OPENAPI_SPEC)
FROZEN_V1_0_GRPC_DIGEST: str = canonical_sha256(FROZEN_V1_0_GRPC_DESCRIPTOR)

_REMOTE_ERRORS = (ConnectionError, TimeoutError, OSError, RuntimeError)


def compute_audit_entry_hash(
    *,
    prev_hash: str,
    event_id: str,
    tenant_id: str,
    record_id: str,
    action: str,
    actor: str,
    timestamp: str,
    payload_sha256: str,
) -> str:
    """Compute deterministic SHA-256 hash chaining an audit entry to prev_hash."""
    return canonical_sha256(
        {
            "prev_hash": prev_hash,
            "event_id": event_id,
            "tenant_id": tenant_id,
            "record_id": record_id,
            "action": action,
            "actor": actor,
            "timestamp": timestamp,
            "payload_sha256": payload_sha256,
        }
    )


class SQLiteFallbackStateStore:
    """Thread-safe SQLite state store for open_notion_api_key_grants_f16 and audit chain."""

    def __init__(self, db_path: str = ":memory:") -> None:
        self._db_path = db_path
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                f"""
                CREATE TABLE IF NOT EXISTS {PRIMARY_TABLE} (
                    record_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    key_hash TEXT NOT NULL,
                    status TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_{PRIMARY_TABLE}_tenant
                    ON {PRIMARY_TABLE} (tenant_id);
                CREATE INDEX IF NOT EXISTS idx_{PRIMARY_TABLE}_key_hash
                    ON {PRIMARY_TABLE} (key_hash);

                CREATE TABLE IF NOT EXISTS open_notion_idempotency_f16 (
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    request_hash TEXT NOT NULL,
                    response_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, idempotency_key)
                );

                CREATE TABLE IF NOT EXISTS open_notion_audit_chain_f16 (
                    sequence_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    record_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_audit_chain_f16_tenant_record
                    ON open_notion_audit_chain_f16 (tenant_id, record_id, sequence_id);
                """
            )
            self._conn.commit()

    @property
    def connection(self) -> sqlite3.Connection:
        """Expose underlying SQLite connection for diagnostics and tamper tests."""
        return self._conn

    def save_grant(self, grant: APIKeyGrantRecord) -> None:
        """Insert a new API key grant record."""
        payload_json = grant.model_dump_json()
        with self._lock:
            self._conn.execute(
                f"""
                INSERT INTO {PRIMARY_TABLE}
                    (record_id, tenant_id, key_hash, status, payload_json, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    grant.record_id,
                    grant.tenant_id,
                    grant.key_hash,
                    grant.status.value,
                    payload_json,
                    grant.created_at,
                    grant.updated_at,
                ),
            )
            self._conn.commit()

    def get_grant(self, record_id: str) -> APIKeyGrantRecord | None:
        """Fetch an API key grant record by primary ID."""
        with self._lock:
            row = self._conn.execute(
                f"SELECT payload_json FROM {PRIMARY_TABLE} WHERE record_id = ?",
                (record_id,),
            ).fetchone()
        if row is None:
            return None
        return APIKeyGrantRecord.model_validate_json(str(row["payload_json"]))

    def get_grant_by_key_hash(self, key_hash: str) -> APIKeyGrantRecord | None:
        """Fetch an API key grant record by SHA-256 key hash."""
        with self._lock:
            row = self._conn.execute(
                f"SELECT payload_json FROM {PRIMARY_TABLE} WHERE key_hash = ?",
                (key_hash,),
            ).fetchone()
        if row is None:
            return None
        return APIKeyGrantRecord.model_validate_json(str(row["payload_json"]))

    def list_grants(self, tenant_id: str) -> list[APIKeyGrantRecord]:
        """Return all grants belonging to tenant_id ordered by created_at."""
        with self._lock:
            rows = self._conn.execute(
                f"SELECT payload_json FROM {PRIMARY_TABLE} WHERE tenant_id = ? ORDER BY created_at ASC",
                (tenant_id,),
            ).fetchall()
        return [APIKeyGrantRecord.model_validate_json(str(row["payload_json"])) for row in rows]

    def update_grant(self, grant: APIKeyGrantRecord) -> None:
        """Update an existing API key grant record."""
        payload_json = grant.model_dump_json()
        with self._lock:
            self._conn.execute(
                f"""
                UPDATE {PRIMARY_TABLE}
                SET key_hash = ?, status = ?, payload_json = ?, updated_at = ?
                WHERE record_id = ? AND tenant_id = ?
                """,
                (
                    grant.key_hash,
                    grant.status.value,
                    payload_json,
                    grant.updated_at,
                    grant.record_id,
                    grant.tenant_id,
                ),
            )
            self._conn.commit()

    def count_grants(self) -> int:
        """Return total number of stored grants."""
        with self._lock:
            row = self._conn.execute(f"SELECT COUNT(*) AS cnt FROM {PRIMARY_TABLE}").fetchone()
        return int(row["cnt"]) if row is not None else 0

    def get_idempotency(self, tenant_id: str, idempotency_key: str) -> tuple[str, dict[str, Any]] | None:
        """Retrieve cached (request_hash, response_payload) for a tenant idempotency key."""
        with self._lock:
            row = self._conn.execute(
                """
                SELECT request_hash, response_json
                FROM open_notion_idempotency_f16
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        parsed = json.loads(str(row["response_json"]))
        if not isinstance(parsed, dict):
            return None
        return str(row["request_hash"]), parsed

    def save_idempotency(
        self,
        tenant_id: str,
        idempotency_key: str,
        request_hash: str,
        response_payload: dict[str, Any],
        created_at: str = "",
    ) -> None:
        """Persist idempotency key hash and response payload."""
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO open_notion_idempotency_f16
                    (tenant_id, idempotency_key, request_hash, response_json, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    tenant_id,
                    idempotency_key,
                    request_hash,
                    json.dumps(response_payload, sort_keys=True, separators=(",", ":")),
                    created_at,
                ),
            )
            self._conn.commit()

    def append_audit(
        self,
        tenant_id: str,
        record_id: str,
        action: str,
        actor: str,
        payload_sha256: str,
        event_id: str,
        timestamp: str,
    ) -> AuditLogEntry:
        """Append a SHA-256 hash-chained audit entry for (tenant_id, record_id)."""
        with self._lock:
            last_row = self._conn.execute(
                """
                SELECT entry_hash
                FROM open_notion_audit_chain_f16
                WHERE tenant_id = ? AND record_id = ?
                ORDER BY sequence_id DESC
                LIMIT 1
                """,
                (tenant_id, record_id),
            ).fetchone()
            prev_hash = str(last_row["entry_hash"]) if last_row is not None else GENESIS_HASH
            entry_hash = compute_audit_entry_hash(
                prev_hash=prev_hash,
                event_id=event_id,
                tenant_id=tenant_id,
                record_id=record_id,
                action=action,
                actor=actor,
                timestamp=timestamp,
                payload_sha256=payload_sha256,
            )
            cursor = self._conn.execute(
                """
                INSERT INTO open_notion_audit_chain_f16
                    (event_id, tenant_id, record_id, action, actor, timestamp,
                     payload_sha256, prev_hash, entry_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    tenant_id,
                    record_id,
                    action,
                    actor,
                    timestamp,
                    payload_sha256,
                    prev_hash,
                    entry_hash,
                ),
            )
            self._conn.commit()
            seq_id = int(cursor.lastrowid or 0)
        return AuditLogEntry(
            sequence_id=seq_id,
            event_id=event_id,
            tenant_id=tenant_id,
            record_id=record_id,
            action=action,
            actor=actor,
            timestamp=timestamp,
            payload_sha256=payload_sha256,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )

    def list_audit(self, tenant_id: str, record_id: str | None = None) -> list[AuditLogEntry]:
        """List audit chain entries for a tenant, optionally filtered by record_id."""
        with self._lock:
            if record_id is not None:
                rows = self._conn.execute(
                    """
                    SELECT sequence_id, event_id, tenant_id, record_id, action, actor,
                           timestamp, payload_sha256, prev_hash, entry_hash
                    FROM open_notion_audit_chain_f16
                    WHERE tenant_id = ? AND record_id = ?
                    ORDER BY sequence_id ASC
                    """,
                    (tenant_id, record_id),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT sequence_id, event_id, tenant_id, record_id, action, actor,
                           timestamp, payload_sha256, prev_hash, entry_hash
                    FROM open_notion_audit_chain_f16
                    WHERE tenant_id = ?
                    ORDER BY sequence_id ASC
                    """,
                    (tenant_id,),
                ).fetchall()
        return [
            AuditLogEntry(
                sequence_id=int(row["sequence_id"]),
                event_id=str(row["event_id"]),
                tenant_id=str(row["tenant_id"]),
                record_id=str(row["record_id"]),
                action=str(row["action"]),
                actor=str(row["actor"]),
                timestamp=str(row["timestamp"]),
                payload_sha256=str(row["payload_sha256"]),
                prev_hash=str(row["prev_hash"]),
                entry_hash=str(row["entry_hash"]),
            )
            for row in rows
        ]

    def health_check(self) -> dict[str, Any]:
        """Verify SQLite store readiness and return grant counts."""
        with self._lock:
            self._conn.execute("SELECT 1").fetchone()
        return {"ok": True, "db_path": self._db_path, "grants_count": self.count_grants()}

    def close(self) -> None:
        """Close underlying SQLite connection."""
        with self._lock:
            self._conn.close()


class GatewayRegistryAdapter:
    """Adapter bridging remote gateway/registry with SQLite + local cache degraded fallback."""

    def __init__(
        self,
        *,
        fallback_store: SQLiteFallbackStateStore | None = None,
        remote_backend: Any | None = None,
        force_degraded: bool = False,
    ) -> None:
        self._store = fallback_store or SQLiteFallbackStateStore(":memory:")
        self._remote_backend = remote_backend
        self._degraded_mode = force_degraded
        self._degraded_fallbacks = 0
        self._lock = threading.RLock()
        self._key_cache: dict[str, APIKeyGrantRecord] = {}
        self._local_schema_cache: dict[ProtocolKind, FrozenSchemaDescriptor] = {
            ProtocolKind.OPENAPI_3_1: FrozenSchemaDescriptor(
                schema_id="open-notion-openapi-v1.0",
                protocol=ProtocolKind.OPENAPI_3_1,
                api_version=FROZEN_API_VERSION,
                spec_version=OPENAPI_SPEC_VERSION,
                frozen=True,
                sha256_digest=FROZEN_V1_0_OPENAPI_DIGEST,
                document=copy.deepcopy(FROZEN_V1_0_OPENAPI_SPEC),
            ),
            ProtocolKind.GRPC_PROTO3: FrozenSchemaDescriptor(
                schema_id="open-notion-grpc-v1.0",
                protocol=ProtocolKind.GRPC_PROTO3,
                api_version=FROZEN_API_VERSION,
                spec_version=GRPC_PROTO_SYNTAX,
                frozen=True,
                sha256_digest=FROZEN_V1_0_GRPC_DIGEST,
                document=copy.deepcopy(FROZEN_V1_0_GRPC_DESCRIPTOR),
            ),
        }

    @property
    def store(self) -> SQLiteFallbackStateStore:
        """Return underlying SQLite fallback store."""
        return self._store

    @property
    def degraded_mode(self) -> bool:
        """Return True when operating in degraded fallback mode."""
        return self._degraded_mode

    @property
    def store_mode(self) -> StoreMode:
        """Return active persistence mode."""
        return StoreMode.DEGRADED_SQLITE if self._degraded_mode else StoreMode.PRIMARY

    @property
    def degraded_fallbacks_count(self) -> int:
        """Return number of remote failures handled by degraded fallback."""
        return self._degraded_fallbacks

    def _mark_degraded(self) -> None:
        with self._lock:
            self._degraded_mode = True
            self._degraded_fallbacks += 1

    def _try_remote(self, method_name: str, *args: Any, **kwargs: Any) -> tuple[bool, Any]:
        if self._remote_backend is None:
            return False, None
        remote_fn = getattr(self._remote_backend, method_name, None)
        if remote_fn is None:
            return False, None
        try:
            return True, remote_fn(*args, **kwargs)
        except _REMOTE_ERRORS:
            self._mark_degraded()
            return False, None

    def get_frozen_openapi_spec(self) -> FrozenSchemaDescriptor:
        """Return the frozen v1.0 OpenAPI 3.1 descriptor, falling back to local cache."""
        ok, remote_result = self._try_remote("get_frozen_openapi_spec")
        if ok and isinstance(remote_result, FrozenSchemaDescriptor):
            return remote_result
        return self._local_schema_cache[ProtocolKind.OPENAPI_3_1]

    def get_frozen_grpc_descriptor(self) -> FrozenSchemaDescriptor:
        """Return the frozen v1.0 gRPC proto3 descriptor, falling back to local cache."""
        ok, remote_result = self._try_remote("get_frozen_grpc_descriptor")
        if ok and isinstance(remote_result, FrozenSchemaDescriptor):
            return remote_result
        return self._local_schema_cache[ProtocolKind.GRPC_PROTO3]

    def verify_schema_digest(self, protocol: ProtocolKind, expected_digest: str) -> bool:
        """Verify expected_digest matches the immutable frozen v1.0 schema digest."""
        descriptor = (
            self.get_frozen_openapi_spec()
            if protocol == ProtocolKind.OPENAPI_3_1
            else self.get_frozen_grpc_descriptor()
        )
        return descriptor.sha256_digest == expected_digest

    def save_grant(self, grant: APIKeyGrantRecord) -> None:
        """Persist a new API key grant and warm local gateway key cache."""
        self._try_remote("save_grant", grant)
        self._store.save_grant(grant)
        with self._lock:
            self._key_cache[grant.key_hash] = grant

    def get_grant(self, record_id: str) -> APIKeyGrantRecord | None:
        """Retrieve a grant by record_id with remote-to-SQLite fallback."""
        ok, remote_result = self._try_remote("get_grant", record_id)
        if ok and isinstance(remote_result, APIKeyGrantRecord):
            return remote_result
        return self._store.get_grant(record_id)

    def get_grant_by_key_hash(self, key_hash: str) -> APIKeyGrantRecord | None:
        """Low-latency lookup of a grant by key_hash for <15ms gateway validation."""
        with self._lock:
            cached = self._key_cache.get(key_hash)
        if cached is not None:
            return cached
        ok, remote_result = self._try_remote("get_grant_by_key_hash", key_hash)
        if ok and isinstance(remote_result, APIKeyGrantRecord):
            with self._lock:
                self._key_cache[key_hash] = remote_result
            return remote_result
        found = self._store.get_grant_by_key_hash(key_hash)
        if found is not None:
            with self._lock:
                self._key_cache[key_hash] = found
        return found

    def list_grants(self, tenant_id: str) -> list[APIKeyGrantRecord]:
        """List all grants for tenant_id."""
        ok, remote_result = self._try_remote("list_grants", tenant_id)
        if ok and isinstance(remote_result, list):
            return remote_result
        return self._store.list_grants(tenant_id)

    def update_grant(self, grant: APIKeyGrantRecord, *, previous_key_hash: str | None = None) -> None:
        """Persist updated grant state and refresh local gateway cache."""
        self._try_remote("update_grant", grant)
        self._store.update_grant(grant)
        with self._lock:
            if previous_key_hash and previous_key_hash != grant.key_hash:
                self._key_cache.pop(previous_key_hash, None)
            self._key_cache[grant.key_hash] = grant

    def get_idempotency(self, tenant_id: str, idempotency_key: str) -> tuple[str, dict[str, Any]] | None:
        """Fetch stored idempotency record."""
        ok, remote_result = self._try_remote("get_idempotency", tenant_id, idempotency_key)
        if ok and isinstance(remote_result, tuple):
            return remote_result
        return self._store.get_idempotency(tenant_id, idempotency_key)

    def save_idempotency(
        self,
        tenant_id: str,
        idempotency_key: str,
        request_hash: str,
        response_payload: dict[str, Any],
        created_at: str = "",
    ) -> None:
        """Persist idempotency record."""
        self._try_remote("save_idempotency", tenant_id, idempotency_key, request_hash, response_payload)
        self._store.save_idempotency(tenant_id, idempotency_key, request_hash, response_payload, created_at)

    def append_audit(
        self,
        tenant_id: str,
        record_id: str,
        action: str,
        actor: str,
        payload_sha256: str,
        event_id: str,
        timestamp: str,
    ) -> AuditLogEntry:
        """Append audit chain entry."""
        self._try_remote("append_audit", tenant_id, record_id, action, actor, payload_sha256, event_id, timestamp)
        return self._store.append_audit(
            tenant_id=tenant_id,
            record_id=record_id,
            action=action,
            actor=actor,
            payload_sha256=payload_sha256,
            event_id=event_id,
            timestamp=timestamp,
        )

    def list_audit(self, tenant_id: str, record_id: str | None = None) -> list[AuditLogEntry]:
        """List audit chain entries."""
        return self._store.list_audit(tenant_id, record_id=record_id)

    def health_check(self) -> dict[str, Any]:
        """Return adapter and fallback store health diagnostics."""
        store_health = self._store.health_check()
        return {
            "ok": bool(store_health.get("ok")),
            "store_mode": self.store_mode.value,
            "degraded_mode": self._degraded_mode,
            "degraded_fallbacks": self._degraded_fallbacks,
            "grants_count": int(store_health.get("grants_count", 0)),
            "openapi_digest": FROZEN_V1_0_OPENAPI_DIGEST,
            "grpc_digest": FROZEN_V1_0_GRPC_DIGEST,
        }
