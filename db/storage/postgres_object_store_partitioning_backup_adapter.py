from __future__ import annotations

import json
import sqlite3
import threading
from datetime import UTC, datetime
from typing import Any

from .contracts import PRIMARY_TABLE_NAME, ObjectStoreBackendProtocol, PostgresBackendProtocol, StateStoreProtocol
from .postgres_object_store_partitioning_backup_schema import StorageBackend, sha256_hex

AUDIT_TABLE_NAME: str = "open_notion_storage_partition_audit_f17"
IDEMPOTENCY_TABLE_NAME: str = "open_notion_storage_partition_idem_f17"
SNAPSHOT_TABLE_NAME: str = "open_notion_storage_partition_snapshots_f17"


class SQLiteFallbackStateStore(StateStoreProtocol):
    """Thread-safe SQLite persistence store for R07-F17 catalog, audit chain, idempotency, and snapshots."""

    def __init__(self, db_path: str = ":memory:") -> None:
        self._db_path = db_path
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {PRIMARY_TABLE_NAME} (
                    record_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            cur.execute(
                f"""
                CREATE INDEX IF NOT EXISTS idx_{PRIMARY_TABLE_NAME}_tenant
                ON {PRIMARY_TABLE_NAME} (tenant_id, updated_at)
                """
            )
            cur.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {AUDIT_TABLE_NAME} (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    record_id TEXT NOT NULL,
                    sequence INTEGER NOT NULL,
                    entry_json TEXT NOT NULL
                )
                """
            )
            cur.execute(
                f"""
                CREATE INDEX IF NOT EXISTS idx_{AUDIT_TABLE_NAME}_record_seq
                ON {AUDIT_TABLE_NAME} (record_id, sequence)
                """
            )
            cur.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {IDEMPOTENCY_TABLE_NAME} (
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    request_fingerprint TEXT NOT NULL,
                    record_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, idempotency_key)
                )
                """
            )
            cur.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {SNAPSHOT_TABLE_NAME} (
                    uri TEXT PRIMARY KEY,
                    manifest_bytes BLOB NOT NULL,
                    checksum_sha256 TEXT NOT NULL,
                    stored_at TEXT NOT NULL
                )
                """
            )
            self._conn.commit()

    @property
    def connection(self) -> sqlite3.Connection:
        return self._conn

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def save_record(self, record_id: str, tenant_id: str, payload: dict[str, Any]) -> None:
        now_iso = datetime.now(tz=UTC).isoformat()
        encoded = json.dumps(payload, sort_keys=True, default=str)
        with self._lock:
            self._conn.execute(
                f"""
                INSERT INTO {PRIMARY_TABLE_NAME} (record_id, tenant_id, payload_json, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(record_id) DO UPDATE SET
                    tenant_id = excluded.tenant_id,
                    payload_json = excluded.payload_json,
                    updated_at = excluded.updated_at
                """,
                (record_id, tenant_id, encoded, now_iso),
            )
            self._conn.commit()

    def get_record(self, record_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                f"SELECT payload_json FROM {PRIMARY_TABLE_NAME} WHERE record_id = ?",
                (record_id,),
            ).fetchone()
        if row is None:
            return None
        loaded = json.loads(str(row["payload_json"]))
        return dict(loaded) if isinstance(loaded, dict) else None

    def list_records(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                f"SELECT payload_json FROM {PRIMARY_TABLE_NAME} WHERE tenant_id = ? ORDER BY updated_at DESC",
                (tenant_id,),
            ).fetchall()
        results: list[dict[str, Any]] = []
        for row in rows:
            loaded = json.loads(str(row["payload_json"]))
            if isinstance(loaded, dict):
                results.append(loaded)
        return results

    def count_records(self) -> int:
        with self._lock:
            row = self._conn.execute(f"SELECT COUNT(*) AS cnt FROM {PRIMARY_TABLE_NAME}").fetchone()
        return int(row["cnt"]) if row is not None else 0

    def delete_record(self, record_id: str, tenant_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute(
                f"DELETE FROM {PRIMARY_TABLE_NAME} WHERE record_id = ? AND tenant_id = ?",
                (record_id, tenant_id),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def append_audit_entry(self, entry: dict[str, Any]) -> None:
        encoded = json.dumps(entry, sort_keys=True, default=str)
        with self._lock:
            self._conn.execute(
                f"""
                INSERT INTO {AUDIT_TABLE_NAME} (record_id, sequence, entry_json)
                VALUES (?, ?, ?)
                """,
                (str(entry["record_id"]), int(entry["sequence"]), encoded),
            )
            self._conn.commit()

    def list_audit_entries(self, record_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                f"SELECT entry_json FROM {AUDIT_TABLE_NAME} WHERE record_id = ? ORDER BY sequence ASC, id ASC",
                (record_id,),
            ).fetchall()
        entries: list[dict[str, Any]] = []
        for row in rows:
            loaded = json.loads(str(row["entry_json"]))
            if isinstance(loaded, dict):
                entries.append(loaded)
        return entries

    def get_idempotency_entry(self, tenant_id: str, idempotency_key: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                f"""
                SELECT tenant_id, idempotency_key, request_fingerprint, record_id, created_at
                FROM {IDEMPOTENCY_TABLE_NAME}
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        return {
            "tenant_id": str(row["tenant_id"]),
            "idempotency_key": str(row["idempotency_key"]),
            "request_fingerprint": str(row["request_fingerprint"]),
            "record_id": str(row["record_id"]),
            "created_at": str(row["created_at"]),
        }

    def save_idempotency_entry(
        self,
        tenant_id: str,
        idempotency_key: str,
        request_fingerprint: str,
        record_id: str,
    ) -> None:
        now_iso = datetime.now(tz=UTC).isoformat()
        with self._lock:
            self._conn.execute(
                f"""
                INSERT OR REPLACE INTO {IDEMPOTENCY_TABLE_NAME}
                    (tenant_id, idempotency_key, request_fingerprint, record_id, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (tenant_id, idempotency_key, request_fingerprint, record_id, now_iso),
            )
            self._conn.commit()

    def save_snapshot_blob(self, uri: str, manifest_bytes: bytes, checksum_sha256: str) -> None:
        now_iso = datetime.now(tz=UTC).isoformat()
        with self._lock:
            self._conn.execute(
                f"""
                INSERT INTO {SNAPSHOT_TABLE_NAME} (uri, manifest_bytes, checksum_sha256, stored_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(uri) DO UPDATE SET
                    manifest_bytes = excluded.manifest_bytes,
                    checksum_sha256 = excluded.checksum_sha256,
                    stored_at = excluded.stored_at
                """,
                (uri, sqlite3.Binary(manifest_bytes), checksum_sha256, now_iso),
            )
            self._conn.commit()

    def get_snapshot_blob(self, uri: str) -> tuple[bytes, str] | None:
        with self._lock:
            row = self._conn.execute(
                f"SELECT manifest_bytes, checksum_sha256 FROM {SNAPSHOT_TABLE_NAME} WHERE uri = ?",
                (uri,),
            ).fetchone()
        if row is None:
            return None
        return (bytes(row["manifest_bytes"]), str(row["checksum_sha256"]))


class PostgresObjectStoreAdapter:
    """Adapter coordinating Postgres + S3 object-store operations with automatic SQLite degraded fallback."""

    def __init__(
        self,
        fallback_store: SQLiteFallbackStateStore | None = None,
        postgres_backend: PostgresBackendProtocol | None = None,
        object_store_backend: ObjectStoreBackendProtocol | None = None,
    ) -> None:
        self._fallback = fallback_store or SQLiteFallbackStateStore()
        self._postgres = postgres_backend
        self._object_store = object_store_backend
        self._last_fallback_reason: str | None = None

    @property
    def fallback_store(self) -> SQLiteFallbackStateStore:
        return self._fallback

    def execute_ddl_and_save_record(
        self,
        record_id: str,
        tenant_id: str,
        payload: dict[str, Any],
        ddl_statements: list[str],
    ) -> tuple[StorageBackend, bool, str | None]:
        """Execute DDL and persist record in Postgres, falling back to SQLite if Postgres is unavailable."""
        degraded = False
        reason: str | None = None
        backend = StorageBackend.POSTGRES_S3

        if self._postgres is None:
            degraded = True
            backend = StorageBackend.SQLITE_LOCAL_FALLBACK
            reason = "postgres_backend_unconfigured"
        else:
            try:
                applied = self._postgres.execute_partition_ddl(ddl_statements)
                if not applied:
                    raise RuntimeError("Postgres backend declined DDL execution.")
                self._postgres.save_catalog_record(record_id, tenant_id, payload)
            except Exception as exc:
                degraded = True
                backend = StorageBackend.SQLITE_LOCAL_FALLBACK
                reason = f"postgres_unavailable: {exc}"

        self._last_fallback_reason = reason
        self._fallback.save_record(record_id, tenant_id, payload)
        return (backend, degraded, reason)

    def get_record(self, record_id: str) -> dict[str, Any] | None:
        if self._postgres is not None:
            try:
                record = self._postgres.get_catalog_record(record_id)
                if record is not None:
                    return record
            except Exception as exc:
                self._last_fallback_reason = f"postgres_read_fallback: {exc}"
        return self._fallback.get_record(record_id)

    def list_records(self, tenant_id: str) -> list[dict[str, Any]]:
        if self._postgres is not None:
            try:
                return self._postgres.list_catalog_records(tenant_id)
            except Exception as exc:
                self._last_fallback_reason = f"postgres_list_fallback: {exc}"
        return self._fallback.list_records(tenant_id)

    def delete_record(self, record_id: str, tenant_id: str) -> bool:
        deleted_primary = False
        if self._postgres is not None:
            try:
                deleted_primary = self._postgres.delete_catalog_record(record_id, tenant_id)
            except Exception as exc:
                self._last_fallback_reason = f"postgres_delete_fallback: {exc}"
        deleted_fallback = self._fallback.delete_record(record_id, tenant_id)
        return deleted_primary or deleted_fallback

    def put_snapshot(
        self,
        uri: str,
        manifest_bytes: bytes,
        checksum_sha256: str,
    ) -> tuple[bool, str | None]:
        """Store backup snapshot manifest in S3 object store, falling back to local SQLite blob store."""
        stored_in_fallback = False
        reason: str | None = None

        if self._object_store is None:
            stored_in_fallback = True
            reason = "object_store_unconfigured"
        else:
            try:
                self._object_store.put_snapshot(uri, manifest_bytes, checksum_sha256)
            except Exception as exc:
                stored_in_fallback = True
                reason = f"object_store_unavailable: {exc}"

        if reason is not None:
            self._last_fallback_reason = reason
        self._fallback.save_snapshot_blob(uri, manifest_bytes, checksum_sha256)
        return (stored_in_fallback, reason)

    def verify_snapshot(self, uri: str, expected_checksum_sha256: str) -> tuple[bool, str | None, str]:
        """Verify stored snapshot bytes against expected SHA-256 digest."""
        if self._object_store is not None:
            try:
                raw = self._object_store.get_snapshot(uri)
                if raw is not None:
                    observed = sha256_hex(raw)
                    remote_ok = self._object_store.verify_snapshot_checksum(uri, expected_checksum_sha256)
                    matched = remote_ok and (observed == expected_checksum_sha256)
                    return (matched, observed, "object_store")
            except Exception as exc:
                self._last_fallback_reason = f"object_store_verify_fallback: {exc}"

        local_blob = self._fallback.get_snapshot_blob(uri)
        if local_blob is None:
            return (False, None, "sqlite_fallback_missing")
        raw_bytes, _recorded = local_blob
        observed_local = sha256_hex(raw_bytes)
        return (observed_local == expected_checksum_sha256, observed_local, "sqlite_local_fallback")

    def health_status(self) -> tuple[StorageBackend, bool, str | None]:
        """Inspect live backend reachability and report degraded fallback status."""
        reasons: list[str] = []
        pg_ok = False
        s3_ok = False

        if self._postgres is None:
            reasons.append("postgres_unconfigured")
        else:
            try:
                pg_ok = bool(self._postgres.health_check())
                if not pg_ok:
                    reasons.append("postgres_unhealthy")
            except Exception as exc:
                reasons.append(f"postgres_error: {exc}")

        if self._object_store is None:
            reasons.append("object_store_unconfigured")
        else:
            try:
                s3_ok = bool(self._object_store.health_check())
                if not s3_ok:
                    reasons.append("object_store_unhealthy")
            except Exception as exc:
                reasons.append(f"object_store_error: {exc}")

        if pg_ok and s3_ok:
            return (StorageBackend.POSTGRES_S3, False, None)
        combined = "; ".join(reasons) if reasons else self._last_fallback_reason
        return (StorageBackend.SQLITE_LOCAL_FALLBACK, True, combined)
