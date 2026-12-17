from __future__ import annotations

import json
import math
import sqlite3
import threading
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from .contracts import SQLITE_TABLE_NAME

DOCUMENTS_TABLE_NAME = "open_notion_search_documents_f14"
AUDIT_TABLE_NAME = "open_notion_search_audit_f14"
IDEMPOTENCY_TABLE_NAME = "open_notion_search_idempotency_f14"


def quantize_vector_int8(vector: Sequence[float]) -> tuple[list[int], float]:
    """Symmetric scalar int8 quantization for compact ANN vector storage."""
    if not vector:
        return ([], 1.0)
    max_abs = max(abs(float(v)) for v in vector)
    if max_abs == 0.0:
        return ([0] * len(vector), 1.0)
    scale = max_abs / 127.0
    quantized = [max(-127, min(127, int(round(float(v) / scale)))) for v in vector]
    return (quantized, scale)


def dequantize_vector_int8(quantized: Sequence[int], scale: float) -> list[float]:
    """Dequantize an int8 vector back into approximate float32 coordinates."""
    return [float(q) * scale for q in quantized]


def quantized_cosine_similarity(
    q_a: Sequence[int],
    scale_a: float,
    q_b: Sequence[int],
    scale_b: float,
) -> float:
    """Compute cosine similarity between two int8-quantized vectors."""
    if not q_a or not q_b or len(q_a) != len(q_b):
        return 0.0
    if scale_a <= 0.0 or scale_b <= 0.0:
        return 0.0
    dot = 0
    norm_a_sq = 0
    norm_b_sq = 0
    for a, b in zip(q_a, q_b, strict=True):
        dot += a * b
        norm_a_sq += a * a
        norm_b_sq += b * b
    if norm_a_sq == 0 or norm_b_sq == 0:
        return 0.0
    similarity = dot / (math.sqrt(norm_a_sq) * math.sqrt(norm_b_sq))
    return max(-1.0, min(1.0, similarity))


class SQLiteFallbackStateStore:
    """Durable SQLite persistence for sync checkpoints, documents, audit chain, and idempotency."""

    def __init__(self, db_path: str = ":memory:") -> None:
        self._db_path = db_path
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    @property
    def db_path(self) -> str:
        return self._db_path

    def _init_schema(self) -> None:
        with self._lock:
            cursor = self._conn.cursor()
            cursor.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {SQLITE_TABLE_NAME} (
                    record_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    index_name TEXT NOT NULL,
                    watermark TEXT NOT NULL,
                    cursor TEXT NOT NULL,
                    documents_synced INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    degraded_mode INTEGER NOT NULL,
                    metadata_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    audit_hash TEXT NOT NULL
                )
                """
            )
            cursor.execute(
                f"""
                CREATE INDEX IF NOT EXISTS idx_{SQLITE_TABLE_NAME}_tenant
                ON {SQLITE_TABLE_NAME} (tenant_id, updated_at DESC)
                """
            )
            cursor.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {DOCUMENTS_TABLE_NAME} (
                    tenant_id TEXT NOT NULL,
                    document_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    body TEXT NOT NULL,
                    embedding_int8_json TEXT NOT NULL,
                    embedding_scale REAL NOT NULL,
                    metadata_json TEXT NOT NULL,
                    tags_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, document_id)
                )
                """
            )
            cursor.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {AUDIT_TABLE_NAME} (
                    entry_id TEXT PRIMARY KEY,
                    sequence INTEGER NOT NULL,
                    record_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    payload_hash TEXT NOT NULL,
                    previous_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL,
                    timestamp TEXT NOT NULL
                )
                """
            )
            cursor.execute(
                f"""
                CREATE INDEX IF NOT EXISTS idx_{AUDIT_TABLE_NAME}_record
                ON {AUDIT_TABLE_NAME} (record_id, sequence ASC)
                """
            )
            cursor.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {IDEMPOTENCY_TABLE_NAME} (
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    request_hash TEXT NOT NULL,
                    status_code INTEGER NOT NULL,
                    response_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, idempotency_key)
                )
                """
            )
            self._conn.commit()

    def ping(self) -> bool:
        try:
            with self._lock:
                row = self._conn.execute("SELECT 1").fetchone()
            return row is not None and int(row[0]) == 1
        except sqlite3.Error:
            return False

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def save_checkpoint(self, record: dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                f"""
                INSERT INTO {SQLITE_TABLE_NAME} (
                    record_id, tenant_id, index_name, watermark, cursor,
                    documents_synced, status, degraded_mode, metadata_json,
                    created_at, updated_at, audit_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(record_id) DO UPDATE SET
                    index_name = excluded.index_name,
                    watermark = excluded.watermark,
                    cursor = excluded.cursor,
                    documents_synced = excluded.documents_synced,
                    status = excluded.status,
                    degraded_mode = excluded.degraded_mode,
                    metadata_json = excluded.metadata_json,
                    updated_at = excluded.updated_at,
                    audit_hash = excluded.audit_hash
                """,
                (
                    str(record["record_id"]),
                    str(record["tenant_id"]),
                    str(record["index_name"]),
                    str(record["watermark"]),
                    str(record["cursor"]),
                    int(record["documents_synced"]),
                    str(record["status"]),
                    1 if record.get("degraded_mode", False) else 0,
                    json.dumps(record.get("metadata", {}), sort_keys=True),
                    str(record["created_at"]),
                    str(record["updated_at"]),
                    str(record["audit_hash"]),
                ),
            )
            self._conn.commit()

    def _row_to_checkpoint(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "record_id": str(row["record_id"]),
            "tenant_id": str(row["tenant_id"]),
            "index_name": str(row["index_name"]),
            "watermark": str(row["watermark"]),
            "cursor": str(row["cursor"]),
            "documents_synced": int(row["documents_synced"]),
            "status": str(row["status"]),
            "degraded_mode": bool(row["degraded_mode"]),
            "metadata": json.loads(str(row["metadata_json"])),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
            "audit_hash": str(row["audit_hash"]),
        }

    def get_checkpoint(self, record_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                f"SELECT * FROM {SQLITE_TABLE_NAME} WHERE record_id = ?",
                (record_id,),
            ).fetchone()
        if row is None:
            return None
        return self._row_to_checkpoint(row)

    def list_checkpoints(self, tenant_id: str, *, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT * FROM {SQLITE_TABLE_NAME}
                WHERE tenant_id = ?
                ORDER BY updated_at DESC, record_id ASC
                LIMIT ?
                """,
                (tenant_id, max(1, int(limit))),
            ).fetchall()
        return [self._row_to_checkpoint(row) for row in rows]

    def save_document(self, document: dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                f"""
                INSERT INTO {DOCUMENTS_TABLE_NAME} (
                    tenant_id, document_id, title, body,
                    embedding_int8_json, embedding_scale,
                    metadata_json, tags_json, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(tenant_id, document_id) DO UPDATE SET
                    title = excluded.title,
                    body = excluded.body,
                    embedding_int8_json = excluded.embedding_int8_json,
                    embedding_scale = excluded.embedding_scale,
                    metadata_json = excluded.metadata_json,
                    tags_json = excluded.tags_json,
                    updated_at = excluded.updated_at
                """,
                (
                    str(document["tenant_id"]),
                    str(document["document_id"]),
                    str(document["title"]),
                    str(document["body"]),
                    json.dumps(document.get("embedding_int8", [])),
                    float(document.get("embedding_scale", 1.0)),
                    json.dumps(document.get("metadata", {}), sort_keys=True),
                    json.dumps(document.get("tags", [])),
                    str(document["updated_at"]),
                ),
            )
            self._conn.commit()

    def list_documents(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT * FROM {DOCUMENTS_TABLE_NAME}
                WHERE tenant_id = ?
                ORDER BY document_id ASC
                """,
                (tenant_id,),
            ).fetchall()
        return [
            {
                "tenant_id": str(row["tenant_id"]),
                "document_id": str(row["document_id"]),
                "title": str(row["title"]),
                "body": str(row["body"]),
                "embedding_int8": json.loads(str(row["embedding_int8_json"])),
                "embedding_scale": float(row["embedding_scale"]),
                "metadata": json.loads(str(row["metadata_json"])),
                "tags": json.loads(str(row["tags_json"])),
                "updated_at": str(row["updated_at"]),
            }
            for row in rows
        ]

    def append_audit_entry(self, entry: dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                f"""
                INSERT INTO {AUDIT_TABLE_NAME} (
                    entry_id, sequence, record_id, tenant_id, action,
                    actor, payload_hash, previous_hash, entry_hash, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(entry["entry_id"]),
                    int(entry["sequence"]),
                    str(entry["record_id"]),
                    str(entry["tenant_id"]),
                    str(entry["action"]),
                    str(entry["actor"]),
                    str(entry["payload_hash"]),
                    str(entry["previous_hash"]),
                    str(entry["entry_hash"]),
                    str(entry["timestamp"]),
                ),
            )
            self._conn.commit()

    def list_audit_entries(self, record_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT * FROM {AUDIT_TABLE_NAME}
                WHERE record_id = ?
                ORDER BY sequence ASC
                """,
                (record_id,),
            ).fetchall()
        return [
            {
                "entry_id": str(row["entry_id"]),
                "sequence": int(row["sequence"]),
                "record_id": str(row["record_id"]),
                "tenant_id": str(row["tenant_id"]),
                "action": str(row["action"]),
                "actor": str(row["actor"]),
                "payload_hash": str(row["payload_hash"]),
                "previous_hash": str(row["previous_hash"]),
                "entry_hash": str(row["entry_hash"]),
                "timestamp": str(row["timestamp"]),
            }
            for row in rows
        ]

    def get_idempotency_record(self, tenant_id: str, idempotency_key: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                f"""
                SELECT * FROM {IDEMPOTENCY_TABLE_NAME}
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        return {
            "tenant_id": str(row["tenant_id"]),
            "idempotency_key": str(row["idempotency_key"]),
            "request_hash": str(row["request_hash"]),
            "status_code": int(row["status_code"]),
            "response_payload": json.loads(str(row["response_json"])),
            "created_at": str(row["created_at"]),
        }

    def save_idempotency_record(
        self,
        tenant_id: str,
        idempotency_key: str,
        request_hash: str,
        status_code: int,
        response_payload: dict[str, Any],
    ) -> None:
        created_at = datetime.now(UTC).isoformat()
        with self._lock:
            self._conn.execute(
                f"""
                INSERT INTO {IDEMPOTENCY_TABLE_NAME} (
                    tenant_id, idempotency_key, request_hash,
                    status_code, response_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    tenant_id,
                    idempotency_key,
                    request_hash,
                    int(status_code),
                    json.dumps(response_payload, sort_keys=True),
                    created_at,
                ),
            )
            self._conn.commit()


class MeiliHybridSearchAdapter:
    """Thin Meilisearch + int8-quantized ANN adapter with per-tenant isolation and SQLite fallback."""

    def __init__(
        self,
        store: SQLiteFallbackStateStore,
        *,
        available: bool = True,
        backend_name: str = "meilisearch-int8-ann",
    ) -> None:
        self._store = store
        self._available = available
        self._backend_name = backend_name
        self._lock = threading.RLock()
        self._tenant_index: dict[str, dict[str, dict[str, Any]]] = {}

    @property
    def backend_name(self) -> str:
        return self._backend_name

    def is_available(self) -> bool:
        with self._lock:
            return self._available

    def set_available(self, available: bool) -> None:
        with self._lock:
            self._available = available

    def upsert_document(self, document: dict[str, Any]) -> bool:
        """Persist document to SQLite and update primary Meili/ANN partition if available."""
        tenant_id = str(document["tenant_id"])
        document_id = str(document["document_id"])
        self._store.save_document(document)
        with self._lock:
            if not self._available:
                return False
            partition = self._tenant_index.setdefault(tenant_id, {})
            partition[document_id] = dict(document)
            return True

    def list_tenant_documents(
        self,
        tenant_id: str,
        metadata_filters: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Return strictly pre-filtered documents belonging solely to tenant_id."""
        with self._lock:
            if self._available:
                if tenant_id not in self._tenant_index:
                    persisted = self._store.list_documents(tenant_id)
                    self._tenant_index[tenant_id] = {str(d["document_id"]): d for d in persisted}
                candidates = list(self._tenant_index[tenant_id].values())
            else:
                candidates = self._store.list_documents(tenant_id)

        results: list[dict[str, Any]] = []
        for doc in candidates:
            if doc.get("tenant_id") != tenant_id:
                continue
            if metadata_filters:
                doc_meta = doc.get("metadata", {})
                if not isinstance(doc_meta, dict):
                    continue
                if any(doc_meta.get(k) != v for k, v in metadata_filters.items()):
                    continue
            results.append(doc)
        return results
