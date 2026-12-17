from __future__ import annotations

import sqlite3
import threading
from collections.abc import Callable
from typing import Any

from .contracts import PRIMARY_TABLE, MCPGatewayClientProtocol
from .typed_mcp_server_tool_schema_contract_schema import (
    DegradedReason,
    DownstreamUnavailableError,
    InvocationStatus,
    ToolInvocationRecord,
)


class SQLiteFallbackStateStore:
    """Thread-safe SQLite state store for MCP tool invocations and degraded fallback."""

    def __init__(self, db_path: str = ":memory:") -> None:
        self._db_path = db_path
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {PRIMARY_TABLE} (
                    record_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT,
                    request_hash TEXT NOT NULL,
                    status TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                f"""
                CREATE UNIQUE INDEX IF NOT EXISTS idx_{PRIMARY_TABLE}_tenant_idem
                ON {PRIMARY_TABLE} (tenant_id, idempotency_key)
                WHERE idempotency_key IS NOT NULL
                """
            )
            self._conn.execute(
                f"""
                CREATE INDEX IF NOT EXISTS idx_{PRIMARY_TABLE}_tenant_created
                ON {PRIMARY_TABLE} (tenant_id, created_at DESC)
                """
            )
            self._conn.commit()

    def save_record(self, record: ToolInvocationRecord) -> None:
        """Persist or update an invocation record atomically."""
        payload_json = record.model_dump_json()
        with self._lock:
            self._conn.execute(
                f"""
                INSERT INTO {PRIMARY_TABLE} (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    request_hash,
                    status,
                    payload_json,
                    created_at,
                    updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(record_id) DO UPDATE SET
                    status = excluded.status,
                    payload_json = excluded.payload_json,
                    updated_at = excluded.updated_at
                """,
                (
                    record.record_id,
                    record.tenant_id,
                    record.idempotency_key,
                    record.request_hash,
                    record.status.value,
                    payload_json,
                    record.created_at,
                    record.updated_at,
                ),
            )
            self._conn.commit()

    def get_record(self, record_id: str) -> ToolInvocationRecord | None:
        """Fetch an invocation record by primary key."""
        with self._lock:
            row = self._conn.execute(
                f"SELECT payload_json FROM {PRIMARY_TABLE} WHERE record_id = ?",
                (record_id,),
            ).fetchone()
        if row is None:
            return None
        return ToolInvocationRecord.model_validate_json(str(row["payload_json"]))

    def get_by_idempotency_key(
        self,
        tenant_id: str,
        idempotency_key: str,
    ) -> ToolInvocationRecord | None:
        """Fetch an invocation record matching (tenant_id, idempotency_key)."""
        with self._lock:
            row = self._conn.execute(
                f"""
                SELECT payload_json
                FROM {PRIMARY_TABLE}
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        return ToolInvocationRecord.model_validate_json(str(row["payload_json"]))

    def list_records(
        self,
        tenant_id: str,
        *,
        limit: int = 50,
        status: InvocationStatus | None = None,
    ) -> list[ToolInvocationRecord]:
        """List invocation records strictly filtered to a single tenant."""
        safe_limit = max(1, min(limit, 500))
        with self._lock:
            if status is not None:
                rows = self._conn.execute(
                    f"""
                    SELECT payload_json
                    FROM {PRIMARY_TABLE}
                    WHERE tenant_id = ? AND status = ?
                    ORDER BY created_at DESC
                    LIMIT ?
                    """,
                    (tenant_id, status.value, safe_limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    f"""
                    SELECT payload_json
                    FROM {PRIMARY_TABLE}
                    WHERE tenant_id = ?
                    ORDER BY created_at DESC
                    LIMIT ?
                    """,
                    (tenant_id, safe_limit),
                ).fetchall()
        return [ToolInvocationRecord.model_validate_json(str(row["payload_json"])) for row in rows]

    def overwrite_raw_payload(self, record_id: str, raw_payload_json: str) -> None:
        """Directly overwrite stored JSON payload (used for tamper-detection testing)."""
        with self._lock:
            self._conn.execute(
                f"UPDATE {PRIMARY_TABLE} SET payload_json = ? WHERE record_id = ?",
                (raw_payload_json, record_id),
            )
            self._conn.commit()

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        with self._lock:
            self._conn.close()


ToolHandler = Callable[[str, dict[str, Any], str], dict[str, Any]]


class InProcessMCPGatewayClient:
    """In-process MCP gateway client for local execution and deterministic testing."""

    def __init__(self, *, available: bool = True) -> None:
        self.available = available
        self._handlers: dict[str, ToolHandler] = {
            "notion.page.read": self._handle_page_read,
            "notion.database.query": self._handle_database_query,
            "notion.page.update": self._handle_page_update,
            "notion.page.delete": self._handle_page_delete,
        }

    def register_handler(self, tool_name: str, handler: ToolHandler) -> None:
        """Register or override a downstream handler for a specific MCP tool."""
        self._handlers[tool_name] = handler

    def health_check(self) -> bool:
        """Return current availability state of the downstream MCP server."""
        return self.available

    def invoke_tool(
        self,
        *,
        tenant_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        invocation_id: str,
    ) -> dict[str, Any]:
        """Execute a tool against the in-process MCP server or raise DownstreamUnavailableError."""
        if not self.available:
            raise DownstreamUnavailableError(
                f"Downstream MCP server unavailable for tool {tool_name!r}",
                details={"tool_name": tool_name, "invocation_id": invocation_id},
            )
        handler = self._handlers.get(tool_name)
        if handler is not None:
            return handler(tenant_id, arguments, invocation_id)
        return {
            "ok": True,
            "tenant_id": tenant_id,
            "tool_name": tool_name,
            "invocation_id": invocation_id,
            "echo": arguments,
        }

    @staticmethod
    def _handle_page_read(tenant_id: str, arguments: dict[str, Any], invocation_id: str) -> dict[str, Any]:
        return {
            "ok": True,
            "invocation_id": invocation_id,
            "tenant_id": tenant_id,
            "page_id": arguments["page_id"],
            "include_blocks": arguments.get("include_blocks", False),
            "title": f"Page {arguments['page_id']}",
            "blocks": [] if arguments.get("include_blocks", False) else None,
        }

    @staticmethod
    def _handle_database_query(tenant_id: str, arguments: dict[str, Any], invocation_id: str) -> dict[str, Any]:
        return {
            "ok": True,
            "invocation_id": invocation_id,
            "tenant_id": tenant_id,
            "database_id": arguments["database_id"],
            "limit": arguments.get("limit", 25),
            "sort_order": arguments.get("sort_order", "desc"),
            "results": [],
        }

    @staticmethod
    def _handle_page_update(tenant_id: str, arguments: dict[str, Any], invocation_id: str) -> dict[str, Any]:
        return {
            "ok": True,
            "invocation_id": invocation_id,
            "tenant_id": tenant_id,
            "page_id": arguments["page_id"],
            "updated_title": arguments["title"],
            "archived": arguments.get("archived", False),
        }

    @staticmethod
    def _handle_page_delete(tenant_id: str, arguments: dict[str, Any], invocation_id: str) -> dict[str, Any]:
        return {
            "ok": True,
            "invocation_id": invocation_id,
            "tenant_id": tenant_id,
            "page_id": arguments["page_id"],
            "deleted": True,
            "permanent": arguments.get("permanent", False),
        }


class MCPGatewayThinAdapter:
    """Thin adapter combining downstream MCP invocation with SQLite degraded fallback."""

    def __init__(
        self,
        *,
        client: MCPGatewayClientProtocol | None = None,
        store: SQLiteFallbackStateStore | None = None,
    ) -> None:
        self.client: MCPGatewayClientProtocol = client or InProcessMCPGatewayClient()
        self.store: SQLiteFallbackStateStore = store or SQLiteFallbackStateStore()

    def is_downstream_healthy(self) -> bool:
        """Check downstream MCP server health safely."""
        try:
            return bool(self.client.health_check())
        except Exception:
            return False

    def execute_with_fallback(
        self,
        *,
        tenant_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        invocation_id: str,
    ) -> tuple[dict[str, Any], bool, DegradedReason]:
        """Invoke downstream MCP tool, degrading gracefully to SQLite persistence if unavailable."""
        try:
            result = self.client.invoke_tool(
                tenant_id=tenant_id,
                tool_name=tool_name,
                arguments=arguments,
                invocation_id=invocation_id,
            )
            return result, False, DegradedReason.NONE
        except (DownstreamUnavailableError, ConnectionError, TimeoutError, OSError):
            fallback_payload: dict[str, Any] = {
                "degraded": True,
                "queued_in_sqlite": True,
                "sqlite_table": PRIMARY_TABLE,
                "tenant_id": tenant_id,
                "tool_name": tool_name,
                "invocation_id": invocation_id,
                "message": "Downstream MCP server unavailable; invocation persisted in SQLite fallback store",
            }
            return fallback_payload, True, DegradedReason.DOWNSTREAM_UNAVAILABLE
