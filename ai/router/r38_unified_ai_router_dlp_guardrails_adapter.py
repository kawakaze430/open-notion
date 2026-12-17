from __future__ import annotations

import time
import sqlite3
import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from .contracts import SQLITE_TABLE_NAME
from .r38_unified_ai_router_dlp_guardrails_schema import GENESIS_HASH, CircuitState, ModelCandidate, RoutingTraceRecord

ProviderHandler = Callable[[ModelCandidate, str, int, float, Mapping[str, Any]], str]


def default_model_catalog() -> list[ModelCandidate]:
    """Return the default multi-provider model catalog with Pareto-optimal and dominated entries."""
    return [
        ModelCandidate(
            provider_id="google",
            model_id="gemini-2.0-flash",
            cost_per_1k_tokens=0.10,
            latency_ms=140.0,
            quality_score=0.82,
            max_context_tokens=1_000_000,
        ),
        ModelCandidate(
            provider_id="openai",
            model_id="gpt-4o-mini",
            cost_per_1k_tokens=0.15,
            latency_ms=180.0,
            quality_score=0.86,
            max_context_tokens=128_000,
        ),
        ModelCandidate(
            provider_id="openai",
            model_id="gpt-4o",
            cost_per_1k_tokens=2.50,
            latency_ms=420.0,
            quality_score=0.93,
            max_context_tokens=128_000,
        ),
        ModelCandidate(
            provider_id="anthropic",
            model_id="claude-3.5-sonnet",
            cost_per_1k_tokens=3.00,
            latency_ms=460.0,
            quality_score=0.96,
            max_context_tokens=200_000,
        ),
        # Strictly dominated by google/gemini-2.0-flash and openai/gpt-4o-mini
        ModelCandidate(
            provider_id="legacy",
            model_id="legacy-v1-xl",
            cost_per_1k_tokens=6.00,
            latency_ms=920.0,
            quality_score=0.75,
            max_context_tokens=32_000,
        ),
        # Local deterministic fallback used when remote providers are unavailable
        ModelCandidate(
            provider_id="local-fallback",
            model_id="deterministic-local-v1",
            cost_per_1k_tokens=0.01,
            latency_ms=12.0,
            quality_score=0.65,
            max_context_tokens=16_384,
            local_fallback=True,
        ),
    ]


@dataclass
class _CircuitRecord:
    state: CircuitState = CircuitState.CLOSED
    consecutive_failures: int = 0
    total_failures: int = 0
    total_successes: int = 0
    opened_at: float | None = None


class ProviderCircuitBreaker:
    """Thread-safe per-provider circuit breaker with automatic half-open recovery."""

    def __init__(
        self,
        *,
        failure_threshold: int = 3,
        recovery_timeout_s: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._failure_threshold = max(1, failure_threshold)
        self._recovery_timeout_s = max(0.01, recovery_timeout_s)
        self._clock = clock
        self._lock = threading.RLock()
        self._records: dict[str, _CircuitRecord] = {}

    def _get_record(self, provider_id: str) -> _CircuitRecord:
        record = self._records.get(provider_id)
        if record is None:
            record = _CircuitRecord()
            self._records[provider_id] = record
        return record

    def allow_request(self, provider_id: str) -> bool:
        with self._lock:
            record = self._get_record(provider_id)
            if record.state == CircuitState.CLOSED:
                return True
            if record.state == CircuitState.OPEN:
                if record.opened_at is not None and (self._clock() - record.opened_at) >= self._recovery_timeout_s:
                    record.state = CircuitState.HALF_OPEN
                    return True
                return False
            return True

    def record_success(self, provider_id: str) -> None:
        with self._lock:
            record = self._get_record(provider_id)
            record.consecutive_failures = 0
            record.total_successes += 1
            record.state = CircuitState.CLOSED
            record.opened_at = None

    def record_failure(self, provider_id: str) -> None:
        with self._lock:
            record = self._get_record(provider_id)
            record.consecutive_failures += 1
            record.total_failures += 1
            if record.consecutive_failures >= self._failure_threshold or record.state == CircuitState.HALF_OPEN:
                record.state = CircuitState.OPEN
                record.opened_at = self._clock()

    def get_state(self, provider_id: str) -> CircuitState:
        with self._lock:
            record = self._get_record(provider_id)
            if (
                record.state == CircuitState.OPEN
                and record.opened_at is not None
                and (self._clock() - record.opened_at) >= self._recovery_timeout_s
            ):
                record.state = CircuitState.HALF_OPEN
            return record.state

    def snapshot(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            return {
                provider_id: {
                    "state": self.get_state(provider_id).value,
                    "consecutive_failures": rec.consecutive_failures,
                    "total_failures": rec.total_failures,
                    "total_successes": rec.total_successes,
                }
                for provider_id, rec in sorted(self._records.items())
            }


class OpenAIRouterAdapter:
    """Thin adapter for OpenAI-compatible multi-provider inference with circuit breaking."""

    def __init__(
        self,
        *,
        catalog: Sequence[ModelCandidate] | None = None,
        circuit_breaker: ProviderCircuitBreaker | None = None,
        provider_handlers: Mapping[str, ProviderHandler] | None = None,
    ) -> None:
        self._catalog: list[ModelCandidate] = list(catalog) if catalog is not None else default_model_catalog()
        self._circuit_breaker = circuit_breaker or ProviderCircuitBreaker()
        self._handlers: dict[str, ProviderHandler] = dict(provider_handlers or {})

    @property
    def circuit_breaker(self) -> ProviderCircuitBreaker:
        return self._circuit_breaker

    def register_provider_handler(self, provider_id: str, handler: ProviderHandler) -> None:
        self._handlers[provider_id] = handler

    def list_models(self) -> list[ModelCandidate]:
        return list(self._catalog)

    def is_provider_healthy(self, provider_id: str) -> bool:
        return self._circuit_breaker.allow_request(provider_id)

    def invoke_completion(
        self,
        *,
        candidate: ModelCandidate,
        sanitized_prompt: str,
        max_tokens: int,
        temperature: float,
        metadata: Mapping[str, Any],
    ) -> tuple[str, float]:
        if not self._circuit_breaker.allow_request(candidate.provider_id):
            msg = f"Circuit breaker OPEN for provider {candidate.provider_id!r}"
            raise RuntimeError(msg)

        started = time.perf_counter()
        try:
            handler = self._handlers.get(candidate.provider_id)
            if handler is not None:
                output = handler(candidate, sanitized_prompt, max_tokens, temperature, metadata)
            else:
                output = self.local_deterministic_completion(sanitized_prompt, candidate)
        except Exception:
            self._circuit_breaker.record_failure(candidate.provider_id)
            raise

        self._circuit_breaker.record_success(candidate.provider_id)
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        return output, elapsed_ms

    @staticmethod
    def local_deterministic_completion(sanitized_prompt: str, candidate: ModelCandidate) -> str:
        snippet = sanitized_prompt.strip().replace("\n", " ")
        if len(snippet) > 160:
            snippet = snippet[:157] + "..."
        mode_tag = "fallback" if candidate.local_fallback else "routed"
        return f"[{candidate.qualified_name}:{mode_tag}] Processed request: {snippet}"

    def health_status(self) -> dict[str, Any]:
        providers = sorted({m.provider_id for m in self._catalog})
        cb_snapshot = self._circuit_breaker.snapshot()
        return {
            provider_id: cb_snapshot.get(
                provider_id,
                {
                    "state": CircuitState.CLOSED.value,
                    "consecutive_failures": 0,
                    "total_failures": 0,
                    "total_successes": 0,
                },
            )
            for provider_id in providers
        }


class SQLiteFallbackStateStore:
    """Thread-safe SQLite state store for open_notion_ai_routing_traces_f10."""

    def __init__(self, db_path: str = ":memory:") -> None:
        self._db_path = db_path
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {SQLITE_TABLE_NAME} (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    record_id TEXT NOT NULL UNIQUE,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT,
                    request_fingerprint TEXT NOT NULL,
                    previous_hash TEXT NOT NULL,
                    chain_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                f"""
                CREATE INDEX IF NOT EXISTS idx_{SQLITE_TABLE_NAME}_tenant_seq
                ON {SQLITE_TABLE_NAME} (tenant_id, seq)
                """
            )
            self._conn.execute(
                f"""
                CREATE UNIQUE INDEX IF NOT EXISTS idx_{SQLITE_TABLE_NAME}_tenant_idem
                ON {SQLITE_TABLE_NAME} (tenant_id, idempotency_key)
                WHERE idempotency_key IS NOT NULL
                """
            )
            self._conn.commit()

    def save_trace(self, trace: RoutingTraceRecord) -> None:
        payload_json = trace.model_dump_json()
        with self._lock:
            self._conn.execute(
                f"""
                INSERT INTO {SQLITE_TABLE_NAME} (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    request_fingerprint,
                    previous_hash,
                    chain_hash,
                    created_at,
                    payload_json
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    trace.record_id,
                    trace.tenant_id,
                    trace.idempotency_key,
                    trace.request_fingerprint,
                    trace.previous_hash,
                    trace.chain_hash,
                    trace.created_at,
                    payload_json,
                ),
            )
            self._conn.commit()

    def get_trace(self, record_id: str) -> RoutingTraceRecord | None:
        with self._lock:
            row = self._conn.execute(
                f"SELECT payload_json FROM {SQLITE_TABLE_NAME} WHERE record_id = ?",
                (record_id,),
            ).fetchone()
        if row is None:
            return None
        return RoutingTraceRecord.model_validate_json(row["payload_json"])

    def list_traces(
        self,
        tenant_id: str,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> list[RoutingTraceRecord]:
        safe_limit = max(1, min(200, int(limit)))
        safe_offset = max(0, int(offset))
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT payload_json FROM {SQLITE_TABLE_NAME}
                WHERE tenant_id = ?
                ORDER BY seq DESC
                LIMIT ? OFFSET ?
                """,
                (tenant_id, safe_limit, safe_offset),
            ).fetchall()
        return [RoutingTraceRecord.model_validate_json(row["payload_json"]) for row in rows]

    def get_by_idempotency_key(
        self,
        tenant_id: str,
        idempotency_key: str,
    ) -> RoutingTraceRecord | None:
        with self._lock:
            row = self._conn.execute(
                f"""
                SELECT payload_json FROM {SQLITE_TABLE_NAME}
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        return RoutingTraceRecord.model_validate_json(row["payload_json"])

    def get_last_chain_hash(self, tenant_id: str) -> str:
        with self._lock:
            row = self._conn.execute(
                f"""
                SELECT chain_hash FROM {SQLITE_TABLE_NAME}
                WHERE tenant_id = ?
                ORDER BY seq DESC
                LIMIT 1
                """,
                (tenant_id,),
            ).fetchone()
        if row is None:
            return GENESIS_HASH
        return str(row["chain_hash"])

    def list_tenant_chain(self, tenant_id: str) -> list[RoutingTraceRecord]:
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT payload_json FROM {SQLITE_TABLE_NAME}
                WHERE tenant_id = ?
                ORDER BY seq ASC
                """,
                (tenant_id,),
            ).fetchall()
        return [RoutingTraceRecord.model_validate_json(row["payload_json"]) for row in rows]

    def health_check(self) -> bool:
        try:
            with self._lock:
                row = self._conn.execute("SELECT 1").fetchone()
            return row is not None
        except sqlite3.Error:
            return False

    def close(self) -> None:
        with self._lock:
            self._conn.close()
