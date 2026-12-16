from __future__ import annotations

import hmac
import time
import uuid
import random
import socket
import hashlib
import sqlite3
import ipaddress
import threading
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from collections.abc import Callable
from concurrent.futures import (
    ThreadPoolExecutor,
    TimeoutError as FuturesTimeoutError,
)
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from typing import Any, Protocol, TypeVar, runtime_checkable

from core.clickhouse.clickhouse_s3_cold_storage_tiering_schema import (
    DOMAIN_EVENT_TYPE,
    DomainEventEnvelope,
    OpenNotionCoreF04StateRecord,
    ProviderUnavailableError,
    WebhookDeliveryReceipt,
    canonical_json_bytes,
    compute_sha256_hex,
)
from core.clickhouse.clickhouse_s3_cold_storage_tiering_service import (
    PersistenceResult,
    StatePersistenceProtocol,
    WebhookDispatcherProtocol,
)

CONNECT_TIMEOUT_MS = 1500
SYNC_TIMEOUT_MS = 5000
MEDIA_PDF_TIMEOUT_MS = 30000
MAX_RETRIES = 3
CB_FAILURE_THRESHOLD = 5
CB_WINDOW_SECONDS = 30.0
CB_PROBE_INTERVAL_SECONDS = 15.0

_TRANSIENT_HTTP_STATUSES = frozenset({429, 500, 502, 503, 504})
_BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata",
        "instance-data",
    }
)

_T = TypeVar("_T")

WebhookTransport = Callable[[str, bytes, dict[str, str], float], int]


class CircuitState(str, Enum):
    """Circuit breaker states."""

    CLOSED = "CLOSED"
    OPEN = "OPEN"
    HALF_OPEN = "HALF_OPEN"


class CircuitBreaker:
    """Thread-safe sliding-window circuit breaker with single-probe HALF_OPEN gate."""

    def __init__(
        self,
        *,
        failure_threshold: int = CB_FAILURE_THRESHOLD,
        window_seconds: float = CB_WINDOW_SECONDS,
        probe_interval_seconds: float = CB_PROBE_INTERVAL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if failure_threshold <= 0:
            raise ValueError("failure_threshold must be positive.")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive.")
        if probe_interval_seconds <= 0:
            raise ValueError("probe_interval_seconds must be positive.")
        self._failure_threshold = failure_threshold
        self._window_seconds = window_seconds
        self._probe_interval_seconds = probe_interval_seconds
        self._clock = clock
        self._lock = threading.RLock()
        self._state: CircuitState = CircuitState.CLOSED
        self._failures: deque[float] = deque()
        self._opened_at: float | None = None
        self._probe_in_flight: bool = False

    def _prune_failures(self, now: float) -> None:
        cutoff = now - self._window_seconds
        while self._failures and self._failures[0] < cutoff:
            self._failures.popleft()

    @property
    def state(self) -> CircuitState:
        with self._lock:
            return self._state

    def allow_request(self) -> bool:
        """Return True if a call to the primary backend is permitted."""
        with self._lock:
            now = self._clock()
            self._prune_failures(now)
            if self._state == CircuitState.CLOSED:
                return True
            if self._state == CircuitState.OPEN:
                if self._opened_at is not None and (now - self._opened_at) >= self._probe_interval_seconds:
                    self._state = CircuitState.HALF_OPEN
                    self._probe_in_flight = True
                    return True
                return False
            # HALF_OPEN: single-probe gate prevents concurrent stampede
            if self._probe_in_flight:
                return False
            self._probe_in_flight = True
            return True

    def record_success(self) -> None:
        """Record a successful primary backend call and close the circuit."""
        with self._lock:
            self._state = CircuitState.CLOSED
            self._failures.clear()
            self._opened_at = None
            self._probe_in_flight = False

    def record_failure(self) -> None:
        """Record a failed primary backend call and trip circuit if threshold reached."""
        with self._lock:
            now = self._clock()
            if self._state == CircuitState.HALF_OPEN:
                self._state = CircuitState.OPEN
                self._opened_at = now
                self._probe_in_flight = False
                self._failures.append(now)
                self._prune_failures(now)
                return

            self._failures.append(now)
            self._prune_failures(now)
            if len(self._failures) >= self._failure_threshold:
                self._state = CircuitState.OPEN
                self._opened_at = now
                self._probe_in_flight = False

    def snapshot(self) -> dict[str, Any]:
        """Return a thread-safe diagnostic snapshot of circuit breaker state."""
        with self._lock:
            now = self._clock()
            self._prune_failures(now)
            return {
                "state": self._state.value,
                "failures_in_window": len(self._failures),
                "failure_threshold": self._failure_threshold,
                "window_seconds": self._window_seconds,
                "probe_interval_seconds": self._probe_interval_seconds,
                "probe_in_flight": self._probe_in_flight,
            }


def _to_iso_str(value: Any) -> str:
    if isinstance(value, datetime):
        return value.isoformat()
    if value is None:
        return datetime.now(UTC).isoformat()
    return str(value)


def _model_to_json(obj: Any) -> str:
    if hasattr(obj, "model_dump"):
        return canonical_json_bytes(obj.model_dump(mode="json")).decode("utf-8")
    return canonical_json_bytes(obj).decode("utf-8")


class SQLiteFallbackStateStore:
    """WAL-mode SQLite persistence store for ClickHouse S3 tiering records and events."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._db_path = str(db_path)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._closed = False
        self._initialize_schema()

    def _initialize_schema(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute("PRAGMA busy_timeout=5000;")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS open_notion_core_f04_state_f04 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    status TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    audit_checksum TEXT NOT NULL,
                    record_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE(tenant_id, idempotency_key)
                )
                """
            )
            self._conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_f04_state_tenant_updated
                ON open_notion_core_f04_state_f04 (tenant_id, updated_at DESC)
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS open_notion_core_f04_events_f04 (
                    event_id TEXT PRIMARY KEY,
                    event_type TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    correlation_id TEXT NOT NULL,
                    occurred_at TEXT NOT NULL,
                    payload_checksum TEXT NOT NULL,
                    event_json TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_f04_events_tenant_occurred
                ON open_notion_core_f04_events_f04 (tenant_id, occurred_at DESC)
                """
            )
            self._conn.commit()

    def upsert_record(
        self,
        record: OpenNotionCoreF04StateRecord,
    ) -> OpenNotionCoreF04StateRecord:
        record_json = _model_to_json(record)
        payload_json = canonical_json_bytes(record.payload_json).decode("utf-8")
        status_str = record.status.value
        created_at = _to_iso_str(record.created_at)
        updated_at = _to_iso_str(record.updated_at)

        with self._lock:
            self._conn.execute(
                """
                INSERT INTO open_notion_core_f04_state_f04 (
                    id,
                    tenant_id,
                    idempotency_key,
                    status,
                    payload_json,
                    audit_checksum,
                    record_json,
                    created_at,
                    updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    status = excluded.status,
                    payload_json = excluded.payload_json,
                    audit_checksum = excluded.audit_checksum,
                    record_json = excluded.record_json,
                    updated_at = excluded.updated_at
                WHERE open_notion_core_f04_state_f04.tenant_id = excluded.tenant_id
                """,
                (
                    record.id,
                    record.tenant_id,
                    record.idempotency_key,
                    status_str,
                    payload_json,
                    record.audit_checksum,
                    record_json,
                    created_at,
                    updated_at,
                ),
            )
            self._conn.commit()
        return record

    def get_by_idempotency_key(
        self,
        tenant_id: str,
        idempotency_key: str,
    ) -> OpenNotionCoreF04StateRecord | None:
        with self._lock:
            cursor = self._conn.execute(
                """
                SELECT record_json
                FROM open_notion_core_f04_state_f04
                WHERE tenant_id = ? AND idempotency_key = ?
                LIMIT 1
                """,
                (tenant_id, idempotency_key),
            )
            row = cursor.fetchone()
        if row is None:
            return None
        return OpenNotionCoreF04StateRecord.model_validate_json(str(row["record_json"]))

    def get_by_id(
        self,
        tenant_id: str,
        record_id: str,
    ) -> OpenNotionCoreF04StateRecord | None:
        with self._lock:
            cursor = self._conn.execute(
                """
                SELECT record_json
                FROM open_notion_core_f04_state_f04
                WHERE tenant_id = ? AND id = ?
                LIMIT 1
                """,
                (tenant_id, record_id),
            )
            row = cursor.fetchone()
        if row is None:
            return None
        return OpenNotionCoreF04StateRecord.model_validate_json(str(row["record_json"]))

    def list_records(
        self,
        tenant_id: str,
        limit: int = 50,
    ) -> list[OpenNotionCoreF04StateRecord]:
        safe_limit = max(1, min(int(limit), 500))
        with self._lock:
            cursor = self._conn.execute(
                """
                SELECT record_json
                FROM open_notion_core_f04_state_f04
                WHERE tenant_id = ?
                ORDER BY updated_at DESC
                LIMIT ?
                """,
                (tenant_id, safe_limit),
            )
            rows = cursor.fetchall()
        return [OpenNotionCoreF04StateRecord.model_validate_json(str(row["record_json"])) for row in rows]

    def append_domain_event(self, event: DomainEventEnvelope) -> DomainEventEnvelope:
        event_json = _model_to_json(event)
        payload_checksum = compute_sha256_hex(event_json.encode("utf-8"))
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO open_notion_core_f04_events_f04 (
                    event_id,
                    event_type,
                    tenant_id,
                    correlation_id,
                    occurred_at,
                    payload_checksum,
                    event_json
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.id,
                    event.type,
                    event.tenant_id,
                    event.correlation_id,
                    event.time,
                    payload_checksum,
                    event_json,
                ),
            )
            self._conn.commit()
        return event

    def list_domain_events(
        self,
        tenant_id: str,
        limit: int = 50,
    ) -> list[DomainEventEnvelope]:
        safe_limit = max(1, min(int(limit), 500))
        with self._lock:
            cursor = self._conn.execute(
                """
                SELECT event_json
                FROM open_notion_core_f04_events_f04
                WHERE tenant_id = ?
                ORDER BY occurred_at DESC
                LIMIT ?
                """,
                (tenant_id, safe_limit),
            )
            rows = cursor.fetchall()
        return [DomainEventEnvelope.model_validate_json(str(row["event_json"])) for row in rows]

    def healthz(self) -> bool:
        with self._lock:
            if self._closed:
                return False
            try:
                cursor = self._conn.execute("SELECT 1")
                row = cursor.fetchone()
                return row is not None and int(row[0]) == 1
            except sqlite3.Error:
                return False

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._conn.close()
                self._closed = True


@runtime_checkable
class PostHogPoolBackend(Protocol):
    """Protocol representing internal PostHog ClickHouse/Kafka/Postgres/Redis pools."""

    def upsert_record(
        self,
        record: OpenNotionCoreF04StateRecord,
    ) -> OpenNotionCoreF04StateRecord: ...

    def get_by_idempotency_key(
        self,
        tenant_id: str,
        idempotency_key: str,
    ) -> OpenNotionCoreF04StateRecord | None: ...

    def get_by_id(
        self,
        tenant_id: str,
        record_id: str,
    ) -> OpenNotionCoreF04StateRecord | None: ...

    def list_records(
        self,
        tenant_id: str,
        limit: int = 50,
    ) -> list[OpenNotionCoreF04StateRecord]: ...

    def append_domain_event(
        self,
        event: DomainEventEnvelope,
    ) -> DomainEventEnvelope: ...

    def list_domain_events(
        self,
        tenant_id: str,
        limit: int = 50,
    ) -> list[DomainEventEnvelope]: ...

    def healthz(self) -> bool: ...


def _is_disallowed_ip(ip_str: str) -> bool:
    ip_obj = ipaddress.ip_address(ip_str)
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        mapped = ip_obj.ipv4_mapped
        if (
            not mapped.is_global
            or mapped.is_private
            or mapped.is_loopback
            or mapped.is_link_local
            or mapped.is_multicast
            or mapped.is_reserved
            or mapped.is_unspecified
        ):
            return True
    return (
        not ip_obj.is_global
        or ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_webhook_url(
    webhook_url: str,
    *,
    allow_private_targets: bool = False,
    resolve_dns: bool = True,
) -> str:
    """Validate webhook URL scheme and reject SSRF private/loopback/metadata targets."""
    parsed = urllib.parse.urlparse(webhook_url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Unsupported webhook URL scheme: {parsed.scheme!r}")
    hostname = parsed.hostname
    if not hostname:
        raise ValueError("Webhook URL must include a hostname.")

    if allow_private_targets:
        return webhook_url

    lowered = hostname.lower().rstrip(".")
    if (
        lowered in _BLOCKED_HOSTNAMES
        or lowered.endswith(".local")
        or lowered.endswith(".internal")
        or lowered.endswith(".localhost")
    ):
        raise ValueError(f"Webhook target hostname is blocked for SSRF protection: {hostname}")

    try:
        ip_literal_disallowed = _is_disallowed_ip(lowered)
    except ValueError:
        ip_literal_disallowed = None

    if ip_literal_disallowed is not None:
        if ip_literal_disallowed:
            raise ValueError(f"Webhook target IP is blocked for SSRF protection: {hostname}")
        return webhook_url

    if not resolve_dns:
        return webhook_url

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        addr_infos = socket.getaddrinfo(hostname, port)
    except socket.gaierror as exc:
        raise ValueError(f"Webhook host resolution failed: {hostname}") from exc

    if not addr_infos:
        raise ValueError(f"Webhook host resolution failed: {hostname}")

    for info in addr_infos:
        sockaddr = info[4]
        resolved_ip = str(sockaddr[0])
        if _is_disallowed_ip(resolved_ip):
            raise ValueError(f"Webhook target resolves to blocked private/internal IP: {resolved_ip}")
    return webhook_url


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Block HTTP redirects to prevent SSRF bypass via 3xx Location headers."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            "Webhook redirects are disabled for SSRF protection",
            headers,
            fp,
        )


def _default_urllib_transport(
    url: str,
    body_bytes: bytes,
    headers: dict[str, str],
    timeout_s: float,
) -> int:
    req = urllib.request.Request(
        url=url,
        data=body_bytes,
        headers=headers,
        method="POST",
    )
    opener = urllib.request.build_opener(_NoRedirectHandler())
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            return int(resp.status)
    except urllib.error.HTTPError as exc:
        return int(exc.code)


class SignedWebhookDispatcher(WebhookDispatcherProtocol):
    """HMAC-SHA256 signed webhook dispatcher with SSRF protection and jittered retries."""

    def __init__(
        self,
        *,
        signing_secret: str | None = None,
        timeout_ms: int = SYNC_TIMEOUT_MS,
        connect_timeout_ms: int = CONNECT_TIMEOUT_MS,
        max_retries: int = MAX_RETRIES,
        allow_private_targets: bool = False,
        transport: WebhookTransport | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        base_backoff_seconds: float = 0.05,
    ) -> None:
        self._signing_secret = signing_secret
        self._timeout_s = max(0.1, min(timeout_ms, MEDIA_PDF_TIMEOUT_MS) / 1000.0)
        self._connect_timeout_s = max(0.1, connect_timeout_ms / 1000.0)
        self._max_retries = max(1, max_retries)
        self._allow_private_targets = allow_private_targets
        self._custom_transport = transport
        self._transport: WebhookTransport = transport or _default_urllib_transport
        self._sleep = sleep_fn
        self._base_backoff_s = max(0.0, base_backoff_seconds)

    @staticmethod
    def compute_signature(body_bytes: bytes, signing_secret: str) -> str:
        """Compute X-OpenNotion-Signature-256 header value over canonical payload bytes."""
        digest = hmac.new(
            signing_secret.encode("utf-8"),
            body_bytes,
            hashlib.sha256,
        ).hexdigest()
        return f"sha256={digest}"

    @staticmethod
    def verify_signature(
        body_bytes: bytes,
        signing_secret: str,
        signature_header: str,
    ) -> bool:
        """Constant-time verification of X-OpenNotion-Signature-256 header."""
        expected = SignedWebhookDispatcher.compute_signature(body_bytes, signing_secret)
        return hmac.compare_digest(expected, signature_header)

    def dispatch(
        self,
        webhook_url: str,
        payload: dict[str, Any] | DomainEventEnvelope,
        secret: str | None = None,
        correlation_id: str = "",
    ) -> WebhookDeliveryReceipt:
        """Sign and deliver a webhook payload with SSRF checks and jittered retries."""
        validated_url = validate_webhook_url(
            webhook_url,
            allow_private_targets=self._allow_private_targets,
            resolve_dns=(self._custom_transport is None),
        )
        body_bytes = canonical_json_bytes(payload)
        active_secret = secret if secret is not None else (self._signing_secret or "")
        signature_header = self.compute_signature(body_bytes, active_secret)
        signature_hex = signature_header.removeprefix("sha256=")
        resolved_correlation_id = correlation_id or uuid.uuid4().hex
        event_type = str(
            (payload if isinstance(payload, dict) else payload.model_dump(mode="json")).get("type") or DOMAIN_EVENT_TYPE
        )

        headers = {
            "Content-Type": "application/json; charset=utf-8",
            "X-OpenNotion-Signature-256": signature_header,
            "X-OpenNotion-Event-Type": event_type,
            "X-Correlation-ID": resolved_correlation_id,
        }

        last_status: int | None = None
        last_error: str | None = None
        attempts = 0

        for attempt in range(1, self._max_retries + 1):
            attempts = attempt
            try:
                status_code = int(self._transport(validated_url, body_bytes, headers, self._timeout_s))
                last_status = status_code
                if 200 <= status_code < 300:
                    return WebhookDeliveryReceipt(
                        webhook_url=validated_url,
                        delivered=True,
                        status_code=status_code,
                        signature_sha256=signature_hex,
                        attempts=attempts,
                        error=None,
                    )
                last_error = f"Webhook endpoint returned HTTP {status_code}"
                if status_code not in _TRANSIENT_HTTP_STATUSES:
                    break
            except (TimeoutError, ConnectionError, OSError, urllib.error.URLError) as exc:
                last_status = None
                last_error = f"Webhook transport error: {exc}"

            if attempt < self._max_retries:
                jitter = random.uniform(0.0, self._base_backoff_s)
                delay = (self._base_backoff_s * (2 ** (attempt - 1))) + jitter
                self._sleep(delay)

        return WebhookDeliveryReceipt(
            webhook_url=validated_url,
            delivered=False,
            status_code=last_status,
            signature_sha256=signature_hex,
            attempts=attempts,
            error=last_error,
        )


def _is_transient_error(exc: Exception) -> bool:
    if isinstance(exc, (TimeoutError, FuturesTimeoutError, ConnectionError, OSError)):
        return True
    status_code = getattr(exc, "status_code", None) or getattr(exc, "code", None)
    if isinstance(status_code, int) and status_code in _TRANSIENT_HTTP_STATUSES:
        return True
    return False


class ClickHouseS3TieringAdapter(StatePersistenceProtocol):
    """Resilient state persistence adapter with circuit breaker and SQLite fallback."""

    def __init__(
        self,
        *,
        primary_backend: PostHogPoolBackend | None = None,
        fallback_store: SQLiteFallbackStateStore | None = None,
        circuit_breaker: CircuitBreaker | None = None,
        allow_fallback: bool = True,
        sync_timeout_ms: int = SYNC_TIMEOUT_MS,
        max_retries: int = MAX_RETRIES,
        sleep_fn: Callable[[float], None] = time.sleep,
        base_backoff_seconds: float = 0.02,
    ) -> None:
        self._primary_backend = primary_backend
        self._fallback_store = fallback_store or SQLiteFallbackStateStore()
        self._circuit_breaker = circuit_breaker or CircuitBreaker()
        self._allow_fallback = allow_fallback
        self._sync_timeout_s = max(0.05, sync_timeout_ms / 1000.0)
        self._max_retries = max(1, max_retries)
        self._sleep = sleep_fn
        self._base_backoff_s = max(0.0, base_backoff_seconds)
        self._executor = ThreadPoolExecutor(
            max_workers=4,
            thread_name_prefix="ch-tiering-adapter",
        )

    @property
    def circuit_breaker(self) -> CircuitBreaker:
        return self._circuit_breaker

    @property
    def fallback_store(self) -> SQLiteFallbackStateStore:
        return self._fallback_store

    def _run_primary_with_timeout(self, fn: Callable[[], _T]) -> _T:
        future = self._executor.submit(fn)
        try:
            return future.result(timeout=self._sync_timeout_s)
        except FuturesTimeoutError as exc:
            future.cancel()
            raise TimeoutError(f"Primary backend timed out after {self._sync_timeout_s:.3f}s") from exc

    def _execute_with_resilience(
        self,
        operation_name: str,
        primary_call: Callable[[PostHogPoolBackend], _T],
        fallback_call: Callable[[SQLiteFallbackStateStore], _T],
        *,
        allow_fallback: bool = True,
    ) -> tuple[_T, bool]:
        effective_fallback = self._allow_fallback and allow_fallback
        primary = self._primary_backend

        if primary is None:
            if not effective_fallback:
                raise ProviderUnavailableError(
                    f"OWN14_PROVIDER_UNAVAILABLE: Primary backend not configured for {operation_name}."
                )
            return fallback_call(self._fallback_store), True

        if not self._circuit_breaker.allow_request():
            if not effective_fallback:
                raise ProviderUnavailableError(
                    f"OWN14_PROVIDER_UNAVAILABLE: Circuit breaker open for {operation_name}."
                )
            return fallback_call(self._fallback_store), True

        last_exc: Exception | None = None
        for attempt in range(1, self._max_retries + 1):
            try:
                result = self._run_primary_with_timeout(lambda: primary_call(primary))
                self._circuit_breaker.record_success()
                return result, False
            except Exception as exc:
                last_exc = exc
                self._circuit_breaker.record_failure()
                if not _is_transient_error(exc) or attempt >= self._max_retries:
                    break
                if not self._circuit_breaker.allow_request():
                    break
                jitter = random.uniform(0.0, self._base_backoff_s)
                delay = (self._base_backoff_s * (2 ** (attempt - 1))) + jitter
                self._sleep(delay)

        if effective_fallback:
            return fallback_call(self._fallback_store), True

        raise ProviderUnavailableError(
            f"OWN14_PROVIDER_UNAVAILABLE: Primary backend failed during {operation_name}: {last_exc}"
        ) from last_exc

    def save_record(
        self,
        record: OpenNotionCoreF04StateRecord,
        *,
        allow_fallback: bool = True,
    ) -> PersistenceResult:
        persisted, degraded = self._execute_with_resilience(
            "save_record",
            lambda backend: backend.upsert_record(record),
            lambda store: store.upsert_record(record),
            allow_fallback=allow_fallback,
        )
        return PersistenceResult(value=persisted, degraded_fallback_used=degraded)

    def get_by_idempotency_key(
        self,
        tenant_id: str,
        idempotency_key: str,
        *,
        allow_fallback: bool = True,
    ) -> PersistenceResult:
        record, degraded = self._execute_with_resilience(
            "get_by_idempotency_key",
            lambda backend: backend.get_by_idempotency_key(tenant_id, idempotency_key),
            lambda store: store.get_by_idempotency_key(tenant_id, idempotency_key),
            allow_fallback=allow_fallback,
        )
        return PersistenceResult(value=record, degraded_fallback_used=degraded)

    def get_by_id(
        self,
        tenant_id: str,
        record_id: str,
        *,
        allow_fallback: bool = True,
    ) -> PersistenceResult:
        record, degraded = self._execute_with_resilience(
            "get_by_id",
            lambda backend: backend.get_by_id(tenant_id, record_id),
            lambda store: store.get_by_id(tenant_id, record_id),
            allow_fallback=allow_fallback,
        )
        return PersistenceResult(value=record, degraded_fallback_used=degraded)

    def list_records(
        self,
        tenant_id: str,
        limit: int = 50,
        *,
        allow_fallback: bool = True,
    ) -> PersistenceResult:
        records, degraded = self._execute_with_resilience(
            "list_records",
            lambda backend: backend.list_records(tenant_id, limit=limit),
            lambda store: store.list_records(tenant_id, limit=limit),
            allow_fallback=allow_fallback,
        )
        return PersistenceResult(value=records, degraded_fallback_used=degraded)

    def publish_domain_event(
        self,
        event: DomainEventEnvelope,
        *,
        allow_fallback: bool = True,
    ) -> PersistenceResult:
        persisted, degraded = self._execute_with_resilience(
            "publish_domain_event",
            lambda backend: backend.append_domain_event(event),
            lambda store: store.append_domain_event(event),
            allow_fallback=allow_fallback,
        )
        return PersistenceResult(value=persisted, degraded_fallback_used=degraded)

    def list_domain_events(
        self,
        tenant_id: str,
        limit: int = 50,
        *,
        allow_fallback: bool = True,
    ) -> PersistenceResult:
        events, degraded = self._execute_with_resilience(
            "list_domain_events",
            lambda backend: backend.list_domain_events(tenant_id, limit=limit),
            lambda store: store.list_domain_events(tenant_id, limit=limit),
            allow_fallback=allow_fallback,
        )
        return PersistenceResult(value=events, degraded_fallback_used=degraded)

    def healthz(self) -> dict[str, Any]:
        """Return health status of primary backend, fallback store, and circuit breaker."""
        primary = self._primary_backend
        primary_healthy: bool | None = None
        if primary is not None:
            try:
                primary_healthy = bool(self._run_primary_with_timeout(primary.healthz))
            except Exception:
                primary_healthy = False

        fallback_healthy = self._fallback_store.healthz()
        cb_snapshot = self._circuit_breaker.snapshot()
        overall_ok = bool(primary_healthy) if not self._allow_fallback else (bool(primary_healthy) or fallback_healthy)
        return {
            "status": "ok" if overall_ok else "degraded",
            "primary_configured": primary is not None,
            "primary_healthy": primary_healthy,
            "fallback_enabled": self._allow_fallback,
            "fallback_healthy": fallback_healthy,
            "circuit_breaker": cb_snapshot,
        }

    def close(self) -> None:
        self._executor.shutdown(wait=False, cancel_futures=True)
        self._fallback_store.close()
