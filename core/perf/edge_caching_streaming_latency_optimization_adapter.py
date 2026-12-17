from __future__ import annotations

import json
import time
import uuid
import random
import sqlite3
import threading
from collections import OrderedDict
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Generic, Protocol, TypeVar

from .contracts import (
    AUDIT_TABLE,
    DEFAULT_CACHE_CAPACITY,
    DEFAULT_JITTER_RATIO,
    DEFAULT_SWR_SECONDS,
    DEFAULT_TTL_SECONDS,
    GENESIS_HASH,
    IDEMPOTENCY_TABLE,
    PRIMARY_TABLE,
    AuditAction,
    BenchmarkStatus,
    CacheBackendMode,
    CacheStatus,
    compute_payload_hash,
    sha256_hex,
    utc_now_iso,
)
from .edge_caching_streaming_latency_optimization_schema import AuditEntry, AuditIntegrityReport, BenchmarkRunRecord

T = TypeVar("T")


class RedisCacheProtocol(Protocol):
    """Minimal synchronous Redis-compatible interface for edge cache storage."""

    def get(self, key: str) -> str | None: ...

    def set(self, key: str, value: str, ex: int | None = None) -> Any: ...

    def delete(self, key: str) -> int: ...

    def ping(self) -> bool: ...


@dataclass(slots=True)
class CacheEntry:
    """Stored edge cache value with jittered TTL and stale-while-revalidate window."""

    value: dict[str, Any]
    expires_at: float
    stale_until: float
    ttl_effective: float
    created_at: float

    def to_json(self) -> str:
        return json.dumps(
            {
                "value": self.value,
                "expires_at": self.expires_at,
                "stale_until": self.stale_until,
                "ttl_effective": self.ttl_effective,
                "created_at": self.created_at,
            },
            sort_keys=True,
            separators=(",", ":"),
        )

    @classmethod
    def from_json(cls, raw: str) -> CacheEntry:
        data = json.loads(raw)
        return cls(
            value=dict(data["value"]),
            expires_at=float(data["expires_at"]),
            stale_until=float(data["stale_until"]),
            ttl_effective=float(data["ttl_effective"]),
            created_at=float(data["created_at"]),
        )


def build_tenant_cache_key(tenant_id: str, cache_key: str) -> str:
    """Build a collision-free tenant-namespaced cache key preventing cross-tenant leakage."""
    tenant_digest = sha256_hex(f"tenant::{tenant_id}")[:24]
    key_digest = sha256_hex(f"key::{cache_key}")[:24]
    return f"r07f21:{tenant_digest}:{key_digest}"


class AdaptiveTenantLRUCache:
    """Tenant-partitioned LRU edge cache with optional Redis backing, TTL jitter, and SWR."""

    def __init__(
        self,
        *,
        capacity: int = DEFAULT_CACHE_CAPACITY,
        redis_client: RedisCacheProtocol | None = None,
        clock: Callable[[], float] | None = None,
        rng_seed: int | None = None,
    ) -> None:
        self._capacity = max(1, capacity)
        self._redis_client = redis_client
        self._clock: Callable[[], float] = clock if clock is not None else time.time
        self._rng = random.Random(rng_seed)
        self._lock = threading.RLock()
        self._buckets: dict[str, OrderedDict[str, CacheEntry]] = {}
        self._evictions = 0
        self._backend_mode = CacheBackendMode.LOCAL_LRU_FALLBACK
        if redis_client is not None:
            self._probe_redis()

    def _probe_redis(self) -> None:
        if self._redis_client is None:
            self._backend_mode = CacheBackendMode.LOCAL_LRU_FALLBACK
            return
        try:
            healthy = bool(self._redis_client.ping())
            self._backend_mode = CacheBackendMode.REDIS if healthy else CacheBackendMode.LOCAL_LRU_FALLBACK
        except Exception:
            self._backend_mode = CacheBackendMode.LOCAL_LRU_FALLBACK

    @property
    def backend_mode(self) -> CacheBackendMode:
        with self._lock:
            return self._backend_mode

    @property
    def degraded_mode(self) -> bool:
        return self.backend_mode == CacheBackendMode.LOCAL_LRU_FALLBACK

    @property
    def evictions(self) -> int:
        with self._lock:
            return self._evictions

    def tenant_sizes(self) -> dict[str, int]:
        with self._lock:
            return {tenant: len(bucket) for tenant, bucket in self._buckets.items()}

    def tenant_size(self, tenant_id: str) -> int:
        with self._lock:
            bucket = self._buckets.get(tenant_id)
            return len(bucket) if bucket is not None else 0

    def _compute_jittered_ttl(self, ttl_seconds: float, jitter_ratio: float) -> float:
        if jitter_ratio <= 0.0:
            return ttl_seconds
        offset = self._rng.uniform(-jitter_ratio, jitter_ratio)
        return max(0.05, ttl_seconds * (1.0 + offset))

    def _get_from_redis(self, namespaced_key: str) -> CacheEntry | None:
        if self._redis_client is None or self._backend_mode != CacheBackendMode.REDIS:
            return None
        try:
            raw = self._redis_client.get(namespaced_key)
            if raw is None:
                return None
            return CacheEntry.from_json(raw)
        except Exception:
            self._backend_mode = CacheBackendMode.LOCAL_LRU_FALLBACK
            return None

    def _set_in_redis(self, namespaced_key: str, entry: CacheEntry, total_window_seconds: float) -> None:
        if self._redis_client is None or self._backend_mode != CacheBackendMode.REDIS:
            return
        try:
            ex_seconds = max(1, int(total_window_seconds))
            self._redis_client.set(namespaced_key, entry.to_json(), ex=ex_seconds)
        except Exception:
            self._backend_mode = CacheBackendMode.LOCAL_LRU_FALLBACK

    def _delete_from_redis(self, namespaced_key: str) -> None:
        if self._redis_client is None or self._backend_mode != CacheBackendMode.REDIS:
            return
        try:
            self._redis_client.delete(namespaced_key)
        except Exception:
            self._backend_mode = CacheBackendMode.LOCAL_LRU_FALLBACK

    def get(self, tenant_id: str, cache_key: str) -> tuple[CacheStatus, CacheEntry | None, str]:
        """Look up a tenant-scoped cache entry, honoring fresh and stale-while-revalidate windows."""
        namespaced_key = build_tenant_cache_key(tenant_id, cache_key)
        now = self._clock()
        with self._lock:
            bucket = self._buckets.get(tenant_id)
            entry: CacheEntry | None = None
            if bucket is not None and namespaced_key in bucket:
                entry = bucket[namespaced_key]
                bucket.move_to_end(namespaced_key)
            elif self._backend_mode == CacheBackendMode.REDIS:
                entry = self._get_from_redis(namespaced_key)
                if entry is not None:
                    self._put_local_locked(tenant_id, namespaced_key, entry, self._capacity)

            if entry is None:
                return CacheStatus.MISS, None, namespaced_key

            if now <= entry.expires_at:
                return CacheStatus.HIT, entry, namespaced_key

            if now <= entry.stale_until:
                return CacheStatus.STALE_HIT, entry, namespaced_key

            if bucket is not None and namespaced_key in bucket:
                del bucket[namespaced_key]
            self._delete_from_redis(namespaced_key)
            return CacheStatus.MISS, None, namespaced_key

    def _put_local_locked(
        self,
        tenant_id: str,
        namespaced_key: str,
        entry: CacheEntry,
        max_entries: int,
    ) -> None:
        bucket = self._buckets.setdefault(tenant_id, OrderedDict())
        bucket[namespaced_key] = entry
        bucket.move_to_end(namespaced_key)
        limit = min(self._capacity, max(1, max_entries))
        while len(bucket) > limit:
            bucket.popitem(last=False)
            self._evictions += 1

    def set(
        self,
        tenant_id: str,
        cache_key: str,
        value: dict[str, Any],
        *,
        ttl_seconds: float = DEFAULT_TTL_SECONDS,
        swr_seconds: float = DEFAULT_SWR_SECONDS,
        jitter_ratio: float = DEFAULT_JITTER_RATIO,
        max_entries_per_tenant: int | None = None,
    ) -> tuple[CacheEntry, str]:
        """Store a value under a tenant-isolated key with TTL jitter and SWR window."""
        namespaced_key = build_tenant_cache_key(tenant_id, cache_key)
        now = self._clock()
        with self._lock:
            effective_ttl = self._compute_jittered_ttl(ttl_seconds, jitter_ratio)
            expires_at = now + effective_ttl
            stale_until = expires_at + max(0.0, swr_seconds)
            entry = CacheEntry(
                value=dict(value),
                expires_at=expires_at,
                stale_until=stale_until,
                ttl_effective=effective_ttl,
                created_at=now,
            )
            limit = max_entries_per_tenant if max_entries_per_tenant is not None else self._capacity
            self._put_local_locked(tenant_id, namespaced_key, entry, limit)
            self._set_in_redis(namespaced_key, entry, effective_ttl + max(0.0, swr_seconds))
            return entry, namespaced_key

    def invalidate(self, tenant_id: str, cache_key: str | None = None) -> int:
        """Invalidate a single key or all keys strictly within the specified tenant partition."""
        with self._lock:
            bucket = self._buckets.get(tenant_id)
            if cache_key is not None:
                namespaced_key = build_tenant_cache_key(tenant_id, cache_key)
                removed = 0
                if bucket is not None and namespaced_key in bucket:
                    del bucket[namespaced_key]
                    removed = 1
                self._delete_from_redis(namespaced_key)
                return removed

            if bucket is None:
                return 0
            keys = list(bucket.keys())
            bucket.clear()
            for key in keys:
                self._delete_from_redis(key)
            return len(keys)


class _InFlightCall(Generic[T]):
    """Internal synchronization handle for an in-flight singleflight computation."""

    def __init__(self) -> None:
        self.event = threading.Event()
        self.result: T | None = None
        self.error: BaseException | None = None


class SingleflightGroup:
    """Thread-safe request coalescing group keyed by (tenant_id, cache_key)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._inflight: dict[tuple[str, str], _InFlightCall[Any]] = {}

    def do(self, tenant_id: str, cache_key: str, loader: Callable[[], T]) -> tuple[T, bool]:
        """Coalesce concurrent identical cache-miss loads per tenant.

        Returns (result, coalesced) where coalesced is False for the leader and True for followers.
        """
        flight_key = (tenant_id, cache_key)
        with self._lock:
            existing = self._inflight.get(flight_key)
            if existing is not None:
                call: _InFlightCall[T] = existing
                is_leader = False
            else:
                call = _InFlightCall[T]()
                self._inflight[flight_key] = call
                is_leader = True

        if not is_leader:
            call.event.wait()
            if call.error is not None:
                raise call.error
            return call.result, True  # type: ignore[return-value]

        try:
            result = loader()
            call.result = result
            return result, False
        except BaseException as exc:
            call.error = exc
            raise
        finally:
            with self._lock:
                self._inflight.pop(flight_key, None)
            call.event.set()


class SQLiteFallbackStateStore:
    """Persistent SQLite state store for benchmark runs, idempotency, and SHA-256 audit chain."""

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
            cur = self._conn.cursor()
            cur.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {PRIMARY_TABLE} (
                    run_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    workload_name TEXT NOT NULL,
                    baseline_p50_ms REAL NOT NULL,
                    baseline_p95_ms REAL NOT NULL,
                    optimized_p50_ms REAL NOT NULL,
                    optimized_p95_ms REAL NOT NULL,
                    p95_reduction_pct REAL NOT NULL,
                    target_p95_reduction_pct REAL NOT NULL,
                    sla_met INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    cache_hit_ratio REAL NOT NULL,
                    coalesced_requests INTEGER NOT NULL,
                    backend_mode TEXT NOT NULL,
                    degraded_mode INTEGER NOT NULL,
                    idempotency_key TEXT,
                    created_at TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    cloudevent_json TEXT NOT NULL
                )
                """
            )
            cur.execute(
                f"""
                CREATE INDEX IF NOT EXISTS idx_{PRIMARY_TABLE}_tenant_created
                ON {PRIMARY_TABLE} (tenant_id, created_at DESC)
                """
            )
            cur.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {IDEMPOTENCY_TABLE} (
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    request_hash TEXT NOT NULL,
                    response_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, idempotency_key)
                )
                """
            )
            cur.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {AUDIT_TABLE} (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    entry_id TEXT NOT NULL UNIQUE,
                    tenant_id TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    resource_id TEXT NOT NULL,
                    payload_hash TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            cur.execute(
                f"""
                CREATE INDEX IF NOT EXISTS idx_{AUDIT_TABLE}_tenant_seq
                ON {AUDIT_TABLE} (tenant_id, seq ASC)
                """
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def save_benchmark_run(self, record: BenchmarkRunRecord) -> None:
        with self._lock:
            self._conn.execute(
                f"""
                INSERT OR REPLACE INTO {PRIMARY_TABLE} (
                    run_id, tenant_id, workload_name,
                    baseline_p50_ms, baseline_p95_ms,
                    optimized_p50_ms, optimized_p95_ms,
                    p95_reduction_pct, target_p95_reduction_pct,
                    sla_met, status, cache_hit_ratio, coalesced_requests,
                    backend_mode, degraded_mode, idempotency_key,
                    created_at, metadata_json, cloudevent_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.run_id,
                    record.tenant_id,
                    record.workload_name,
                    record.baseline_p50_ms,
                    record.baseline_p95_ms,
                    record.optimized_p50_ms,
                    record.optimized_p95_ms,
                    record.p95_reduction_pct,
                    record.target_p95_reduction_pct,
                    1 if record.sla_met else 0,
                    str(record.status),
                    record.cache_hit_ratio,
                    record.coalesced_requests,
                    str(record.backend_mode),
                    1 if record.degraded_mode else 0,
                    record.idempotency_key,
                    record.created_at,
                    json.dumps(record.metadata, sort_keys=True),
                    json.dumps(record.cloudevent, sort_keys=True),
                ),
            )
            self._conn.commit()

    @staticmethod
    def _row_to_benchmark(row: sqlite3.Row) -> BenchmarkRunRecord:
        return BenchmarkRunRecord.model_validate(
            {
                "run_id": row["run_id"],
                "tenant_id": row["tenant_id"],
                "workload_name": row["workload_name"],
                "baseline_p50_ms": float(row["baseline_p50_ms"]),
                "baseline_p95_ms": float(row["baseline_p95_ms"]),
                "optimized_p50_ms": float(row["optimized_p50_ms"]),
                "optimized_p95_ms": float(row["optimized_p95_ms"]),
                "p95_reduction_pct": float(row["p95_reduction_pct"]),
                "target_p95_reduction_pct": float(row["target_p95_reduction_pct"]),
                "sla_met": bool(row["sla_met"]),
                "status": BenchmarkStatus(row["status"]),
                "cache_hit_ratio": float(row["cache_hit_ratio"]),
                "coalesced_requests": int(row["coalesced_requests"]),
                "backend_mode": CacheBackendMode(row["backend_mode"]),
                "degraded_mode": bool(row["degraded_mode"]),
                "idempotency_key": row["idempotency_key"],
                "created_at": row["created_at"],
                "metadata": json.loads(row["metadata_json"]),
                "cloudevent": json.loads(row["cloudevent_json"]),
            }
        )

    def get_benchmark_run(self, run_id: str) -> BenchmarkRunRecord | None:
        with self._lock:
            row = self._conn.execute(
                f"SELECT * FROM {PRIMARY_TABLE} WHERE run_id = ?",
                (run_id,),
            ).fetchone()
            return self._row_to_benchmark(row) if row is not None else None

    def list_benchmark_runs(self, tenant_id: str, *, limit: int = 50) -> list[BenchmarkRunRecord]:
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM {PRIMARY_TABLE} WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?",
                (tenant_id, max(1, limit)),
            ).fetchall()
            return [self._row_to_benchmark(row) for row in rows]

    def get_idempotency_record(self, tenant_id: str, idempotency_key: str) -> tuple[str, dict[str, Any]] | None:
        with self._lock:
            row = self._conn.execute(
                f"""
                SELECT request_hash, response_json
                FROM {IDEMPOTENCY_TABLE}
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
            if row is None:
                return None
            return str(row["request_hash"]), dict(json.loads(row["response_json"]))

    def save_idempotency_record(
        self,
        tenant_id: str,
        idempotency_key: str,
        request_hash: str,
        response_payload: Mapping[str, Any],
    ) -> None:
        with self._lock:
            self._conn.execute(
                f"""
                INSERT OR REPLACE INTO {IDEMPOTENCY_TABLE} (
                    tenant_id, idempotency_key, request_hash, response_json, created_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    tenant_id,
                    idempotency_key,
                    request_hash,
                    json.dumps(dict(response_payload), sort_keys=True, default=str),
                    utc_now_iso(),
                ),
            )
            self._conn.commit()

    @staticmethod
    def _compute_audit_hash(
        *,
        entry_id: str,
        tenant_id: str,
        actor: str,
        action: str,
        resource_id: str,
        payload_hash: str,
        prev_hash: str,
        created_at: str,
    ) -> str:
        material = "|".join(
            [
                entry_id,
                tenant_id,
                actor,
                action,
                resource_id,
                payload_hash,
                prev_hash,
                created_at,
            ]
        )
        return sha256_hex(material)

    def append_audit_entry(
        self,
        *,
        tenant_id: str,
        actor: str,
        action: AuditAction,
        resource_id: str,
        payload: Mapping[str, Any],
    ) -> AuditEntry:
        with self._lock:
            prev_row = self._conn.execute(
                f"SELECT entry_hash FROM {AUDIT_TABLE} WHERE tenant_id = ? ORDER BY seq DESC LIMIT 1",
                (tenant_id,),
            ).fetchone()
            prev_hash = str(prev_row["entry_hash"]) if prev_row is not None else GENESIS_HASH
            entry_id = f"aud_{uuid.uuid4().hex[:16]}"
            created_at = utc_now_iso()
            payload_hash = compute_payload_hash(payload)
            entry_hash = self._compute_audit_hash(
                entry_id=entry_id,
                tenant_id=tenant_id,
                actor=actor,
                action=str(action),
                resource_id=resource_id,
                payload_hash=payload_hash,
                prev_hash=prev_hash,
                created_at=created_at,
            )
            cur = self._conn.execute(
                f"""
                INSERT INTO {AUDIT_TABLE} (
                    entry_id, tenant_id, actor, action, resource_id,
                    payload_hash, prev_hash, entry_hash, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry_id,
                    tenant_id,
                    actor,
                    str(action),
                    resource_id,
                    payload_hash,
                    prev_hash,
                    entry_hash,
                    created_at,
                ),
            )
            self._conn.commit()
            seq = int(cur.lastrowid or 0)
            return AuditEntry(
                seq=seq,
                entry_id=entry_id,
                tenant_id=tenant_id,
                actor=actor,
                action=action,
                resource_id=resource_id,
                payload_hash=payload_hash,
                prev_hash=prev_hash,
                entry_hash=entry_hash,
                created_at=created_at,
            )

    def list_audit_entries(self, tenant_id: str) -> list[AuditEntry]:
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM {AUDIT_TABLE} WHERE tenant_id = ? ORDER BY seq ASC",
                (tenant_id,),
            ).fetchall()
            return [
                AuditEntry.model_validate(
                    {
                        "seq": int(row["seq"]),
                        "entry_id": row["entry_id"],
                        "tenant_id": row["tenant_id"],
                        "actor": row["actor"],
                        "action": AuditAction(row["action"]),
                        "resource_id": row["resource_id"],
                        "payload_hash": row["payload_hash"],
                        "prev_hash": row["prev_hash"],
                        "entry_hash": row["entry_hash"],
                        "created_at": row["created_at"],
                    }
                )
                for row in rows
            ]

    def verify_audit_chain(self, tenant_id: str) -> AuditIntegrityReport:
        """Verify the entire SHA-256 hash chain for a tenant, detecting any row tampering."""
        entries = self.list_audit_entries(tenant_id)
        expected_prev = GENESIS_HASH
        head_hash = GENESIS_HASH
        for entry in entries:
            if entry.prev_hash != expected_prev:
                return AuditIntegrityReport(
                    tenant_id=tenant_id,
                    valid=False,
                    checked_entries=len(entries),
                    broken_at_seq=entry.seq,
                    reason=f"Chain linkage mismatch at seq {entry.seq}",
                    head_hash=head_hash,
                )
            recomputed = self._compute_audit_hash(
                entry_id=entry.entry_id,
                tenant_id=entry.tenant_id,
                actor=entry.actor,
                action=str(entry.action),
                resource_id=entry.resource_id,
                payload_hash=entry.payload_hash,
                prev_hash=entry.prev_hash,
                created_at=entry.created_at,
            )
            if recomputed != entry.entry_hash:
                return AuditIntegrityReport(
                    tenant_id=tenant_id,
                    valid=False,
                    checked_entries=len(entries),
                    broken_at_seq=entry.seq,
                    reason=f"Entry hash tampered at seq {entry.seq}",
                    head_hash=head_hash,
                )
            expected_prev = entry.entry_hash
            head_hash = entry.entry_hash

        return AuditIntegrityReport(
            tenant_id=tenant_id,
            valid=True,
            checked_entries=len(entries),
            broken_at_seq=None,
            reason=None,
            head_hash=head_hash,
        )
