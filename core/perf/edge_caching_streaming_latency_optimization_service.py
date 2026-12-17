from __future__ import annotations

import math
import time
import uuid
import threading
from collections.abc import Callable, Iterator, Sequence
from typing import Any

from .auth import HmacTokenAuthenticator, Principal, enforce_role, enforce_tenant_access
from .contracts import (
    FEATURE_ID,
    SCHEMA_NAMESPACE,
    AuditAction,
    BenchmarkStatus,
    CacheStatus,
    IdempotencyConflictError,
    ResourceNotFoundError,
    Role,
    build_cloudevent,
    compute_payload_hash,
    format_sse_event,
    utc_now_iso,
)
from .edge_caching_streaming_latency_optimization_adapter import (
    AdaptiveTenantLRUCache,
    SingleflightGroup,
    SQLiteFallbackStateStore,
)
from .edge_caching_streaming_latency_optimization_schema import (
    AuditIntegrityReport,
    BenchmarkRunRecord,
    BenchmarkRunRequest,
    CacheFetchRequest,
    CacheFetchResponse,
    OtelMetricsSnapshot,
)


def compute_percentile(values: Sequence[float], pct: float) -> float:
    """Compute a deterministic percentile (0-100) using linear interpolation."""
    if not values:
        raise ValueError("Cannot compute percentile of an empty sequence")
    ordered = sorted(float(v) for v in values)
    if len(ordered) == 1:
        return round(ordered[0], 4)
    rank = (pct / 100.0) * (len(ordered) - 1)
    lower_idx = math.floor(rank)
    upper_idx = math.ceil(rank)
    if lower_idx == upper_idx:
        return round(ordered[lower_idx], 4)
    weight = rank - lower_idx
    interpolated = ordered[lower_idx] + weight * (ordered[upper_idx] - ordered[lower_idx])
    return round(interpolated, 4)


class EdgeCachingStreamingLatencyOptimizationService:
    """Core service for R07-F21 edge caching, singleflight coalescing, and P95 SLA evaluation."""

    def __init__(
        self,
        *,
        cache: AdaptiveTenantLRUCache | None = None,
        singleflight: SingleflightGroup | None = None,
        store: SQLiteFallbackStateStore | None = None,
        authenticator: HmacTokenAuthenticator | None = None,
    ) -> None:
        self.cache = cache if cache is not None else AdaptiveTenantLRUCache()
        self.singleflight = singleflight if singleflight is not None else SingleflightGroup()
        self.store = store if store is not None else SQLiteFallbackStateStore()
        self.authenticator = authenticator if authenticator is not None else HmacTokenAuthenticator()

        self._metrics_lock = threading.Lock()
        self._cache_hits = 0
        self._cache_stale_hits = 0
        self._cache_misses = 0
        self._coalesced_requests = 0
        self._benchmark_runs_total = 0
        self._benchmark_sla_passed = 0
        self._benchmark_sla_failed = 0
        self._p95_reduction_sum = 0.0

    def fetch_with_coalescing(
        self,
        *,
        principal: Principal,
        request: CacheFetchRequest,
        loader: Callable[[], dict[str, Any]] | None = None,
        idempotency_key: str | None = None,
    ) -> CacheFetchResponse:
        """Fetch a tenant-scoped cache entry using adaptive LRU/Redis + singleflight coalescing."""
        enforce_tenant_access(principal, request.tenant_id)
        started = time.perf_counter()

        request_hash = compute_payload_hash(
            {
                "op": "cache_fetch",
                "tenant_id": request.tenant_id,
                "cache_key": request.cache_key,
                "payload": request.payload,
                "force_refresh": request.force_refresh,
            }
        )
        if idempotency_key:
            cached_idem = self.store.get_idempotency_record(request.tenant_id, f"cache:{idempotency_key}")
            if cached_idem is not None:
                prev_hash, prev_response = cached_idem
                if prev_hash != request_hash:
                    raise IdempotencyConflictError(
                        f"Idempotency-Key '{idempotency_key}' was already used with a different cache payload",
                    )
                return CacheFetchResponse.model_validate(prev_response)

        coalesced = False
        if not request.force_refresh:
            status, entry, namespaced_key = self.cache.get(request.tenant_id, request.cache_key)
        else:
            status, entry, namespaced_key = (
                CacheStatus.MISS,
                None,
                self.cache.get(request.tenant_id, request.cache_key)[2],
            )

        if status == CacheStatus.HIT and entry is not None:
            with self._metrics_lock:
                self._cache_hits += 1
        elif status == CacheStatus.STALE_HIT and entry is not None:
            with self._metrics_lock:
                self._cache_stale_hits += 1
            if loader is not None:
                refreshed_value = loader()
                self.cache.set(
                    request.tenant_id,
                    request.cache_key,
                    refreshed_value,
                    ttl_seconds=request.policy.ttl_seconds,
                    swr_seconds=request.policy.swr_seconds,
                    jitter_ratio=request.policy.jitter_ratio,
                    max_entries_per_tenant=request.policy.max_entries_per_tenant,
                )
        else:

            def _load_and_store() -> tuple[dict[str, Any], float, float, str]:
                computed = (
                    loader()
                    if loader is not None
                    else {
                        "tenant_id": request.tenant_id,
                        "cache_key": request.cache_key,
                        "payload": dict(request.payload),
                        "generated_at": utc_now_iso(),
                    }
                )
                stored_entry, ns_key = self.cache.set(
                    request.tenant_id,
                    request.cache_key,
                    computed,
                    ttl_seconds=request.policy.ttl_seconds,
                    swr_seconds=request.policy.swr_seconds,
                    jitter_ratio=request.policy.jitter_ratio,
                    max_entries_per_tenant=request.policy.max_entries_per_tenant,
                )
                return stored_entry.value, stored_entry.ttl_effective, stored_entry.stale_until, ns_key

            (loaded_value, ttl_eff, stale_until, namespaced_key), coalesced = self.singleflight.do(
                request.tenant_id,
                request.cache_key,
                _load_and_store,
            )
            if coalesced:
                status = CacheStatus.COALESCED_HIT
                with self._metrics_lock:
                    self._coalesced_requests += 1
            else:
                status = CacheStatus.MISS
                with self._metrics_lock:
                    self._cache_misses += 1
            latency_ms = round((time.perf_counter() - started) * 1000.0, 4)
            event_id = f"evt_{uuid.uuid4().hex[:16]}"
            cloudevent = build_cloudevent(
                event_id=event_id,
                tenant_id=request.tenant_id,
                subject=f"cache/{request.cache_key}",
                data={
                    "cache_key": request.cache_key,
                    "status": str(status),
                    "coalesced": coalesced,
                    "backend_mode": str(self.cache.backend_mode),
                    "latency_ms": latency_ms,
                },
            )
            response = CacheFetchResponse(
                tenant_id=request.tenant_id,
                cache_key=request.cache_key,
                namespaced_key=namespaced_key,
                status=status,
                backend_mode=self.cache.backend_mode,
                coalesced=coalesced,
                value=loaded_value,
                ttl_effective_seconds=round(ttl_eff, 4),
                stale_until_epoch=round(stale_until, 4),
                latency_ms=latency_ms,
                cloudevent=cloudevent,
            )
            self.store.append_audit_entry(
                tenant_id=request.tenant_id,
                actor=principal.subject,
                action=AuditAction.CACHE_FETCH,
                resource_id=namespaced_key,
                payload={"cache_key": request.cache_key, "status": str(status), "coalesced": coalesced},
            )
            if idempotency_key:
                self.store.save_idempotency_record(
                    request.tenant_id,
                    f"cache:{idempotency_key}",
                    request_hash,
                    response.model_dump(mode="json"),
                )
            return response

        assert entry is not None
        latency_ms = round((time.perf_counter() - started) * 1000.0, 4)
        event_id = f"evt_{uuid.uuid4().hex[:16]}"
        cloudevent = build_cloudevent(
            event_id=event_id,
            tenant_id=request.tenant_id,
            subject=f"cache/{request.cache_key}",
            data={
                "cache_key": request.cache_key,
                "status": str(status),
                "coalesced": False,
                "backend_mode": str(self.cache.backend_mode),
                "latency_ms": latency_ms,
            },
        )
        response = CacheFetchResponse(
            tenant_id=request.tenant_id,
            cache_key=request.cache_key,
            namespaced_key=namespaced_key,
            status=status,
            backend_mode=self.cache.backend_mode,
            coalesced=False,
            value=dict(entry.value),
            ttl_effective_seconds=round(entry.ttl_effective, 4),
            stale_until_epoch=round(entry.stale_until, 4),
            latency_ms=latency_ms,
            cloudevent=cloudevent,
        )
        self.store.append_audit_entry(
            tenant_id=request.tenant_id,
            actor=principal.subject,
            action=AuditAction.CACHE_FETCH,
            resource_id=namespaced_key,
            payload={"cache_key": request.cache_key, "status": str(status), "coalesced": False},
        )
        if idempotency_key:
            self.store.save_idempotency_record(
                request.tenant_id,
                f"cache:{idempotency_key}",
                request_hash,
                response.model_dump(mode="json"),
            )
        return response

    def invalidate_cache(
        self,
        *,
        principal: Principal,
        tenant_id: str,
        cache_key: str | None = None,
    ) -> dict[str, Any]:
        """Invalidate one key or all keys for a tenant (requires OPERATOR+)."""
        enforce_tenant_access(principal, tenant_id)
        enforce_role(principal, Role.OPERATOR)
        evicted_count = self.cache.invalidate(tenant_id, cache_key=cache_key)
        self.store.append_audit_entry(
            tenant_id=tenant_id,
            actor=principal.subject,
            action=AuditAction.CACHE_INVALIDATE,
            resource_id=cache_key or "*",
            payload={"tenant_id": tenant_id, "cache_key": cache_key, "evicted_count": evicted_count},
        )
        event_id = f"evt_{uuid.uuid4().hex[:16]}"
        cloudevent = build_cloudevent(
            event_id=event_id,
            tenant_id=tenant_id,
            subject=f"cache/invalidate/{cache_key or 'all'}",
            data={"evicted_count": evicted_count, "cache_key": cache_key},
        )
        return {
            "tenant_id": tenant_id,
            "cache_key": cache_key,
            "evicted_count": evicted_count,
            "backend_mode": str(self.cache.backend_mode),
            "cloudevent": cloudevent,
        }

    def run_benchmark(
        self,
        *,
        principal: Principal,
        request: BenchmarkRunRequest,
        idempotency_key: str | None = None,
    ) -> BenchmarkRunRecord:
        """Evaluate P95 latency reduction vs baseline SLA and persist in SQLite."""
        enforce_tenant_access(principal, request.tenant_id)
        enforce_role(principal, Role.OPERATOR)

        request_hash = compute_payload_hash(
            {
                "op": "benchmark_run",
                "tenant_id": request.tenant_id,
                "workload_name": request.workload_name,
                "baseline_latencies_ms": request.baseline_latencies_ms,
                "optimized_latencies_ms": request.optimized_latencies_ms,
                "cache_hit_ratio": request.cache_hit_ratio,
                "coalesced_requests": request.coalesced_requests,
                "target_p95_reduction_pct": request.target_p95_reduction_pct,
                "metadata": request.metadata,
            }
        )
        if idempotency_key:
            cached = self.store.get_idempotency_record(request.tenant_id, f"bench:{idempotency_key}")
            if cached is not None:
                prev_hash, prev_payload = cached
                if prev_hash != request_hash:
                    raise IdempotencyConflictError(
                        f"Idempotency-Key '{idempotency_key}' conflicts with an earlier benchmark payload",
                    )
                return BenchmarkRunRecord.model_validate(prev_payload)

        baseline_p50 = compute_percentile(request.baseline_latencies_ms, 50.0)
        baseline_p95 = compute_percentile(request.baseline_latencies_ms, 95.0)
        optimized_p50 = compute_percentile(request.optimized_latencies_ms, 50.0)
        optimized_p95 = compute_percentile(request.optimized_latencies_ms, 95.0)
        p95_reduction_pct = round(((baseline_p95 - optimized_p95) / baseline_p95) * 100.0, 2)

        sla_met = p95_reduction_pct >= request.target_p95_reduction_pct
        degraded_mode = self.cache.degraded_mode
        if not sla_met:
            status = BenchmarkStatus.FAILED
        elif degraded_mode:
            status = BenchmarkStatus.DEGRADED
        else:
            status = BenchmarkStatus.PASSED

        run_id = f"bench_{uuid.uuid4().hex[:16]}"
        created_at = utc_now_iso()
        cloudevent = build_cloudevent(
            event_id=f"evt_{uuid.uuid4().hex[:16]}",
            tenant_id=request.tenant_id,
            subject=f"benchmark/{run_id}",
            data={
                "run_id": run_id,
                "workload_name": request.workload_name,
                "baseline_p95_ms": baseline_p95,
                "optimized_p95_ms": optimized_p95,
                "p95_reduction_pct": p95_reduction_pct,
                "sla_met": sla_met,
                "status": str(status),
                "backend_mode": str(self.cache.backend_mode),
            },
        )
        record = BenchmarkRunRecord(
            run_id=run_id,
            tenant_id=request.tenant_id,
            workload_name=request.workload_name,
            baseline_p50_ms=baseline_p50,
            baseline_p95_ms=baseline_p95,
            optimized_p50_ms=optimized_p50,
            optimized_p95_ms=optimized_p95,
            p95_reduction_pct=p95_reduction_pct,
            target_p95_reduction_pct=request.target_p95_reduction_pct,
            sla_met=sla_met,
            status=status,
            cache_hit_ratio=request.cache_hit_ratio,
            coalesced_requests=request.coalesced_requests,
            backend_mode=self.cache.backend_mode,
            degraded_mode=degraded_mode,
            idempotency_key=idempotency_key,
            created_at=created_at,
            metadata=dict(request.metadata),
            cloudevent=cloudevent,
        )
        self.store.save_benchmark_run(record)
        self.store.append_audit_entry(
            tenant_id=request.tenant_id,
            actor=principal.subject,
            action=AuditAction.BENCHMARK_RUN,
            resource_id=run_id,
            payload={
                "run_id": run_id,
                "workload_name": request.workload_name,
                "p95_reduction_pct": p95_reduction_pct,
                "sla_met": sla_met,
                "status": str(status),
            },
        )
        if idempotency_key:
            self.store.save_idempotency_record(
                request.tenant_id,
                f"bench:{idempotency_key}",
                request_hash,
                record.model_dump(mode="json"),
            )

        with self._metrics_lock:
            self._benchmark_runs_total += 1
            if sla_met:
                self._benchmark_sla_passed += 1
            else:
                self._benchmark_sla_failed += 1
            self._p95_reduction_sum += p95_reduction_pct

        return record

    def get_benchmark_run(self, *, principal: Principal, run_id: str) -> BenchmarkRunRecord:
        """Retrieve a single benchmark run with strict cross-tenant IDOR protection."""
        record = self.store.get_benchmark_run(run_id)
        if record is None:
            raise ResourceNotFoundError(f"Benchmark run '{run_id}' not found")
        enforce_tenant_access(principal, record.tenant_id)
        return record

    def list_benchmark_runs(
        self,
        *,
        principal: Principal,
        tenant_id: str,
        limit: int = 50,
    ) -> list[BenchmarkRunRecord]:
        """List benchmark runs scoped strictly to the authenticated tenant."""
        enforce_tenant_access(principal, tenant_id)
        return self.store.list_benchmark_runs(tenant_id, limit=limit)

    def verify_audit_integrity(self, *, principal: Principal, tenant_id: str) -> AuditIntegrityReport:
        """Verify SHA-256 hash-chain integrity for a tenant's audit log."""
        enforce_tenant_access(principal, tenant_id)
        return self.store.verify_audit_chain(tenant_id)

    def get_metrics_snapshot(self, *, principal: Principal) -> OtelMetricsSnapshot:
        """Return an OpenTelemetry-compatible metrics snapshot scoped to the caller's tenant."""
        with self._metrics_lock:
            avg_reduction = (
                round(self._p95_reduction_sum / self._benchmark_runs_total, 2)
                if self._benchmark_runs_total > 0
                else 0.0
            )
            return OtelMetricsSnapshot(
                feature_id=FEATURE_ID,
                schema_namespace=SCHEMA_NAMESPACE,
                backend_mode=self.cache.backend_mode,
                degraded_mode=self.cache.degraded_mode,
                cache_hits=self._cache_hits,
                cache_stale_hits=self._cache_stale_hits,
                cache_misses=self._cache_misses,
                coalesced_requests=self._coalesced_requests,
                cache_evictions=self.cache.evictions,
                benchmark_runs_total=self._benchmark_runs_total,
                benchmark_sla_passed=self._benchmark_sla_passed,
                benchmark_sla_failed=self._benchmark_sla_failed,
                avg_p95_reduction_pct=avg_reduction,
                tenant_cache_sizes={principal.tenant_id: self.cache.tenant_size(principal.tenant_id)},
                recorded_at=utc_now_iso(),
            )

    def stream_benchmark_sse(
        self,
        *,
        principal: Principal,
        tenant_id: str,
        limit: int = 20,
    ) -> Iterator[str]:
        """Yield Server-Sent Events (SSE) carrying CloudEvents 1.0 frames."""
        enforce_tenant_access(principal, tenant_id)
        runs = self.store.list_benchmark_runs(tenant_id, limit=limit)
        for record in runs:
            event_payload = record.cloudevent or build_cloudevent(
                event_id=f"evt_{record.run_id}",
                tenant_id=record.tenant_id,
                subject=f"benchmark/{record.run_id}",
                data=record.model_dump(mode="json"),
            )
            yield format_sse_event(
                event="benchmark_run",
                data=event_payload,
                event_id=str(event_payload.get("id", record.run_id)),
            )

        snapshot = self.get_metrics_snapshot(principal=principal)
        snapshot_event = build_cloudevent(
            event_id=f"evt_metrics_{uuid.uuid4().hex[:12]}",
            tenant_id=tenant_id,
            subject="metrics/snapshot",
            data=snapshot.model_dump(mode="json"),
        )
        yield format_sse_event(
            event="metrics_snapshot",
            data=snapshot_event,
            event_id=str(snapshot_event["id"]),
        )
