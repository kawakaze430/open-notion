from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .contracts import (
    CLOUDEVENT_SPECVERSION,
    DEFAULT_CACHE_CAPACITY,
    DEFAULT_JITTER_RATIO,
    DEFAULT_SWR_SECONDS,
    DEFAULT_TTL_SECONDS,
    MIN_P95_REDUCTION_PCT,
    AuditAction,
    BenchmarkStatus,
    CacheBackendMode,
    CacheStatus,
)


class CachePolicyConfig(BaseModel):
    """Per-request adaptive edge cache policy with TTL jitter and SWR."""

    model_config = ConfigDict(extra="forbid")

    ttl_seconds: float = Field(default=DEFAULT_TTL_SECONDS, gt=0.0, le=86400.0)
    swr_seconds: float = Field(default=DEFAULT_SWR_SECONDS, ge=0.0, le=86400.0)
    jitter_ratio: float = Field(default=DEFAULT_JITTER_RATIO, ge=0.0, le=0.5)
    max_entries_per_tenant: int = Field(default=DEFAULT_CACHE_CAPACITY, ge=1, le=100000)


class CacheFetchRequest(BaseModel):
    """Request to fetch or populate a tenant-scoped edge cache entry."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(min_length=1, max_length=128)
    cache_key: str = Field(min_length=1, max_length=256)
    payload: dict[str, Any] = Field(default_factory=dict)
    policy: CachePolicyConfig = Field(default_factory=CachePolicyConfig)
    force_refresh: bool = False


class CacheFetchResponse(BaseModel):
    """Response from an edge cache lookup with singleflight coalescing metadata."""

    model_config = ConfigDict(from_attributes=True)

    tenant_id: str
    cache_key: str
    namespaced_key: str
    status: CacheStatus
    backend_mode: CacheBackendMode
    coalesced: bool
    value: dict[str, Any]
    ttl_effective_seconds: float
    stale_until_epoch: float
    latency_ms: float
    cloudevent: dict[str, Any] = Field(default_factory=dict)


class CacheInvalidateRequest(BaseModel):
    """Request to invalidate one key or all keys for a tenant."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(min_length=1, max_length=128)
    cache_key: str | None = Field(default=None, max_length=256)


class BenchmarkRunRequest(BaseModel):
    """Request to evaluate a latency optimization benchmark run against SLA."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(min_length=1, max_length=128)
    workload_name: str = Field(min_length=1, max_length=128)
    baseline_latencies_ms: list[float] = Field(min_length=1)
    optimized_latencies_ms: list[float] = Field(min_length=1)
    cache_hit_ratio: float = Field(default=0.0, ge=0.0, le=1.0)
    coalesced_requests: int = Field(default=0, ge=0)
    target_p95_reduction_pct: float = Field(default=MIN_P95_REDUCTION_PCT, gt=0.0, le=99.0)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("baseline_latencies_ms", "optimized_latencies_ms")
    @classmethod
    def _validate_positive_latencies(cls, values: list[float]) -> list[float]:
        for latency in values:
            if latency <= 0.0:
                raise ValueError("All latency samples must be strictly positive (> 0.0 ms)")
        return values


class BenchmarkRunRecord(BaseModel):
    """Persisted benchmark run record stored in open_notion_perf_benchmark_runs_f21."""

    model_config = ConfigDict(from_attributes=True)

    run_id: str
    tenant_id: str
    workload_name: str
    baseline_p50_ms: float
    baseline_p95_ms: float
    optimized_p50_ms: float
    optimized_p95_ms: float
    p95_reduction_pct: float
    target_p95_reduction_pct: float
    sla_met: bool
    status: BenchmarkStatus
    cache_hit_ratio: float
    coalesced_requests: int
    backend_mode: CacheBackendMode
    degraded_mode: bool
    idempotency_key: str | None = None
    created_at: str
    metadata: dict[str, Any] = Field(default_factory=dict)
    cloudevent: dict[str, Any] = Field(default_factory=dict)


class AuditEntry(BaseModel):
    """Single tamper-evident SHA-256 hash-chained audit entry."""

    model_config = ConfigDict(from_attributes=True)

    seq: int
    entry_id: str
    tenant_id: str
    actor: str
    action: AuditAction
    resource_id: str
    payload_hash: str
    prev_hash: str
    entry_hash: str
    created_at: str


class AuditIntegrityReport(BaseModel):
    """Verification result for a tenant's SHA-256 audit hash chain."""

    model_config = ConfigDict(from_attributes=True)

    tenant_id: str
    valid: bool
    checked_entries: int
    broken_at_seq: int | None = None
    reason: str | None = None
    head_hash: str


class OtelMetricsSnapshot(BaseModel):
    """OpenTelemetry-compatible runtime metrics snapshot."""

    model_config = ConfigDict(from_attributes=True)

    feature_id: str
    schema_namespace: str
    backend_mode: CacheBackendMode
    degraded_mode: bool
    cache_hits: int
    cache_stale_hits: int
    cache_misses: int
    coalesced_requests: int
    cache_evictions: int
    benchmark_runs_total: int
    benchmark_sla_passed: int
    benchmark_sla_failed: int
    avg_p95_reduction_pct: float
    tenant_cache_sizes: dict[str, int]
    recorded_at: str


class CloudEventEnvelope(BaseModel):
    """CloudEvents 1.0 schema envelope."""

    model_config = ConfigDict(from_attributes=True)

    specversion: str = CLOUDEVENT_SPECVERSION
    id: str
    source: str
    type: str
    subject: str
    time: str
    datacontenttype: str = "application/json"
    tenantid: str
    data: dict[str, Any]
