from __future__ import annotations

import json
import hashlib
from collections.abc import Mapping
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Final

FEATURE_ID: Final[str] = "R07-F21"
CANONICAL_OWNER: Final[str] = "R07"
SCHEMA_NAMESPACE: Final[str] = "internal.core.v1"
ENDPOINT_PATH: Final[str] = "/api/v2/open_notion/edge-caching-streaming-latency-optimization"
CLOUDEVENT_TYPE: Final[str] = "com.strataiq.r07.edge_caching_streaming_latency_optimization.v1"
CLOUDEVENT_SPECVERSION: Final[str] = "1.0"
CLOUDEVENT_SOURCE: Final[str] = f"urn:strataiq:{CANONICAL_OWNER.lower()}:{FEATURE_ID.lower()}"
PRIMARY_TABLE: Final[str] = "open_notion_perf_benchmark_runs_f21"
AUDIT_TABLE: Final[str] = "open_notion_perf_audit_f21"
IDEMPOTENCY_TABLE: Final[str] = "open_notion_perf_idempotency_f21"

MIN_P95_REDUCTION_PCT: Final[float] = 40.0
DEFAULT_CACHE_CAPACITY: Final[int] = 512
DEFAULT_TTL_SECONDS: Final[float] = 60.0
DEFAULT_SWR_SECONDS: Final[float] = 30.0
DEFAULT_JITTER_RATIO: Final[float] = 0.15
GENESIS_HASH: Final[str] = "0" * 64


class Role(StrEnum):
    """RBAC roles enforced across R07-F21 endpoints."""

    VIEWER = "viewer"
    OPERATOR = "operator"
    ADMIN = "admin"


class CacheBackendMode(StrEnum):
    """Active cache backend mode."""

    REDIS = "redis"
    LOCAL_LRU_FALLBACK = "local_lru_fallback"


class CacheStatus(StrEnum):
    """Outcome of a tenant-scoped edge cache lookup."""

    HIT = "hit"
    STALE_HIT = "stale_hit"
    COALESCED_HIT = "coalesced_hit"
    MISS = "miss"


class BenchmarkStatus(StrEnum):
    """Evaluation status of a P95 latency benchmark run."""

    PASSED = "passed"
    FAILED = "failed"
    DEGRADED = "degraded"


class AuditAction(StrEnum):
    """Audited domain actions recorded in the SHA-256 hash chain."""

    CACHE_FETCH = "cache_fetch"
    CACHE_INVALIDATE = "cache_invalidate"
    BENCHMARK_RUN = "benchmark_run"
    AUDIT_VERIFY = "audit_verify"


class PerfDomainError(Exception):
    """Base domain exception carrying HTTP status semantics."""

    status_code: int = 400
    error_code: str = "perf_domain_error"

    def __init__(self, detail: str, *, error_code: str | None = None, status_code: int | None = None) -> None:
        super().__init__(detail)
        self.detail = detail
        if error_code is not None:
            self.error_code = error_code
        if status_code is not None:
            self.status_code = status_code

    def to_dict(self) -> dict[str, Any]:
        return {
            "error": self.error_code,
            "detail": self.detail,
            "feature_id": FEATURE_ID,
        }


class AuthenticationError(PerfDomainError):
    """Raised when bearer authentication fails."""

    status_code = 401
    error_code = "authentication_failed"


class TenantIsolationError(PerfDomainError):
    """Raised when a caller attempts cross-tenant access (IDOR)."""

    status_code = 403
    error_code = "tenant_isolation_violation"


class AuthorizationError(PerfDomainError):
    """Raised when a caller lacks the required RBAC role."""

    status_code = 403
    error_code = "insufficient_role"


class ResourceNotFoundError(PerfDomainError):
    """Raised when a requested benchmark run or resource does not exist."""

    status_code = 404
    error_code = "resource_not_found"


class IdempotencyConflictError(PerfDomainError):
    """Raised when an Idempotency-Key is reused with a different payload."""

    status_code = 409
    error_code = "idempotency_conflict"


class ValidationDomainError(PerfDomainError):
    """Raised when request parameters fail domain validation."""

    status_code = 422
    error_code = "validation_error"


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp string."""
    return datetime.now(UTC).isoformat()


def canonical_json(payload: Mapping[str, Any]) -> str:
    """Serialize a mapping deterministically for hashing and idempotency."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def sha256_hex(data: str) -> str:
    """Compute a lowercase hexadecimal SHA-256 digest."""
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def compute_payload_hash(payload: Mapping[str, Any]) -> str:
    """Compute a deterministic SHA-256 hash over a JSON-serializable mapping."""
    return sha256_hex(canonical_json(payload))


def build_cloudevent(
    *,
    event_id: str,
    tenant_id: str,
    subject: str,
    data: dict[str, Any],
    source: str = CLOUDEVENT_SOURCE,
) -> dict[str, Any]:
    """Construct a CloudEvents 1.0 compliant envelope."""
    return {
        "specversion": CLOUDEVENT_SPECVERSION,
        "id": event_id,
        "source": source,
        "type": CLOUDEVENT_TYPE,
        "subject": subject,
        "time": utc_now_iso(),
        "datacontenttype": "application/json",
        "tenantid": tenant_id,
        "data": data,
    }


def format_sse_event(
    *,
    event: str,
    data: Mapping[str, Any],
    event_id: str | None = None,
) -> str:
    """Format a Server-Sent Events (SSE) frame."""
    lines: list[str] = []
    if event_id:
        lines.append(f"id: {event_id}")
    lines.append(f"event: {event}")
    serialized = json.dumps(data, sort_keys=True, separators=(",", ":"), default=str)
    lines.append(f"data: {serialized}")
    return "\n".join(lines) + "\n\n"
