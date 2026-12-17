from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Protocol, runtime_checkable

FEATURE_ID: str = "R07-F08"
CANONICAL_OWNER: str = "OWN-14"
ENDPOINT_PATH: str = "/api/v2/open_notion/usage-metering-billing-pipeline"
CLOUDEVENT_TYPE: str = "com.strataiq.r07.usage_metering_billing_pipeline.v1"
SQLITE_TABLE_NAME: str = "open_notion_core_f08_state_f08"

ISOLATE_COLD_START_SLA_MS: float = 20.0
QUOTA_ENFORCEMENT_SLA_MS: float = 5.0
SUPPORTED_ABI_VERSIONS: tuple[str, ...] = ("1.0.0", "2.0.0")
CANONICAL_ABI_VERSION: str = "2.0.0"


@dataclass(frozen=True)
class ContractMetadata:
    """Canonical OWN-14 contract metadata for R07-F08."""

    feature_id: str = FEATURE_ID
    canonical_owner: str = CANONICAL_OWNER
    endpoint_path: str = ENDPOINT_PATH
    cloudevent_type: str = CLOUDEVENT_TYPE
    sqlite_table: str = SQLITE_TABLE_NAME
    sla_isolate_cold_start_ms: float = ISOLATE_COLD_START_SLA_MS
    sla_quota_enforcement_ms: float = QUOTA_ENFORCEMENT_SLA_MS
    supported_abi_versions: tuple[str, ...] = SUPPORTED_ABI_VERSIONS
    canonical_abi_version: str = CANONICAL_ABI_VERSION

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["supported_abi_versions"] = list(self.supported_abi_versions)
        return data


CONTRACT_METADATA = ContractMetadata()


@dataclass(frozen=True, order=True)
class SemVer:
    """Strict Semantic Versioning 2.0.0 representation (major.minor.patch)."""

    major: int
    minor: int
    patch: int

    @classmethod
    def parse(cls, version: str) -> SemVer:
        cleaned = version.strip()
        if cleaned.startswith("v"):
            cleaned = cleaned[1:]
        parts = cleaned.split(".")
        if len(parts) != 3 or not all(part.isdigit() for part in parts):
            raise ValueError(f"Invalid SemVer string: {version!r}")
        return cls(int(parts[0]), int(parts[1]), int(parts[2]))

    def is_backward_compatible_with(self, target: SemVer) -> bool:
        """Return True if this version can be consumed by target without a breaking lens."""
        return self.major == target.major and (self.minor, self.patch) <= (target.minor, target.patch)

    def __str__(self) -> str:
        return f"{self.major}.{self.minor}.{self.patch}"


def check_abi_compatibility(
    source_version: str,
    target_version: str = CANONICAL_ABI_VERSION,
    available_lenses: tuple[tuple[int, int], ...] = ((1, 2), (2, 1)),
) -> tuple[bool, str]:
    """Check whether source_version is compatible with target_version directly or via a lens."""
    try:
        src = SemVer.parse(source_version)
        dst = SemVer.parse(target_version)
    except ValueError as exc:
        return False, str(exc)

    if src == dst:
        return True, "exact_match"
    if src.is_backward_compatible_with(dst):
        return True, "semver_backward_compatible"
    if (src.major, dst.major) in available_lenses:
        return True, f"lens_migration_{src.major}_to_{dst.major}"
    return False, f"incompatible_abi_version:{src}->{dst}"


@runtime_checkable
class BillingBackendProtocol(Protocol):
    """Primary metering and billing backend contract."""

    def is_available(self) -> bool:
        """Return True when the primary backend is healthy and reachable."""
        ...

    def record_usage_event(self, tenant_id: str, record_payload: dict[str, Any]) -> dict[str, Any]:
        """Persist or forward a usage record to the primary billing backend."""
        ...


@runtime_checkable
class StateStoreProtocol(Protocol):
    """Durable state store contract backed by SQLite fallback."""

    def save_record(self, record: Any) -> None: ...

    def get_record(self, record_id: str) -> Any | None: ...

    def list_records(self, tenant_id: str, limit: int = 50, offset: int = 0) -> list[Any]: ...

    def count_records(self, tenant_id: str | None = None) -> int: ...

    def get_idempotency_entry(self, tenant_id: str, idempotency_key: str) -> tuple[str, dict[str, Any]] | None: ...

    def save_idempotency_entry(
        self,
        tenant_id: str,
        idempotency_key: str,
        payload_hash: str,
        response_body: dict[str, Any],
    ) -> None: ...

    def append_audit_event(self, event: Any) -> None: ...

    def list_audit_events(self, record_id: str) -> list[Any]: ...

    def health_check(self) -> dict[str, Any]: ...


@runtime_checkable
class IsolateHookProtocol(Protocol):
    """Deterministic lifecycle hooks for capability-based metering isolates."""

    def init(self, tenant_id: str, workload_id: str) -> dict[str, Any]: ...

    def meter(self, metrics: dict[str, float]) -> dict[str, float]: ...

    def enforce_quota(self, metrics: dict[str, float], policy: dict[str, Any]) -> dict[str, Any]: ...

    def flush(self) -> dict[str, Any]: ...
