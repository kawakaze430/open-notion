"""Contract metadata, SemVer helpers, and typed protocols for R07-F11."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

FEATURE_ID: str = "R07-F11"
CANONICAL_OWNER: str = "OWN-14"
CONTRACT_ID: str = "contracts.telemetry.otel.v1"
CONTRACT_VERSION: str = "1.0.0"
ENDPOINT_PATH: str = "/api/v2/open_notion/r07-telemetry-error-usage-metering-hook"
CLOUDEVENT_TYPE: str = "com.strataiq.r07.r07_telemetry_error_usage_metering_hook.v1"
CLOUDEVENT_SOURCE: str = "/strataiq/r07/telemetry/otel"
PRIMARY_TABLE: str = "open_notion_telemetry_slo_windows_f11"
CPU_OVERHEAD_BUDGET_PCT: float = 1.5


@dataclass(frozen=True)
class ContractMetadata:
    """Immutable metadata describing the R07-F11 telemetry metering contract."""

    feature_id: str = FEATURE_ID
    canonical_owner: str = CANONICAL_OWNER
    contract_id: str = CONTRACT_ID
    contract_version: str = CONTRACT_VERSION
    endpoint_path: str = ENDPOINT_PATH
    cloudevent_type: str = CLOUDEVENT_TYPE
    cloudevent_source: str = CLOUDEVENT_SOURCE
    primary_table: str = PRIMARY_TABLE
    cpu_overhead_budget_pct: float = CPU_OVERHEAD_BUDGET_PCT


CONTRACT_METADATA = ContractMetadata()


@dataclass(frozen=True, order=True)
class SemVer:
    """Semantic version representation supporting compatibility checks."""

    major: int
    minor: int
    patch: int

    @classmethod
    def parse(cls, raw: str) -> SemVer:
        """Parse a strict MAJOR.MINOR.PATCH version string."""
        parts = raw.strip().split(".")
        if len(parts) != 3:
            raise ValueError(f"Invalid SemVer string: {raw!r}")
        try:
            major, minor, patch = (int(part) for part in parts)
        except ValueError as exc:
            raise ValueError(f"Invalid numeric SemVer component in {raw!r}") from exc
        if major < 0 or minor < 0 or patch < 0:
            raise ValueError(f"SemVer components must be non-negative: {raw!r}")
        return cls(major=major, minor=minor, patch=patch)

    def is_compatible_with(self, required: SemVer) -> bool:
        """Return True when this version satisfies a required minimum SemVer on the same major line."""
        if self.major != required.major:
            return False
        if self.minor != required.minor:
            return self.minor > required.minor
        return self.patch >= required.patch

    def __str__(self) -> str:
        return f"{self.major}.{self.minor}.{self.patch}"


def is_contract_compatible(current_version: str, required_version: str) -> bool:
    """Check whether current_version satisfies required_version under SemVer rules."""
    return SemVer.parse(current_version).is_compatible_with(SemVer.parse(required_version))


@runtime_checkable
class TelemetryStateStoreProtocol(Protocol):
    """Persistence contract for SLO windows, audit trails, and idempotency keys."""

    def save_window(self, record: Any) -> None: ...

    def get_window(self, record_id: str) -> Any | None: ...

    def list_windows(self, tenant_id: str, limit: int = 50) -> list[Any]: ...

    def append_audit_event(
        self,
        record_id: str,
        tenant_id: str,
        action: str,
        actor: str,
        timestamp: str,
        payload_hash: str,
        prev_hash: str,
        entry_hash: str,
    ) -> Any: ...

    def list_audit_events(self, record_id: str) -> list[Any]: ...

    def get_idempotency_entry(self, tenant_id: str, idempotency_key: str) -> tuple[str, str] | None: ...

    def save_idempotency_entry(
        self,
        tenant_id: str,
        idempotency_key: str,
        request_hash: str,
        response_json: str,
        created_at: str,
    ) -> None: ...

    def health_check(self) -> bool: ...


@runtime_checkable
class OtlpExporterProtocol(Protocol):
    """Adapter contract for exporting sampled spans to an OTLP collector."""

    def export_spans(self, tenant_id: str, record_id: str, spans: list[dict[str, Any]]) -> tuple[Any, str | None]: ...

    def is_available(self) -> bool: ...

    def mode(self) -> Any: ...


@runtime_checkable
class TelemetryMeteringServiceProtocol(Protocol):
    """Service contract for R07-F11 telemetry ingestion, verification, and streaming."""

    def ingest_telemetry(
        self,
        principal: Any,
        request: Any,
        idempotency_key: str | None = None,
    ) -> Any: ...

    def get_window(self, principal: Any, record_id: str) -> Any: ...

    def list_windows(self, principal: Any, limit: int = 50) -> list[Any]: ...

    def verify_window_audit(self, principal: Any, record_id: str) -> Any: ...

    def metrics_snapshot(self, principal: Any) -> dict[str, Any]: ...

    def healthz(self) -> Any: ...

    def stream_events(self, principal: Any, limit: int = 20) -> Iterator[str]: ...
