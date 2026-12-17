"""Contract metadata, SemVer helpers, and typed protocols for R07-F15."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

FEATURE_ID = "R07-F15"
CANONICAL_OWNER = "R07"
CONTRACT_NAMESPACE = "internal.core.v1"
CONTRACT_VERSION = "1.0.0"
API_ENDPOINT = "/api/v2/open_notion/automated-contract-load-regression-ci-suite"
CLOUDEVENT_TYPE = "com.strataiq.r07.automated_contract_load_regression_ci_suite.v1"
CLOUDEVENT_SOURCE = "/strataiq/r07/automated-contract-load-regression-ci-suite"
SQLITE_TABLE = "open_notion_ci_quality_snapshots_f15"
SLA_MAX_RUNTIME_SECONDS = 480.0


@dataclass(frozen=True)
class ContractMetadata:
    """Immutable contract descriptor for R07-F15."""

    feature_id: str = FEATURE_ID
    canonical_owner: str = CANONICAL_OWNER
    namespace: str = CONTRACT_NAMESPACE
    version: str = CONTRACT_VERSION
    endpoint: str = API_ENDPOINT
    cloudevent_type: str = CLOUDEVENT_TYPE
    cloudevent_source: str = CLOUDEVENT_SOURCE
    sqlite_table: str = SQLITE_TABLE
    sla_max_runtime_seconds: float = SLA_MAX_RUNTIME_SECONDS


def get_contract_metadata() -> ContractMetadata:
    """Return the canonical contract metadata for R07-F15."""
    return ContractMetadata()


@dataclass(frozen=True, order=True)
class SemVer:
    """Parsed semantic version (major.minor.patch)."""

    major: int
    minor: int
    patch: int

    def __str__(self) -> str:
        return f"{self.major}.{self.minor}.{self.patch}"


def parse_semver(raw: str) -> SemVer:
    """Parse a strict MAJOR.MINOR.PATCH string (optional leading 'v' or prerelease suffix)."""
    cleaned = raw.strip()
    if cleaned.startswith("v"):
        cleaned = cleaned[1:]
    core = cleaned.split("-", 1)[0].split("+", 1)[0]
    parts = core.split(".")
    if len(parts) != 3 or not all(part.isdigit() for part in parts):
        raise ValueError(f"Invalid semantic version: {raw!r}")
    return SemVer(major=int(parts[0]), minor=int(parts[1]), patch=int(parts[2]))


def is_semver_compatible(provider: str, consumer: str) -> bool:
    """Return True if a provider version is backward-compatible with a consumer version.

    Rules:
    - For major >= 1: provider.major == consumer.major and provider >= consumer.
    - For major == 0: provider.major == 0, provider.minor == consumer.minor, and provider.patch >= consumer.patch.
    """
    prov = parse_semver(provider)
    cons = parse_semver(consumer)
    if prov.major != cons.major:
        return False
    if prov.major == 0:
        return prov.minor == cons.minor and prov.patch >= cons.patch
    return prov >= cons


@runtime_checkable
class StateStoreProtocol(Protocol):
    """Typed storage contract for snapshots, idempotency records, and audit chains."""

    def save_snapshot(self, snapshot: Any) -> None: ...

    def get_snapshot(self, record_id: str) -> Any | None: ...

    def list_snapshots(self, tenant_id: str, limit: int = 50) -> list[Any]: ...

    def get_idempotency_record(self, tenant_id: str, idempotency_key: str) -> tuple[str, str] | None: ...

    def save_idempotency_record(
        self,
        tenant_id: str,
        idempotency_key: str,
        request_hash: str,
        record_id: str,
        created_at: str,
    ) -> None: ...

    def append_audit_entry(
        self,
        record_id: str,
        tenant_id: str,
        action: str,
        actor_subject: str,
        payload_hash: str,
        timestamp: str,
    ) -> Any: ...

    def list_audit_entries(self, record_id: str) -> list[Any]: ...

    def health_check(self) -> bool: ...


@runtime_checkable
class CIRunnerBackendProtocol(Protocol):
    """Typed contract for remote CI execution backends with local fallback support."""

    def execute(self, plan_payload: dict[str, Any]) -> tuple[Any, dict[str, Any], str | None]: ...

    def health_check(self) -> bool: ...


@runtime_checkable
class AuthPolicyProtocol(Protocol):
    """Typed contract for authentication and multi-tenant RBAC authorization."""

    def authenticate(self, authorization_header: str | None) -> Any: ...

    def authorize(self, principal: Any, permission: Any, target_tenant_id: str) -> None: ...
