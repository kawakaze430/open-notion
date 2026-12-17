"""Contract metadata and typed protocols for R07-F09 (OWN-19)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

FEATURE_ID: str = "R07-F09"
OWNER_ID: str = "OWN-19"
ARCHITECTURE_PATTERN: str = "THIN-ADAPTER"
CONTRACT_NAME: str = "contracts.auth.rebac.grpc.v1"
CONTRACT_VERSION: str = "1.0.0"
ENDPOINT_PATH: str = "/api/v2/open_notion/r22-authzed-rebac-tenant-isolation"
CLOUDEVENT_TYPE: str = "com.strataiq.r07.r22_authzed_rebac_tenant_isolation.v1"
CLOUDEVENT_SOURCE: str = "urn:strataiq:auth:rebac:r07-f09"
PRIMARY_TABLE_NAME: str = "open_notion_reliability_incidents_f09"
TARGET_AVAILABILITY_SLA: float = 0.9995


@dataclass(frozen=True, slots=True)
class ContractMetadata:
    """Immutable metadata descriptor for the R07-F09 gRPC ReBAC contract."""

    feature_id: str = FEATURE_ID
    owner_id: str = OWNER_ID
    pattern: str = ARCHITECTURE_PATTERN
    contract_name: str = CONTRACT_NAME
    contract_version: str = CONTRACT_VERSION
    endpoint_path: str = ENDPOINT_PATH
    cloudevent_type: str = CLOUDEVENT_TYPE
    primary_table: str = PRIMARY_TABLE_NAME
    target_availability_sla: float = TARGET_AVAILABILITY_SLA

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary of contract metadata."""
        return {
            "feature_id": self.feature_id,
            "owner_id": self.owner_id,
            "pattern": self.pattern,
            "contract_name": self.contract_name,
            "contract_version": self.contract_version,
            "endpoint_path": self.endpoint_path,
            "cloudevent_type": self.cloudevent_type,
            "primary_table": self.primary_table,
            "target_availability_sla": self.target_availability_sla,
        }


CONTRACT_METADATA = ContractMetadata()


def parse_semver(version: str) -> tuple[int, int, int]:
    """Parse a strict MAJOR.MINOR.PATCH semantic version string."""
    parts = version.strip().split(".")
    if len(parts) != 3:
        msg = f"Invalid SemVer string '{version}': expected MAJOR.MINOR.PATCH"
        raise ValueError(msg)
    try:
        major, minor, patch = (int(part) for part in parts)
    except ValueError as exc:
        msg = f"Invalid SemVer numeric component in '{version}'"
        raise ValueError(msg) from exc
    if major < 0 or minor < 0 or patch < 0:
        msg = f"SemVer components must be non-negative in '{version}'"
        raise ValueError(msg)
    return major, minor, patch


def is_semver_compatible(requested_version: str, provider_version: str = CONTRACT_VERSION) -> bool:
    """Return True when provider_version is backwards-compatible with requested_version.

    For major >= 1, provider must have the same major version and >= minor/patch.
    For major == 0, both major and minor must match and provider patch >= requested patch.
    """
    req_major, req_minor, req_patch = parse_semver(requested_version)
    prov_major, prov_minor, prov_patch = parse_semver(provider_version)
    if prov_major != req_major:
        return False
    if req_major == 0:
        return prov_minor == req_minor and prov_patch >= req_patch
    return (prov_minor, prov_patch) >= (req_minor, req_patch)


@runtime_checkable
class AuthzedGrpcTransportProtocol(Protocol):
    """Transport abstraction for Authzed SpiceDB gRPC calls (contracts.auth.rebac.grpc.v1)."""

    def write_relationships(
        self,
        tenant_id: str,
        tuples: list[dict[str, str]],
    ) -> str:
        """Persist relationship tuples for a tenant and return the new ZedToken."""
        ...

    def delete_relationships(
        self,
        tenant_id: str,
        tuples: list[dict[str, str]],
    ) -> str:
        """Delete relationship tuples for a tenant and return the new ZedToken."""
        ...

    def check_permission(
        self,
        tenant_id: str,
        resource_type: str,
        resource_id: str,
        permission: str,
        subject_type: str,
        subject_id: str,
        min_zed_token: str | None = None,
    ) -> tuple[bool, str]:
        """Evaluate a ReBAC permission check and return (allowed, zed_token)."""
        ...

    def lookup_resources(
        self,
        tenant_id: str,
        resource_type: str,
        permission: str,
        subject_type: str,
        subject_id: str,
        min_zed_token: str | None = None,
    ) -> tuple[list[str], str]:
        """Lookup accessible resource IDs for a subject and return (resource_ids, zed_token)."""
        ...


@runtime_checkable
class StateStoreProtocol(Protocol):
    """Persistence contract for incidents, ReBAC state, outbox, audit log, and idempotency."""

    def create_incident(self, record: dict[str, Any]) -> dict[str, Any]:
        """Insert a reliability incident record into open_notion_reliability_incidents_f09."""
        ...

    def get_incident(self, record_id: str) -> dict[str, Any] | None:
        """Retrieve a reliability incident record by ID across all tenants."""
        ...

    def list_incidents(self, tenant_id: str, limit: int = 100) -> list[dict[str, Any]]:
        """List reliability incident records scoped strictly to tenant_id."""
        ...

    def delete_incident(self, record_id: str, tenant_id: str) -> bool:
        """Delete a reliability incident scoped to tenant_id."""
        ...

    def append_audit_entry(self, entry: dict[str, Any]) -> dict[str, Any]:
        """Append a hash-chained audit entry."""
        ...

    def list_audit_entries(self, tenant_id: str) -> list[dict[str, Any]]:
        """Return ordered audit entries for a tenant."""
        ...

    def enqueue_outbox(self, entry: dict[str, Any]) -> dict[str, Any]:
        """Enqueue a transactional outbox entry."""
        ...

    def list_outbox_entries(
        self,
        tenant_id: str | None = None,
        statuses: tuple[str, ...] = ("PENDING", "FAILED"),
    ) -> list[dict[str, Any]]:
        """List outbox entries filtered by optional tenant_id and status."""
        ...

    def update_outbox_status(
        self,
        outbox_id: str,
        status: str,
        attempts: int,
        delivered_at: str | None = None,
        last_error: str | None = None,
    ) -> None:
        """Update status and delivery metadata for an outbox entry."""
        ...
