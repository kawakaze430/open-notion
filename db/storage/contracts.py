from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

FEATURE_ID: str = "R07-F17"
CANONICAL_OWNER: str = "R07"
CONTRACT_NAMESPACE: str = "internal.core.v1"
CONTRACT_VERSION: str = "1.0.0"
ENDPOINT_PATH: str = "/api/v2/open_notion/postgres-object-store-partitioning-backup"
CLOUDEVENT_TYPE: str = "com.strataiq.r07.postgres_object_store_partitioning_backup.v1"
PRIMARY_TABLE_NAME: str = "open_notion_storage_partition_catalog_f17"
TARGET_P95_READ_MS: float = 90.0
REFERENCE_ROW_COUNT: int = 50_000_000


@dataclass(frozen=True, slots=True)
class ContractMetadata:
    """Immutable metadata describing the R07-F17 internal.core.v1 contract."""

    feature_id: str = FEATURE_ID
    canonical_owner: str = CANONICAL_OWNER
    namespace: str = CONTRACT_NAMESPACE
    version: str = CONTRACT_VERSION
    endpoint: str = ENDPOINT_PATH
    cloudevent_type: str = CLOUDEVENT_TYPE
    primary_table: str = PRIMARY_TABLE_NAME
    target_p95_read_ms: float = TARGET_P95_READ_MS
    reference_row_count: int = REFERENCE_ROW_COUNT

    def as_dict(self) -> dict[str, Any]:
        return {
            "feature_id": self.feature_id,
            "canonical_owner": self.canonical_owner,
            "namespace": self.namespace,
            "version": self.version,
            "endpoint": self.endpoint,
            "cloudevent_type": self.cloudevent_type,
            "primary_table": self.primary_table,
            "target_p95_read_ms": self.target_p95_read_ms,
            "reference_row_count": self.reference_row_count,
        }


CONTRACT_METADATA = ContractMetadata()


def parse_semver(version: str) -> tuple[int, int, int]:
    """Parse a strict MAJOR.MINOR.PATCH semantic version string."""
    parts = version.strip().split(".")
    if len(parts) != 3:
        msg = f"Invalid SemVer string: {version!r}"
        raise ValueError(msg)
    try:
        major, minor, patch = int(parts[0]), int(parts[1]), int(parts[2])
    except ValueError as exc:
        msg = f"Non-integer SemVer component in {version!r}"
        raise ValueError(msg) from exc
    if major < 0 or minor < 0 or patch < 0:
        msg = f"Negative SemVer component in {version!r}"
        raise ValueError(msg)
    return (major, minor, patch)


def is_semver_compatible(requested_version: str, provider_version: str = CONTRACT_VERSION) -> bool:
    """Return True if requested_version is backward-compatible with provider_version."""
    req_major, req_minor, req_patch = parse_semver(requested_version)
    prov_major, prov_minor, prov_patch = parse_semver(provider_version)
    if req_major != prov_major:
        return False
    if prov_major == 0:
        return req_minor == prov_minor and req_patch <= prov_patch
    return (req_minor, req_patch) <= (prov_minor, prov_patch)


@runtime_checkable
class PostgresBackendProtocol(Protocol):
    """Protocol for an optional primary Postgres catalog & DDL execution backend."""

    def execute_partition_ddl(self, statements: list[str]) -> bool:
        """Apply partition DDL statements on Postgres."""
        ...

    def save_catalog_record(self, record_id: str, tenant_id: str, payload: dict[str, Any]) -> None:
        """Persist a catalog record in Postgres."""
        ...

    def get_catalog_record(self, record_id: str) -> dict[str, Any] | None:
        """Fetch a catalog record from Postgres."""
        ...

    def list_catalog_records(self, tenant_id: str) -> list[dict[str, Any]]:
        """List catalog records for a tenant from Postgres."""
        ...

    def delete_catalog_record(self, record_id: str, tenant_id: str) -> bool:
        """Delete a catalog record from Postgres."""
        ...

    def health_check(self) -> bool:
        """Return True if Postgres is reachable."""
        ...


@runtime_checkable
class ObjectStoreBackendProtocol(Protocol):
    """Protocol for an optional S3-compatible object store for PITR snapshots."""

    def put_snapshot(self, uri: str, manifest_bytes: bytes, checksum_sha256: str) -> dict[str, Any]:
        """Store a backup snapshot manifest and return storage metadata."""
        ...

    def get_snapshot(self, uri: str) -> bytes | None:
        """Fetch raw snapshot manifest bytes from the object store."""
        ...

    def verify_snapshot_checksum(self, uri: str, expected_checksum_sha256: str) -> bool:
        """Verify stored snapshot integrity against expected SHA-256 digest."""
        ...

    def health_check(self) -> bool:
        """Return True if the object store is reachable."""
        ...


@runtime_checkable
class StateStoreProtocol(Protocol):
    """Protocol for persistent state storage (primary or SQLite fallback)."""

    def save_record(self, record_id: str, tenant_id: str, payload: dict[str, Any]) -> None:
        """Save or update a partition catalog record."""
        ...

    def get_record(self, record_id: str) -> dict[str, Any] | None:
        """Retrieve a catalog record by ID."""
        ...

    def list_records(self, tenant_id: str) -> list[dict[str, Any]]:
        """List all catalog records belonging to tenant_id."""
        ...

    def delete_record(self, record_id: str, tenant_id: str) -> bool:
        """Delete a catalog record belonging to tenant_id."""
        ...

    def append_audit_entry(self, entry: dict[str, Any]) -> None:
        """Append an audit chain entry."""
        ...

    def list_audit_entries(self, record_id: str) -> list[dict[str, Any]]:
        """Return ordered audit entries for a record."""
        ...

    def get_idempotency_entry(self, tenant_id: str, idempotency_key: str) -> dict[str, Any] | None:
        """Look up an idempotency record by tenant and key."""
        ...

    def save_idempotency_entry(
        self,
        tenant_id: str,
        idempotency_key: str,
        request_fingerprint: str,
        record_id: str,
    ) -> None:
        """Store an idempotency mapping."""
        ...

    def save_snapshot_blob(self, uri: str, manifest_bytes: bytes, checksum_sha256: str) -> None:
        """Persist a local backup snapshot blob for fallback verification."""
        ...

    def get_snapshot_blob(self, uri: str) -> tuple[bytes, str] | None:
        """Retrieve a locally persisted backup snapshot blob and its recorded checksum."""
        ...
