from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

FEATURE_ID = "R07-F14"
FEATURE_NAME = "R24 Hybrid Lexical-Vector Search Adapter"
ADAPTER_PATTERN = "THIN-ADAPTER"
OWNER_TEAM = "OWN-07"
CONTRACT_ID = "contracts.search.hybrid.http.v1"
CONTRACT_VERSION = "1.0.0"
ENDPOINT_PATH = "/api/v2/open_notion/r24-hybrid-lexical-vector-search-adapter"
CLOUDEVENT_TYPE = "com.strataiq.r07.r24_hybrid_lexical_vector_search_adapter.v1"
CLOUDEVENT_SOURCE = "/open_notion/search/meili/r07-f14"
SQLITE_TABLE_NAME = "open_notion_search_sync_checkpoints_f14"
HYBRID_SEARCH_SLA_P95_MS = 45.0


@dataclass(frozen=True)
class ContractMetadata:
    """Immutable metadata describing the R07-F14 thin adapter contract."""

    feature_id: str = FEATURE_ID
    feature_name: str = FEATURE_NAME
    adapter_pattern: str = ADAPTER_PATTERN
    owner_team: str = OWNER_TEAM
    contract_id: str = CONTRACT_ID
    contract_version: str = CONTRACT_VERSION
    endpoint_path: str = ENDPOINT_PATH
    cloudevent_type: str = CLOUDEVENT_TYPE
    cloudevent_source: str = CLOUDEVENT_SOURCE
    sqlite_table_name: str = SQLITE_TABLE_NAME
    sla_p95_ms: float = HYBRID_SEARCH_SLA_P95_MS

    def to_dict(self) -> dict[str, Any]:
        return {
            "feature_id": self.feature_id,
            "feature_name": self.feature_name,
            "adapter_pattern": self.adapter_pattern,
            "owner_team": self.owner_team,
            "contract_id": self.contract_id,
            "contract_version": self.contract_version,
            "endpoint_path": self.endpoint_path,
            "cloudevent_type": self.cloudevent_type,
            "cloudevent_source": self.cloudevent_source,
            "sqlite_table_name": self.sqlite_table_name,
            "sla_p95_ms": self.sla_p95_ms,
        }


DEFAULT_CONTRACT_METADATA = ContractMetadata()


def parse_semver(version: str) -> tuple[int, int, int]:
    """Parse a strict MAJOR.MINOR.PATCH semantic version string."""
    parts = version.strip().split(".")
    if len(parts) != 3:
        raise ValueError(f"Invalid SemVer string: {version!r}")
    parsed: list[int] = []
    for part in parts:
        if not part.isdigit():
            raise ValueError(f"Invalid SemVer component {part!r} in {version!r}")
        parsed.append(int(part))
    return (parsed[0], parsed[1], parsed[2])


def is_semver_compatible(requested: str, supported: str = CONTRACT_VERSION) -> bool:
    """Return True if a requested contract SemVer is backward-compatible with supported."""
    req_major, req_minor, req_patch = parse_semver(requested)
    sup_major, sup_minor, sup_patch = parse_semver(supported)
    if req_major != sup_major:
        return False
    if sup_major == 0:
        return req_minor == sup_minor and req_patch <= sup_patch
    return (req_minor, req_patch) <= (sup_minor, sup_patch)


@runtime_checkable
class StateStoreProtocol(Protocol):
    """Persistence contract for checkpoints, documents, audit log, and idempotency."""

    def save_checkpoint(self, record: dict[str, Any]) -> None: ...

    def get_checkpoint(self, record_id: str) -> dict[str, Any] | None: ...

    def list_checkpoints(self, tenant_id: str, *, limit: int = 50) -> list[dict[str, Any]]: ...

    def save_document(self, document: dict[str, Any]) -> None: ...

    def list_documents(self, tenant_id: str) -> list[dict[str, Any]]: ...

    def append_audit_entry(self, entry: dict[str, Any]) -> None: ...

    def list_audit_entries(self, record_id: str) -> list[dict[str, Any]]: ...

    def get_idempotency_record(self, tenant_id: str, idempotency_key: str) -> dict[str, Any] | None: ...

    def save_idempotency_record(
        self,
        tenant_id: str,
        idempotency_key: str,
        request_hash: str,
        status_code: int,
        response_payload: dict[str, Any],
    ) -> None: ...

    def ping(self) -> bool: ...


@runtime_checkable
class HybridSearchBackendProtocol(Protocol):
    """Thin adapter contract for Meilisearch + quantized ANN search operations."""

    @property
    def backend_name(self) -> str: ...

    def is_available(self) -> bool: ...

    def set_available(self, available: bool) -> None: ...

    def upsert_document(self, document: dict[str, Any]) -> bool: ...

    def list_tenant_documents(
        self,
        tenant_id: str,
        metadata_filters: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]: ...
