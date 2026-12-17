from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

if TYPE_CHECKING:
    from .typed_mcp_server_tool_schema_contract_schema import InvocationStatus, ToolInvocationRecord

FEATURE_ID = "R07-F12"
FEATURE_NAME = "Typed MCP Server & Tool-Schema Contract"
ARCHITECTURE_PATTERN = "THIN-ADAPTER"
OWNER_ID = "OWN-20"
CONTRACT_ID = "contracts.mcp.gateway.v1"
CONTRACT_VERSION = "1.0.0"
ENDPOINT_PATH = "/api/v2/open_notion/typed-mcp-server-tool-schema-contract"
CLOUDEVENT_TYPE = "com.strataiq.r07.typed_mcp_server_tool_schema_contract.v1"
CLOUDEVENT_SOURCE = "/strataiq/open_notion/mcp/r07-f12"
PRIMARY_TABLE = "open_notion_mcp_tool_invocations_f12"
SLA_PROXY_OVERHEAD_MS = 8.0


def parse_semver(version: str) -> tuple[int, int, int]:
    """Parse a strict MAJOR.MINOR.PATCH semantic version string."""
    parts = version.strip().split(".")
    if len(parts) != 3 or not all(part.isdigit() for part in parts):
        raise ValueError(f"Invalid SemVer string: {version!r}")
    return int(parts[0]), int(parts[1]), int(parts[2])


def is_semver_compatible(requested: str, supported: str = CONTRACT_VERSION) -> bool:
    """Return True when requested version is backwards-compatible with supported version."""
    try:
        req_major, req_minor, req_patch = parse_semver(requested)
        sup_major, sup_minor, sup_patch = parse_semver(supported)
    except ValueError:
        return False
    if req_major != sup_major:
        return False
    return (req_minor, req_patch) <= (sup_minor, sup_patch)


@dataclass(frozen=True)
class ContractMetadata:
    """Immutable metadata describing the R07-F12 MCP gateway contract."""

    feature_id: str = FEATURE_ID
    feature_name: str = FEATURE_NAME
    architecture_pattern: str = ARCHITECTURE_PATTERN
    owner_id: str = OWNER_ID
    contract_id: str = CONTRACT_ID
    contract_version: str = CONTRACT_VERSION
    endpoint_path: str = ENDPOINT_PATH
    cloudevent_type: str = CLOUDEVENT_TYPE
    cloudevent_source: str = CLOUDEVENT_SOURCE
    primary_table: str = PRIMARY_TABLE
    sla_proxy_overhead_ms: float = SLA_PROXY_OVERHEAD_MS

    def to_dict(self) -> dict[str, Any]:
        """Serialize contract metadata to a JSON-compatible dictionary."""
        return {
            "feature_id": self.feature_id,
            "feature_name": self.feature_name,
            "architecture_pattern": self.architecture_pattern,
            "owner_id": self.owner_id,
            "contract_id": self.contract_id,
            "contract_version": self.contract_version,
            "endpoint_path": self.endpoint_path,
            "cloudevent_type": self.cloudevent_type,
            "cloudevent_source": self.cloudevent_source,
            "primary_table": self.primary_table,
            "sla_proxy_overhead_ms": self.sla_proxy_overhead_ms,
        }


CONTRACT_METADATA = ContractMetadata()


@runtime_checkable
class MCPGatewayClientProtocol(Protocol):
    """Typed downstream MCP server gateway protocol."""

    def invoke_tool(
        self,
        *,
        tenant_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        invocation_id: str,
    ) -> dict[str, Any]:
        """Execute a validated MCP tool invocation against the downstream server."""
        ...

    def health_check(self) -> bool:
        """Return True if the downstream MCP server is reachable and healthy."""
        ...


@runtime_checkable
class StateStoreProtocol(Protocol):
    """Persistence contract for MCP tool invocation records and idempotency keys."""

    def save_record(self, record: ToolInvocationRecord) -> None:
        """Insert or update a tool invocation record."""
        ...

    def get_record(self, record_id: str) -> ToolInvocationRecord | None:
        """Retrieve a tool invocation record by ID."""
        ...

    def get_by_idempotency_key(
        self,
        tenant_id: str,
        idempotency_key: str,
    ) -> ToolInvocationRecord | None:
        """Retrieve an invocation record matching a tenant and idempotency key."""
        ...

    def list_records(
        self,
        tenant_id: str,
        *,
        limit: int = 50,
        status: InvocationStatus | None = None,
    ) -> list[ToolInvocationRecord]:
        """List invocation records strictly scoped to a single tenant."""
        ...
