"""Contract metadata, SemVer compatibility helpers, and typed protocols for R07-F16."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

FEATURE_ID = "R07-F16"
CANONICAL_OWNER = "R07"
CONTRACT_NAMESPACE = "internal.core.v1"
CONTRACT_VERSION = "1.0.0"
FROZEN_API_VERSION = "1.0.0"
OPENAPI_SPEC_VERSION = "3.1.0"
GRPC_PROTO_SYNTAX = "proto3"
ENDPOINT_PATH = "/api/v2/open_notion/frozen-v1-0-openapi-grpc-typed-client-sdks"
CLOUDEVENT_TYPE = "com.strataiq.r07.frozen_v1_0_openapi_grpc_typed_client_sdks.v1"
CLOUDEVENT_SOURCE = "urn:strataiq:r07:frozen-v1-0-openapi-grpc-typed-client-sdks"
PRIMARY_TABLE = "open_notion_api_key_grants_f16"
GATEWAY_AUTH_SLA_MS = 15.0


@dataclass(frozen=True, slots=True)
class SemVer:
    """Semantic version tuple adhering to SemVer 2.0.0 core numeric format."""

    major: int
    minor: int
    patch: int

    @classmethod
    def parse(cls, raw: str) -> SemVer:
        """Parse a strict MAJOR.MINOR.PATCH semantic version string."""
        cleaned = raw.strip().lstrip("v")
        parts = cleaned.split(".")
        if len(parts) != 3 or not all(part.isdigit() for part in parts):
            msg = f"Invalid semantic version: {raw!r}"
            raise ValueError(msg)
        return cls(major=int(parts[0]), minor=int(parts[1]), patch=int(parts[2]))

    def __str__(self) -> str:
        return f"{self.major}.{self.minor}.{self.patch}"


def is_semver_compatible(requested: str, supported: str = CONTRACT_VERSION) -> bool:
    """Return True if requested version is backward-compatible with supported version."""
    req = SemVer.parse(requested)
    sup = SemVer.parse(supported)
    if req.major != sup.major:
        return False
    if sup.major == 0:
        return req.minor == sup.minor and req.patch <= sup.patch
    return (req.minor, req.patch) <= (sup.minor, sup.patch)


@dataclass(frozen=True, slots=True)
class ContractMetadata:
    """Canonical contract descriptor for R07-F16."""

    feature_id: str = FEATURE_ID
    canonical_owner: str = CANONICAL_OWNER
    contract_namespace: str = CONTRACT_NAMESPACE
    contract_version: str = CONTRACT_VERSION
    frozen_api_version: str = FROZEN_API_VERSION
    openapi_spec_version: str = OPENAPI_SPEC_VERSION
    grpc_proto_syntax: str = GRPC_PROTO_SYNTAX
    endpoint_path: str = ENDPOINT_PATH
    cloudevent_type: str = CLOUDEVENT_TYPE
    cloudevent_source: str = CLOUDEVENT_SOURCE
    primary_table: str = PRIMARY_TABLE
    gateway_auth_sla_ms: float = GATEWAY_AUTH_SLA_MS

    def to_dict(self) -> dict[str, Any]:
        """Serialize contract metadata to a plain dictionary."""
        return {
            "feature_id": self.feature_id,
            "canonical_owner": self.canonical_owner,
            "contract_namespace": self.contract_namespace,
            "contract_version": self.contract_version,
            "frozen_api_version": self.frozen_api_version,
            "openapi_spec_version": self.openapi_spec_version,
            "grpc_proto_syntax": self.grpc_proto_syntax,
            "endpoint_path": self.endpoint_path,
            "cloudevent_type": self.cloudevent_type,
            "cloudevent_source": self.cloudevent_source,
            "primary_table": self.primary_table,
            "gateway_auth_sla_ms": self.gateway_auth_sla_ms,
        }


def get_contract_metadata() -> ContractMetadata:
    """Return the immutable R07-F16 contract metadata."""
    return ContractMetadata()


@runtime_checkable
class StateStoreProtocol(Protocol):
    """Typed storage contract for grants, idempotency records, and audit entries."""

    def save_grant(self, grant: Any) -> None: ...

    def get_grant(self, record_id: str) -> Any | None: ...

    def get_grant_by_key_hash(self, key_hash: str) -> Any | None: ...

    def list_grants(self, tenant_id: str) -> list[Any]: ...

    def update_grant(self, grant: Any) -> None: ...

    def get_idempotency(self, tenant_id: str, idempotency_key: str) -> tuple[str, dict[str, Any]] | None: ...

    def save_idempotency(
        self,
        tenant_id: str,
        idempotency_key: str,
        request_hash: str,
        response_payload: dict[str, Any],
    ) -> None: ...

    def append_audit(
        self,
        tenant_id: str,
        record_id: str,
        action: str,
        actor: str,
        payload_sha256: str,
        event_id: str,
        timestamp: str,
    ) -> Any: ...

    def list_audit(self, tenant_id: str, record_id: str | None = None) -> list[Any]: ...

    def health_check(self) -> dict[str, Any]: ...


@runtime_checkable
class SchemaRegistryAdapterProtocol(Protocol):
    """Typed contract for the frozen OpenAPI/gRPC schema registry adapter."""

    @property
    def degraded_mode(self) -> bool: ...

    def get_frozen_openapi_spec(self) -> Any: ...

    def get_frozen_grpc_descriptor(self) -> Any: ...

    def verify_schema_digest(self, protocol: Any, expected_digest: str) -> bool: ...

    def health_check(self) -> dict[str, Any]: ...


@runtime_checkable
class MetricsCollectorProtocol(Protocol):
    """Typed contract for OTel-compatible metrics collection."""

    def record_request(self, operation: str, error: bool = False) -> None: ...

    def record_auth_validation(self, latency_ms: float, within_sla: bool) -> None: ...

    def record_degraded_fallback(self) -> None: ...

    def snapshot(self) -> dict[str, Any]: ...
