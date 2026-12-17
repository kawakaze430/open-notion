from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

FEATURE_ID: str = "R07-F10"
ADAPTER_PATTERN: str = "THIN-ADAPTER"
OWNERSHIP_DOMAIN: str = "OWN-04"
CONTRACT_ID: str = "contracts.ai.router.openai.v1"
CONTRACT_VERSION: str = "1.0.0"
ENDPOINT_PATH: str = "/api/v2/open_notion/r38-unified-ai-router-dlp-guardrails"
CLOUDEVENT_TYPE: str = "com.strataiq.r07.r38_unified_ai_router_dlp_guardrails.v1"
CLOUDEVENT_SPEC_VERSION: str = "1.0"
CLOUDEVENT_SOURCE: str = "/open_notion/ai/router/r38"
SQLITE_TABLE_NAME: str = "open_notion_ai_routing_traces_f10"
SLA_P99_OVERHEAD_MS: float = 10.0


@dataclass(frozen=True, slots=True)
class ContractMetadata:
    """Immutable metadata for the R07-F10 OpenAI-compatible AI router contract."""

    contract_id: str = CONTRACT_ID
    version: str = CONTRACT_VERSION
    owner: str = OWNERSHIP_DOMAIN
    feature_id: str = FEATURE_ID
    adapter_pattern: str = ADAPTER_PATTERN
    endpoint_path: str = ENDPOINT_PATH
    cloudevent_type: str = CLOUDEVENT_TYPE
    table_name: str = SQLITE_TABLE_NAME
    sla_p99_ms: float = SLA_P99_OVERHEAD_MS

    def to_dict(self) -> dict[str, Any]:
        return {
            "contract_id": self.contract_id,
            "version": self.version,
            "owner": self.owner,
            "feature_id": self.feature_id,
            "adapter_pattern": self.adapter_pattern,
            "endpoint_path": self.endpoint_path,
            "cloudevent_type": self.cloudevent_type,
            "table_name": self.table_name,
            "sla_p99_ms": self.sla_p99_ms,
        }


CONTRACT_METADATA = ContractMetadata()


def parse_semver(version: str) -> tuple[int, int, int]:
    """Parse a strict MAJOR.MINOR.PATCH semantic version string."""
    parts = version.strip().split(".")
    if len(parts) != 3:
        msg = f"Invalid SemVer string: {version!r}; expected MAJOR.MINOR.PATCH"
        raise ValueError(msg)
    try:
        major, minor, patch = (int(part) for part in parts)
    except ValueError as exc:
        msg = f"Non-integer SemVer component in {version!r}"
        raise ValueError(msg) from exc
    if major < 0 or minor < 0 or patch < 0:
        msg = f"Negative SemVer component in {version!r}"
        raise ValueError(msg)
    return (major, minor, patch)


def is_semver_compatible(
    consumer_version: str,
    provider_version: str = CONTRACT_VERSION,
) -> bool:
    """Return True when provider_version is backwards-compatible with consumer_version."""
    c_major, c_minor, c_patch = parse_semver(consumer_version)
    p_major, p_minor, p_patch = parse_semver(provider_version)
    if c_major != p_major:
        return False
    if c_major == 0 and c_minor != p_minor:
        return False
    return (p_minor, p_patch) >= (c_minor, c_patch)


@runtime_checkable
class ProviderAdapterProtocol(Protocol):
    """Protocol for thin-adapter OpenAI-compatible multi-provider routing backends."""

    def list_models(self) -> list[Any]: ...

    def is_provider_healthy(self, provider_id: str) -> bool: ...

    def invoke_completion(
        self,
        *,
        candidate: Any,
        sanitized_prompt: str,
        max_tokens: int,
        temperature: float,
        metadata: Mapping[str, Any],
    ) -> tuple[str, float]: ...

    def health_status(self) -> dict[str, Any]: ...


@runtime_checkable
class StateStoreProtocol(Protocol):
    """Protocol for routing trace persistence and hash-chain lookups."""

    def save_trace(self, trace: Any) -> None: ...

    def get_trace(self, record_id: str) -> Any | None: ...

    def list_traces(self, tenant_id: str, *, limit: int = 50, offset: int = 0) -> list[Any]: ...

    def get_by_idempotency_key(self, tenant_id: str, idempotency_key: str) -> Any | None: ...

    def get_last_chain_hash(self, tenant_id: str) -> str: ...

    def list_tenant_chain(self, tenant_id: str) -> list[Any]: ...

    def health_check(self) -> bool: ...
