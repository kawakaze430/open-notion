from __future__ import annotations

import importlib
from typing import Any

from .clickhouse_s3_cold_storage_tiering_schema import (
    BASE_ROUTE_PATH,
    CONTRACT_VERSION,
    DOMAIN_EVENT_TYPE,
    ENTITY_TABLE_NAME,
    FLAGS_CONTRACT_ID,
    OTEL_CONTRACT_ID,
    SCHEMA_VERSION,
    ConfidenceBand,
    DomainEventEnvelope,
    FlagEvalResult,
    IdempotencyConflictError,
    InferenceMode,
    IntegrityVerificationError,
    InvalidStateTransitionError,
    OpenNotionCoreF04StateRecord,
    OTelSpanRecord,
    PartitionTelemetryInput,
    PartitionTieringDecision,
    ProviderUnavailableError,
    RecordNotFoundError,
    SourceSpanGrounding,
    StateStatus,
    StateTransitionRecord,
    StorageTier,
    StructuredErrorEnvelope,
    TieringAnalysisRequest,
    TieringAnalysisResult,
    TieringError,
    TieringExecutionResponse,
    TieringPolicyConfig,
    WebhookDeliveryReceipt,
    canonical_json_bytes,
    compute_audit_checksum,
    compute_sha256_hex,
)
from .clickhouse_s3_cold_storage_tiering_service import (
    GENESIS_AUDIT_CHECKSUM,
    BoundedOTelSpanBuffer,
    ClickHouseS3TieringService,
    HybridTieringScoringEngine,
    LocalFeatureFlagEvaluator,
    PersistenceResult,
    R38RouterProtocol,
    StatePersistenceProtocol,
    WebhookDispatcherProtocol,
)

_OPTIONAL_SUBMODULES: tuple[str, ...] = (
    "clickhouse_s3_cold_storage_tiering_adapter",
    "auth",
    "api",
    "contracts",
    "client",
)

__all__ = [
    "BASE_ROUTE_PATH",
    "CONTRACT_VERSION",
    "DOMAIN_EVENT_TYPE",
    "ENTITY_TABLE_NAME",
    "FLAGS_CONTRACT_ID",
    "GENESIS_AUDIT_CHECKSUM",
    "OTEL_CONTRACT_ID",
    "SCHEMA_VERSION",
    "BoundedOTelSpanBuffer",
    "ClickHouseS3TieringService",
    "ConfidenceBand",
    "DomainEventEnvelope",
    "FlagEvalResult",
    "HybridTieringScoringEngine",
    "IdempotencyConflictError",
    "InferenceMode",
    "IntegrityVerificationError",
    "InvalidStateTransitionError",
    "LocalFeatureFlagEvaluator",
    "OTelSpanRecord",
    "OpenNotionCoreF04StateRecord",
    "PartitionTelemetryInput",
    "PartitionTieringDecision",
    "PersistenceResult",
    "ProviderUnavailableError",
    "R38RouterProtocol",
    "RecordNotFoundError",
    "SourceSpanGrounding",
    "StatePersistenceProtocol",
    "StateStatus",
    "StateTransitionRecord",
    "StorageTier",
    "StructuredErrorEnvelope",
    "TieringAnalysisRequest",
    "TieringAnalysisResult",
    "TieringError",
    "TieringExecutionResponse",
    "TieringPolicyConfig",
    "WebhookDeliveryReceipt",
    "WebhookDispatcherProtocol",
    "canonical_json_bytes",
    "compute_audit_checksum",
    "compute_sha256_hex",
]


def __getattr__(name: str) -> Any:
    for submodule_name in _OPTIONAL_SUBMODULES:
        try:
            module = importlib.import_module(f"{__name__}.{submodule_name}")
        except ModuleNotFoundError:
            continue
        if hasattr(module, name):
            return getattr(module, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
