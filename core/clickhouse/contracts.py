from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel

from core.clickhouse.clickhouse_s3_cold_storage_tiering_schema import (
    BASE_ROUTE_PATH,
    CONTRACT_VERSION,
    DOMAIN_EVENT_TYPE,
    FLAGS_CONTRACT_ID,
    OTEL_CONTRACT_ID,
    SCHEMA_VERSION,
    DomainEventEnvelope,
    FlagEvalResult,
    OpenNotionCoreF04StateRecord,
    OTelSpanRecord,
    PartitionTelemetryInput,
    PartitionTieringDecision,
    SourceSpanGrounding,
    StateTransitionRecord,
    StructuredErrorEnvelope,
    TieringAnalysisRequest,
    TieringAnalysisResult,
    TieringExecutionResponse,
    TieringPolicyConfig,
    WebhookDeliveryReceipt,
)

WEBHOOK_CONTRACT_ID = "contracts.webhook.tiering_callback.v1"
WEBHOOK_SIGNATURE_HEADER = "X-OpenNotion-Signature-256"

_SEMVER_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")


@dataclass(frozen=True)
class FrozenContractSpec:
    """Frozen Q1-27 OWN-14 SemVer contract specification."""

    contract_id: str
    version: str
    owner: str
    frozen_quarter: str
    governance_id: str = "OWN-14"
    description: str = ""


FROZEN_CONTRACTS: dict[str, FrozenContractSpec] = {
    OTEL_CONTRACT_ID: FrozenContractSpec(
        contract_id=OTEL_CONTRACT_ID,
        version="1.0.0",
        owner="R07",
        frozen_quarter="Q1-27",
        governance_id="OWN-14",
        description="Bounded OpenTelemetry span telemetry envelope contract for R07-F04.",
    ),
    FLAGS_CONTRACT_ID: FrozenContractSpec(
        contract_id=FLAGS_CONTRACT_ID,
        version="1.0.0",
        owner="R07",
        frozen_quarter="Q1-27",
        governance_id="OWN-14",
        description="Local static-default feature flag evaluation contract for R07-F04.",
    ),
    DOMAIN_EVENT_TYPE: FrozenContractSpec(
        contract_id=DOMAIN_EVENT_TYPE,
        version="1.0.0",
        owner="R07",
        frozen_quarter="Q1-27",
        governance_id="OWN-14",
        description="CloudEvents 1.0 domain event contract for ClickHouse S3 cold-storage tiering.",
    ),
    WEBHOOK_CONTRACT_ID: FrozenContractSpec(
        contract_id=WEBHOOK_CONTRACT_ID,
        version="1.0.0",
        owner="R07",
        frozen_quarter="Q1-27",
        governance_id="OWN-14",
        description="HMAC-SHA256 signed webhook callback contract for tiering completion events.",
    ),
}

_PUBLIC_MODELS: tuple[type[BaseModel], ...] = (
    PartitionTelemetryInput,
    TieringPolicyConfig,
    SourceSpanGrounding,
    PartitionTieringDecision,
    TieringAnalysisRequest,
    TieringAnalysisResult,
    StateTransitionRecord,
    OpenNotionCoreF04StateRecord,
    DomainEventEnvelope,
    StructuredErrorEnvelope,
    OTelSpanRecord,
    FlagEvalResult,
    WebhookDeliveryReceipt,
    TieringExecutionResponse,
)


def _parse_semver(version: str) -> tuple[int, int, int] | None:
    match = _SEMVER_RE.match(version.strip())
    if match is None:
        return None
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def validate_semver_compatibility(current: str, baseline: str) -> bool:
    """Return True if current is a non-breaking SemVer evolution of baseline."""
    parsed_current = _parse_semver(current)
    parsed_baseline = _parse_semver(baseline)
    if parsed_current is None or parsed_baseline is None:
        return False
    curr_major, curr_minor, curr_patch = parsed_current
    base_major, base_minor, base_patch = parsed_baseline
    if curr_major != base_major:
        return False
    return (curr_minor, curr_patch) >= (base_minor, base_patch)


def export_json_schemas() -> dict[str, dict[str, Any]]:
    """Export Pydantic v2 JSON Schemas for all public R07-F04 models."""
    return {model.__name__: model.model_json_schema() for model in _PUBLIC_MODELS}


def generate_openapi_schema() -> dict[str, Any]:
    """Generate a complete OpenAPI 3.1.0 specification for ClickHouse S3 tiering."""
    route_base = BASE_ROUTE_PATH.rstrip("/")
    schemas = export_json_schemas()

    tenant_header_param: dict[str, Any] = {
        "name": "X-Tenant-ID",
        "in": "header",
        "required": True,
        "schema": {"type": "string"},
        "description": "Tenant identifier matching the authenticated bearer principal.",
    }
    idempotency_header_param: dict[str, Any] = {
        "name": "Idempotency-Key",
        "in": "header",
        "required": True,
        "schema": {"type": "string"},
        "description": "Client-generated idempotency key scoped per tenant.",
    }
    correlation_header_param: dict[str, Any] = {
        "name": "X-Correlation-ID",
        "in": "header",
        "required": False,
        "schema": {"type": "string"},
        "description": "Optional distributed tracing correlation identifier.",
    }

    error_response_ref = {
        "content": {"application/json": {"schema": {"$ref": "#/components/schemas/StructuredErrorEnvelope"}}}
    }

    return {
        "openapi": "3.1.0",
        "info": {
            "title": "Open-Notion ClickHouse S3 Cold-Storage Tiering API (R07-F04)",
            "version": CONTRACT_VERSION,
            "summary": "Hybrid R38 + heuristic ClickHouse partition tiering to S3 cold storage.",
            "x-schema-version": SCHEMA_VERSION,
            "x-governance-id": "OWN-14",
            "x-frozen-contracts": {
                cid: {
                    "version": spec.version,
                    "owner": spec.owner,
                    "frozen_quarter": spec.frozen_quarter,
                    "governance_id": spec.governance_id,
                }
                for cid, spec in FROZEN_CONTRACTS.items()
            },
        },
        "security": [{"BearerAuth": []}],
        "paths": {
            route_base: {
                "post": {
                    "operationId": "executeClickHouseS3Tiering",
                    "summary": "Execute or replay ClickHouse S3 cold-storage tiering analysis",
                    "parameters": [
                        tenant_header_param,
                        idempotency_header_param,
                        correlation_header_param,
                    ],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {"schema": {"$ref": "#/components/schemas/TieringAnalysisRequest"}}
                        },
                    },
                    "responses": {
                        "201": {
                            "description": "Tiering analysis executed and persisted.",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/TieringExecutionResponse"}
                                }
                            },
                        },
                        "200": {
                            "description": "Idempotent replay or Server-Sent Events stream.",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/TieringExecutionResponse"}
                                },
                                "text/event-stream": {"schema": {"type": "string"}},
                            },
                        },
                        "401": {"description": "Unauthorized", **error_response_ref},
                        "403": {"description": "Forbidden", **error_response_ref},
                        "409": {"description": "Idempotency conflict", **error_response_ref},
                        "413": {"description": "Payload too large (>1 MiB)", **error_response_ref},
                        "422": {"description": "Schema validation error", **error_response_ref},
                        "503": {"description": "Provider unavailable", **error_response_ref},
                    },
                },
                "get": {
                    "operationId": "listClickHouseS3TieringRecords",
                    "summary": "List tenant-scoped ClickHouse S3 tiering records",
                    "parameters": [
                        tenant_header_param,
                        correlation_header_param,
                        {
                            "name": "limit",
                            "in": "query",
                            "required": False,
                            "schema": {
                                "type": "integer",
                                "minimum": 1,
                                "maximum": 200,
                                "default": 50,
                            },
                        },
                    ],
                    "responses": {
                        "200": {
                            "description": "Tenant-scoped tiering state records.",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "items": {
                                                "type": "array",
                                                "items": {"$ref": "#/components/schemas/OpenNotionCoreF04StateRecord"},
                                            },
                                            "count": {"type": "integer"},
                                            "tenant_id": {"type": "string"},
                                            "contract_version": {"type": "string"},
                                        },
                                        "required": [
                                            "items",
                                            "count",
                                            "tenant_id",
                                            "contract_version",
                                        ],
                                    }
                                }
                            },
                        },
                        "401": {"description": "Unauthorized", **error_response_ref},
                        "403": {"description": "Forbidden", **error_response_ref},
                    },
                },
            },
            f"{route_base}/healthz": {
                "get": {
                    "operationId": "getClickHouseS3TieringHealthz",
                    "summary": "Health and circuit breaker diagnostics for ClickHouse S3 tiering",
                    "security": [],
                    "responses": {
                        "200": {
                            "description": "Health status payload",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "additionalProperties": True,
                                    }
                                }
                            },
                        }
                    },
                }
            },
            f"{route_base}/{{record_id}}": {
                "get": {
                    "operationId": "getClickHouseS3TieringRecord",
                    "summary": "Retrieve a single tenant-scoped ClickHouse S3 tiering record",
                    "parameters": [
                        {
                            "name": "record_id",
                            "in": "path",
                            "required": True,
                            "schema": {"type": "string"},
                        },
                        tenant_header_param,
                        correlation_header_param,
                    ],
                    "responses": {
                        "200": {
                            "description": "Tiering state record",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/OpenNotionCoreF04StateRecord"}
                                }
                            },
                        },
                        "401": {"description": "Unauthorized", **error_response_ref},
                        "403": {"description": "Forbidden", **error_response_ref},
                        "404": {"description": "Record not found", **error_response_ref},
                    },
                }
            },
        },
        "webhooks": {
            WEBHOOK_CONTRACT_ID: {
                "post": {
                    "operationId": "deliverClickHouseS3TieringWebhook",
                    "summary": "Signed webhook callback for tiering completion events",
                    "parameters": [
                        {
                            "name": WEBHOOK_SIGNATURE_HEADER,
                            "in": "header",
                            "required": True,
                            "schema": {"type": "string"},
                            "description": "HMAC-SHA256 signature formatted as sha256=<hex>.",
                        }
                    ],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {"schema": {"$ref": "#/components/schemas/DomainEventEnvelope"}}
                        },
                    },
                    "responses": {
                        "200": {
                            "description": "Webhook acknowledged",
                            "content": {
                                "application/json": {"schema": {"$ref": "#/components/schemas/WebhookDeliveryReceipt"}}
                            },
                        }
                    },
                }
            }
        },
        "components": {
            "securitySchemes": {
                "BearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                }
            },
            "headers": {
                WEBHOOK_SIGNATURE_HEADER: {
                    "description": "HMAC-SHA256 webhook signature header (sha256=<hex>).",
                    "required": True,
                    "schema": {"type": "string", "pattern": "^sha256=[0-9a-f]{64}$"},
                },
                "X-Correlation-ID": {
                    "description": "Correlation identifier echoed on responses.",
                    "required": False,
                    "schema": {"type": "string"},
                },
                "X-Idempotent-Replay": {
                    "description": "Indicates whether the response was served from an idempotent replay.",
                    "required": False,
                    "schema": {"type": "string", "enum": ["true", "false"]},
                },
            },
            "schemas": schemas,
        },
    }
