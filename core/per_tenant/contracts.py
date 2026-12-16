from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel

from core.per_tenant.per_tenant_ai_cost_margin_finops_schema import (
    BASE_ROUTE_PATH,
    BINARY_FRAME_MAGIC,
    BINARY_FRAME_VERSION,
    DOMAIN_EVENT_TYPE,
    FLAGS_CONTRACT_ID,
    OTEL_CONTRACT_ID,
    WS_BINARY_CONTRACT_ID,
    BinaryFrameEnvelope,
    BinaryFrameType,
    DomainEventEnvelope,
    FinOpsCompactedSnapshot,
    FinOpsDeltaEntry,
    FinOpsSyncRequest,
    FinOpsSyncResponse,
    FlagEvalResultV1,
    OTelTelemetrySpanV1,
    ReconnectCatchupRequest,
    ReconnectCatchupResponse,
    SSEProgressEvent,
    StateTransitionRequest,
    StructuredErrorEnvelope,
)

_SEMVER_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")

OWN14_OWNER = "OWN-14"
FREEZE_QUARTER = "Q1-27"


@dataclass(frozen=True)
class ContractDescriptor:
    """Descriptor for an OWN-14 SemVer-governed contract frozen for Q1-27."""

    contract_id: str
    version: str
    owner: str
    freeze_quarter: str
    schema_model: type[BaseModel]
    description: str
    transport: str = "json"
    backward_compatible_since: str = "1.0.0"

    def to_metadata(self) -> dict[str, Any]:
        """Return a JSON-serializable metadata view suitable for OpenAPI extensions."""
        return {
            "contract_id": self.contract_id,
            "version": self.version,
            "owner": self.owner,
            "freeze_quarter": self.freeze_quarter,
            "schema_model": self.schema_model.__name__,
            "description": self.description,
            "transport": self.transport,
            "backward_compatible_since": self.backward_compatible_since,
        }


OWN14_CONTRACTS: dict[str, ContractDescriptor] = {
    OTEL_CONTRACT_ID: ContractDescriptor(
        contract_id=OTEL_CONTRACT_ID,
        version="1.0.0",
        owner=OWN14_OWNER,
        freeze_quarter=FREEZE_QUARTER,
        schema_model=OTelTelemetrySpanV1,
        description="OpenTelemetry span envelope for R07-F03 per-tenant AI cost and margin telemetry.",
        transport="json",
    ),
    FLAGS_CONTRACT_ID: ContractDescriptor(
        contract_id=FLAGS_CONTRACT_ID,
        version="1.0.0",
        owner=OWN14_OWNER,
        freeze_quarter=FREEZE_QUARTER,
        schema_model=FlagEvalResultV1,
        description="Feature flag evaluation result contract for R07-F03 FinOps gating and rollout.",
        transport="json",
    ),
    DOMAIN_EVENT_TYPE: ContractDescriptor(
        contract_id=DOMAIN_EVENT_TYPE,
        version="1.0.0",
        owner=OWN14_OWNER,
        freeze_quarter=FREEZE_QUARTER,
        schema_model=DomainEventEnvelope,
        description="CloudEvents-compatible domain event envelope for per-tenant AI cost & margin FinOps.",
        transport="cloudevents",
    ),
    WS_BINARY_CONTRACT_ID: ContractDescriptor(
        contract_id=WS_BINARY_CONTRACT_ID,
        version="1.0.0",
        owner=OWN14_OWNER,
        freeze_quarter=FREEZE_QUARTER,
        schema_model=BinaryFrameEnvelope,
        description="Binary WebSocket framing envelope with 12-byte big-endian header and CRC32 trailer.",
        transport="ws-binary",
    ),
}


BINARY_WS_PROTOCOL_SPEC: dict[str, Any] = {
    "contract_id": WS_BINARY_CONTRACT_ID,
    "version": "1.0.0",
    "owner": OWN14_OWNER,
    "freeze_quarter": FREEZE_QUARTER,
    "struct_format": "!4sBBHI",
    "endianness": "big-endian",
    "header_size_bytes": 12,
    "trailer_size_bytes": 4,
    "magic": BINARY_FRAME_MAGIC.decode("ascii"),
    "magic_hex": BINARY_FRAME_MAGIC.hex(),
    "protocol_version": BINARY_FRAME_VERSION,
    "header_fields": [
        {
            "name": "magic",
            "offset": 0,
            "size_bytes": 4,
            "struct_format": "4s",
            "value": BINARY_FRAME_MAGIC.decode("ascii"),
            "description": "4-byte ASCII magic signature identifying R07-F03 binary frames.",
        },
        {
            "name": "version",
            "offset": 4,
            "size_bytes": 1,
            "struct_format": "B",
            "value": BINARY_FRAME_VERSION,
            "description": "Unsigned 8-bit wire protocol version.",
        },
        {
            "name": "frame_type",
            "offset": 5,
            "size_bytes": 1,
            "struct_format": "B",
            "enum_range": [1, 6],
            "description": "Unsigned 8-bit BinaryFrameType discriminator (values 1..6).",
        },
        {
            "name": "flags",
            "offset": 6,
            "size_bytes": 2,
            "struct_format": "H",
            "description": "Unsigned 16-bit bitfield flags (0 for canonical UTF-8 JSON body).",
        },
        {
            "name": "payload_length",
            "offset": 8,
            "size_bytes": 4,
            "struct_format": "I",
            "description": "Unsigned 32-bit byte length of the canonical UTF-8 JSON payload.",
        },
    ],
    "frame_types": {member.name: int(member.value) for member in BinaryFrameType},
    "body": {
        "encoding": "utf-8",
        "format": "canonical-json",
        "sort_keys": True,
        "separators": [",", ":"],
        "schema_model": BinaryFrameEnvelope.__name__,
    },
    "trailer": {
        "name": "crc32",
        "size_bytes": 4,
        "struct_format": "!I",
        "algorithm": "zlib.crc32",
        "coverage": "header+payload",
        "mask": "0xFFFFFFFF",
    },
}


def parse_semver(version: str) -> tuple[int, int, int]:
    """Parse a strict SemVer string ('MAJOR.MINOR.PATCH') into a 3-tuple of ints."""
    if not isinstance(version, str):
        raise ValueError(f"SemVer version must be a string, got {type(version).__name__}.")
    match = _SEMVER_RE.fullmatch(version)
    if match is None:
        raise ValueError(f"Invalid strict SemVer string: {version!r}")
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def is_backward_compatible(provider_version: str, consumer_version: str) -> bool:
    """Return True if provider_version is backward-compatible with consumer_version under SemVer 2.0.0."""
    p_major, p_minor, p_patch = parse_semver(provider_version)
    c_major, c_minor, c_patch = parse_semver(consumer_version)
    if p_major != c_major:
        return False
    if p_major == 0:
        return p_minor == c_minor and p_patch >= c_patch
    return (p_minor, p_patch) >= (c_minor, c_patch)


def validate_contract_payload(contract_id: str, payload: Mapping[str, Any]) -> Any:
    """Validate a mapping payload against the frozen OWN-14 Pydantic schema for contract_id."""
    if contract_id not in OWN14_CONTRACTS:
        raise KeyError(f"Unknown OWN-14 contract_id: {contract_id!r}")
    if not isinstance(payload, Mapping):
        raise TypeError(f"Contract payload must be a Mapping, got {type(payload).__name__}.")
    descriptor = OWN14_CONTRACTS[contract_id]
    return descriptor.schema_model.model_validate(dict(payload))


def _collect_component_schemas(models: list[type[BaseModel]]) -> dict[str, Any]:
    """Generate OpenAPI 3.1.0 component schemas from Pydantic v2 models, hoisting nested $defs."""
    schemas: dict[str, Any] = {}
    for model in models:
        raw_schema = model.model_json_schema(ref_template="#/components/schemas/{model}")
        defs = raw_schema.pop("$defs", None)
        if isinstance(defs, dict):
            for def_name, def_schema in defs.items():
                schemas.setdefault(def_name, def_schema)
        schemas[model.__name__] = raw_schema
    return schemas


def _error_response(description: str) -> dict[str, Any]:
    return {
        "description": description,
        "content": {
            "application/json": {
                "schema": {"$ref": "#/components/schemas/StructuredErrorEnvelope"},
            }
        },
    }


def build_openapi_spec() -> dict[str, Any]:
    """Build the OpenAPI 3.1.0 specification for R07-F03 Per-Tenant AI Cost & Margin FinOps."""
    component_models: list[type[BaseModel]] = [
        FinOpsSyncRequest,
        FinOpsSyncResponse,
        FinOpsCompactedSnapshot,
        FinOpsDeltaEntry,
        ReconnectCatchupRequest,
        ReconnectCatchupResponse,
        StateTransitionRequest,
        StructuredErrorEnvelope,
        SSEProgressEvent,
        OTelTelemetrySpanV1,
        FlagEvalResultV1,
        DomainEventEnvelope,
        BinaryFrameEnvelope,
    ]
    schemas = _collect_component_schemas(component_models)
    schemas["FinOpsRecordListResponse"] = {
        "type": "object",
        "properties": {
            "items": {
                "type": "array",
                "items": {"$ref": "#/components/schemas/FinOpsSyncResponse"},
            },
            "count": {
                "type": "integer",
                "minimum": 0,
            },
        },
        "required": ["items", "count"],
    }
    schemas["HealthzResponse"] = {
        "type": "object",
        "properties": {
            "status": {"type": "string"},
            "service": {"type": "string"},
        },
        "required": ["status"],
    }

    tenant_header_param: dict[str, Any] = {
        "name": "X-Tenant-Id",
        "in": "header",
        "required": False,
        "schema": {"type": "string"},
        "description": "Explicit tenant identifier matching the authenticated principal.",
    }
    correlation_header_param: dict[str, Any] = {
        "name": "X-Correlation-Id",
        "in": "header",
        "required": False,
        "schema": {"type": "string"},
        "description": "Distributed trace / correlation identifier propagated across logs and errors.",
    }
    record_id_param: dict[str, Any] = {
        "name": "record_id",
        "in": "path",
        "required": True,
        "schema": {"type": "string"},
        "description": "Unique identifier of the FinOps sync record.",
    }

    paths: dict[str, Any] = {
        BASE_ROUTE_PATH: {
            "post": {
                "operationId": "submitFinOpsSync",
                "summary": "Submit or stream a per-tenant AI cost & margin FinOps sync calculation",
                "parameters": [
                    {
                        "name": "Idempotency-Key",
                        "in": "header",
                        "required": False,
                        "schema": {"type": "string"},
                        "description": "Client-supplied idempotency key for safe retries.",
                    },
                    tenant_header_param,
                    correlation_header_param,
                    {
                        "name": "Accept",
                        "in": "header",
                        "required": False,
                        "schema": {
                            "type": "string",
                            "enum": ["application/json", "text/event-stream"],
                            "default": "application/json",
                        },
                        "description": "Negotiate JSON response or Server-Sent Events progress stream.",
                    },
                ],
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {"$ref": "#/components/schemas/FinOpsSyncRequest"},
                        }
                    },
                },
                "responses": {
                    "201": {
                        "description": "FinOps sync record created.",
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/FinOpsSyncResponse"},
                            },
                            "text/event-stream": {
                                "schema": {
                                    "type": "string",
                                    "description": "SSE stream emitting SSEProgressEvent frames.",
                                }
                            },
                        },
                    },
                    "200": {
                        "description": "Idempotent replay of existing record or SSE progress stream.",
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/FinOpsSyncResponse"},
                            },
                            "text/event-stream": {
                                "schema": {
                                    "type": "string",
                                    "description": "SSE stream emitting SSEProgressEvent frames.",
                                }
                            },
                        },
                    },
                    "401": _error_response("Authentication required or invalid bearer token."),
                    "403": _error_response("Tenant mismatch or insufficient RBAC permission."),
                    "409": _error_response("Idempotency key conflict with a different request payload."),
                    "413": _error_response("Request payload exceeds maximum allowed size."),
                    "422": _error_response("Request payload failed schema validation."),
                    "503": _error_response("Service temporarily unavailable or backpressure limit reached."),
                },
            },
            "get": {
                "operationId": "listFinOpsRecords",
                "summary": "List per-tenant FinOps sync records with pagination",
                "parameters": [
                    {
                        "name": "limit",
                        "in": "query",
                        "required": False,
                        "schema": {"type": "integer", "minimum": 1, "maximum": 500, "default": 50},
                        "description": "Maximum number of records to return.",
                    },
                    {
                        "name": "offset",
                        "in": "query",
                        "required": False,
                        "schema": {"type": "integer", "minimum": 0, "default": 0},
                        "description": "Zero-based pagination offset.",
                    },
                    tenant_header_param,
                    correlation_header_param,
                ],
                "responses": {
                    "200": {
                        "description": "Paginated list of FinOps records.",
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/FinOpsRecordListResponse"},
                            }
                        },
                    },
                    "401": _error_response("Authentication required or invalid bearer token."),
                    "403": _error_response("Tenant mismatch or insufficient RBAC permission."),
                },
            },
        },
        f"{BASE_ROUTE_PATH}/snapshot": {
            "get": {
                "operationId": "getFinOpsSnapshot",
                "summary": "Retrieve compacted per-tenant FinOps state snapshot",
                "parameters": [tenant_header_param, correlation_header_param],
                "responses": {
                    "200": {
                        "description": "Compacted FinOps snapshot for the authenticated tenant.",
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/FinOpsCompactedSnapshot"},
                            }
                        },
                    },
                    "401": _error_response("Authentication required or invalid bearer token."),
                    "403": _error_response("Tenant mismatch or insufficient RBAC permission."),
                },
            }
        },
        f"{BASE_ROUTE_PATH}/catchup": {
            "post": {
                "operationId": "reconnectCatchup",
                "summary": "Replay missed FinOps deltas or full snapshot after reconnect",
                "parameters": [tenant_header_param, correlation_header_param],
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {"$ref": "#/components/schemas/ReconnectCatchupRequest"},
                        }
                    },
                },
                "responses": {
                    "200": {
                        "description": "Reconnect catch-up delta list or compacted snapshot.",
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/ReconnectCatchupResponse"},
                            }
                        },
                    },
                    "401": _error_response("Authentication required or invalid bearer token."),
                    "403": _error_response("Tenant mismatch or insufficient RBAC permission."),
                    "422": _error_response("Catch-up request payload failed schema validation."),
                },
            }
        },
        f"{BASE_ROUTE_PATH}/healthz": {
            "get": {
                "operationId": "getFinOpsHealthz",
                "summary": "Liveness and readiness health check for Per-Tenant FinOps",
                "security": [],
                "responses": {
                    "200": {
                        "description": "Service is healthy.",
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/HealthzResponse"},
                            }
                        },
                    }
                },
            }
        },
        f"{BASE_ROUTE_PATH}/{{record_id}}": {
            "get": {
                "operationId": "getFinOpsRecord",
                "summary": "Retrieve a single FinOps sync record by ID",
                "parameters": [record_id_param, tenant_header_param, correlation_header_param],
                "responses": {
                    "200": {
                        "description": "FinOps sync record details.",
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/FinOpsSyncResponse"},
                            }
                        },
                    },
                    "401": _error_response("Authentication required or invalid bearer token."),
                    "403": _error_response("Tenant mismatch or insufficient RBAC permission."),
                    "404": _error_response("FinOps record not found."),
                },
            }
        },
        f"{BASE_ROUTE_PATH}/{{record_id}}/transition": {
            "post": {
                "operationId": "transitionFinOpsRecord",
                "summary": "Transition a FinOps sync record to a new lifecycle state",
                "parameters": [record_id_param, tenant_header_param, correlation_header_param],
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {"$ref": "#/components/schemas/StateTransitionRequest"},
                        }
                    },
                },
                "responses": {
                    "200": {
                        "description": "Updated FinOps sync record after state transition.",
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/FinOpsSyncResponse"},
                            }
                        },
                    },
                    "401": _error_response("Authentication required or invalid bearer token."),
                    "403": _error_response("Tenant mismatch or insufficient RBAC permission."),
                    "404": _error_response("FinOps record not found."),
                    "409": _error_response("Invalid state transition conflict."),
                    "422": _error_response("Transition payload failed schema validation."),
                },
            }
        },
        f"{BASE_ROUTE_PATH}/{{record_id}}/stream": {
            "get": {
                "operationId": "streamFinOpsRecordEvents",
                "summary": "Stream Server-Sent Events progress updates for a FinOps record",
                "parameters": [record_id_param, tenant_header_param, correlation_header_param],
                "responses": {
                    "200": {
                        "description": "SSE stream of SSEProgressEvent payloads for the record.",
                        "content": {
                            "text/event-stream": {
                                "schema": {
                                    "type": "string",
                                    "description": "SSE stream emitting SSEProgressEvent frames.",
                                }
                            }
                        },
                    },
                    "401": _error_response("Authentication required or invalid bearer token."),
                    "403": _error_response("Tenant mismatch or insufficient RBAC permission."),
                    "404": _error_response("FinOps record not found."),
                },
            }
        },
    }

    return {
        "openapi": "3.1.0",
        "info": {
            "title": "Per-Tenant AI Cost & Margin FinOps API",
            "version": "1.0.0",
            "description": (
                "R07-F03 Per-Tenant AI Cost & Margin FinOps REST, SSE, and Binary WebSocket API "
                "governed by OWN-14 Q1-27 frozen contracts."
            ),
        },
        "paths": paths,
        "components": {
            "securitySchemes": {
                "BearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                    "bearerFormat": "JWT",
                },
                "TenantHeader": {
                    "type": "apiKey",
                    "in": "header",
                    "name": "X-Tenant-Id",
                },
            },
            "schemas": schemas,
        },
        "security": [{"BearerAuth": [], "TenantHeader": []}],
        "x-own14-contracts": {cid: desc.to_metadata() for cid, desc in OWN14_CONTRACTS.items()},
        "x-ws-binary-protocol": BINARY_WS_PROTOCOL_SPEC,
    }


__all__ = [
    "BINARY_WS_PROTOCOL_SPEC",
    "FREEZE_QUARTER",
    "OWN14_CONTRACTS",
    "OWN14_OWNER",
    "ContractDescriptor",
    "build_openapi_spec",
    "is_backward_compatible",
    "parse_semver",
    "validate_contract_payload",
]
