"""OWN-14 SemVer contract registry, payload validation, and OpenAPI 3.1.0 builder."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any

from pydantic import BaseModel

from core.streaming.streaming_llm_quality_evaluators_adapter import (
    CONNECT_TIMEOUT_MS,
    MEDIA_PDF_TIMEOUT_MS,
    SYNC_TIMEOUT_MS,
)
from core.streaming.streaming_llm_quality_evaluators_schema import (
    BASE_ROUTE_PATH,
    DOMAIN_EVENT_TYPE,
    FLAGS_CONTRACT_ID,
    GRPC_CONTRACT_ID,
    OTEL_CONTRACT_ID,
    DomainEventEnvelope,
    EvaluationSample,
    FlagEvalRequestV1,
    FlagEvalResultV1,
    OTelTelemetrySpanV1,
    SSEProgressEvent,
    StateTransitionRequest,
    StreamEvalChunkRequest,
    StreamEvalChunkResponse,
    StreamingEvalRequest,
    StreamingEvalResponse,
    StructuredErrorEnvelope,
)

CONTRACT_OWNER = "OWN-14"
CONTRACT_FREEZE_WINDOW = "Q1-27"
PROTO_RELATIVE_PATH = "core/streaming/streaming_llm_quality_evaluators.proto"
PROTO_FILE_PATH = Path(__file__).resolve().parent / "streaming_llm_quality_evaluators.proto"

_STRICT_SEMVER_RE = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")


@dataclass(frozen=True, slots=True)
class ContractDescriptor:
    """Immutable metadata descriptor for an OWN-14 governed contract."""

    contract_id: str
    version: str
    schema_model: type[BaseModel]
    transport: str
    description: str
    owner: str = CONTRACT_OWNER
    freeze_window: str = CONTRACT_FREEZE_WINDOW
    frozen: bool = True


_REGISTRY: dict[str, ContractDescriptor] = {
    OTEL_CONTRACT_ID: ContractDescriptor(
        contract_id=OTEL_CONTRACT_ID,
        version="1.0.0",
        schema_model=OTelTelemetrySpanV1,
        transport="otel",
        description="OpenTelemetry span contract for streaming LLM quality evaluation traces.",
    ),
    FLAGS_CONTRACT_ID: ContractDescriptor(
        contract_id=FLAGS_CONTRACT_ID,
        version="1.0.0",
        schema_model=FlagEvalResultV1,
        transport="http",
        description="Feature flag evaluation result contract governing rollout and kill-switch decisions.",
    ),
    DOMAIN_EVENT_TYPE: ContractDescriptor(
        contract_id=DOMAIN_EVENT_TYPE,
        version="1.0.0",
        schema_model=DomainEventEnvelope,
        transport="cloudevents",
        description="CloudEvents domain event envelope emitted for streaming evaluator lifecycle milestones.",
    ),
    GRPC_CONTRACT_ID: ContractDescriptor(
        contract_id=GRPC_CONTRACT_ID,
        version="1.0.0",
        schema_model=StreamEvalChunkResponse,
        transport="grpc",
        description="Bidirectional gRPC EvaluateStream response chunk contract.",
    ),
}

OWN14_CONTRACTS: Mapping[str, ContractDescriptor] = MappingProxyType(_REGISTRY)


def parse_semver(version: str) -> tuple[int, int, int]:
    """Parse a strict SemVer MAJOR.MINOR.PATCH string.

    Rejects empty strings, leading zeros on numeric components, prerelease or
    build metadata suffixes, non-3-part strings, and surrounding whitespace.
    """
    if not isinstance(version, str):
        raise ValueError(f"SemVer must be a string, got {type(version).__name__}")
    match = _STRICT_SEMVER_RE.fullmatch(version)
    if match is None:
        raise ValueError(f"Invalid strict SemVer string: {version!r}")
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def is_backward_compatible(provider_version: str, consumer_version: str) -> bool:
    """Return True when provider_version is backward-compatible with consumer_version.

    Both versions must be valid strict SemVer strings, share the same major
    version, and satisfy provider >= consumer.
    """
    provider = parse_semver(provider_version)
    consumer = parse_semver(consumer_version)
    return provider[0] == consumer[0] and provider >= consumer


def validate_contract_payload(contract_id: str, payload: Mapping[str, Any]) -> Any:
    """Validate a payload dictionary against the registered OWN-14 Pydantic model."""
    descriptor = OWN14_CONTRACTS.get(contract_id)
    if descriptor is None:
        raise ValueError(f"Unknown OWN-14 contract: {contract_id!r}")
    if not isinstance(payload, Mapping):
        raise ValueError(f"Contract payload must be a mapping, got {type(payload).__name__}")
    return descriptor.schema_model.model_validate(dict(payload))


def _collect_component_schemas(models: tuple[type[BaseModel], ...]) -> dict[str, dict[str, Any]]:
    """Build OpenAPI component schemas and hoist nested Pydantic $defs."""
    schemas: dict[str, dict[str, Any]] = {}
    for model in models:
        raw_schema = model.model_json_schema(ref_template="#/components/schemas/{model}")
        defs = raw_schema.pop("$defs", None)
        if isinstance(defs, dict):
            for def_name, def_schema in defs.items():
                if def_name not in schemas:
                    schemas[def_name] = def_schema
        schemas[model.__name__] = raw_schema
    return schemas


def _provider_unavailable_response() -> dict[str, Any]:
    """Reusable OpenAPI 503 response definition for OWN14_PROVIDER_UNAVAILABLE."""
    return {
        "description": "Downstream OWN-14 provider unavailable (OWN14_PROVIDER_UNAVAILABLE).",
        "content": {
            "application/json": {
                "schema": {"$ref": "#/components/schemas/StructuredErrorEnvelope"},
                "example": {
                    "code": "OWN14_PROVIDER_UNAVAILABLE",
                    "message": "Streaming LLM quality evaluator provider is temporarily unavailable.",
                    "retryable": True,
                    "degraded_fallback_used": False,
                    "correlation_id": "corr-00000000-0000-0000-0000-000000000000",
                    "details": {},
                },
            }
        },
    }


def _standard_error_responses() -> dict[str, dict[str, Any]]:
    """Standard structured error responses shared across endpoints."""
    err_ref = {"$ref": "#/components/schemas/StructuredErrorEnvelope"}
    return {
        "400": {
            "description": "Invalid request payload or state transition.",
            "content": {"application/json": {"schema": err_ref}},
        },
        "401": {
            "description": "Missing or invalid authentication credentials.",
            "content": {"application/json": {"schema": err_ref}},
        },
        "403": {
            "description": "Caller lacks required RBAC permission.",
            "content": {"application/json": {"schema": err_ref}},
        },
        "422": {
            "description": "Request validation failed.",
            "content": {"application/json": {"schema": err_ref}},
        },
        "503": _provider_unavailable_response(),
    }


def build_openapi_spec() -> dict[str, Any]:
    """Build the OpenAPI 3.1.0 specification for Streaming LLM Quality Evaluators."""
    component_schemas = _collect_component_schemas(
        (
            EvaluationSample,
            StreamingEvalRequest,
            StreamingEvalResponse,
            StateTransitionRequest,
            SSEProgressEvent,
            StructuredErrorEnvelope,
            OTelTelemetrySpanV1,
            FlagEvalRequestV1,
            FlagEvalResultV1,
            DomainEventEnvelope,
            StreamEvalChunkRequest,
            StreamEvalChunkResponse,
        )
    )

    component_schemas["EvaluationRecordListResponse"] = {
        "type": "object",
        "required": ["items", "count"],
        "properties": {
            "items": {
                "type": "array",
                "items": {"$ref": "#/components/schemas/StreamingEvalResponse"},
            },
            "count": {"type": "integer", "minimum": 0},
        },
        "additionalProperties": False,
    }

    component_schemas["HealthzResponse"] = {
        "type": "object",
        "required": ["status", "mode", "primary_configured", "fallback_healthy"],
        "properties": {
            "status": {"type": "string", "examples": ["ok", "degraded", "unhealthy"]},
            "mode": {
                "type": "string",
                "examples": ["primary", "sqlite_standalone", "degraded_fallback", "unavailable"],
            },
            "primary_configured": {"type": "boolean"},
            "primary_healthy": {"type": ["boolean", "null"]},
            "fallback_healthy": {"type": "boolean"},
            "circuit_breaker": {"type": "object", "additionalProperties": True},
            "last_switchover_ms": {"type": ["number", "null"]},
            "timeouts_ms": {
                "type": "object",
                "properties": {
                    "connect": {"type": "integer", "default": CONNECT_TIMEOUT_MS},
                    "sync": {"type": "integer", "default": SYNC_TIMEOUT_MS},
                    "media_pdf": {"type": "integer", "default": MEDIA_PDF_TIMEOUT_MS},
                },
                "additionalProperties": True,
            },
        },
        "additionalProperties": True,
    }

    common_errors = _standard_error_responses()
    err_ref = {"$ref": "#/components/schemas/StructuredErrorEnvelope"}
    not_found_error: dict[str, Any] = {
        "description": "Evaluation record not found.",
        "content": {"application/json": {"schema": err_ref}},
    }
    conflict_error: dict[str, Any] = {
        "description": "Idempotency conflict, checksum mismatch, or invalid lifecycle transition.",
        "content": {"application/json": {"schema": err_ref}},
    }
    payload_too_large_error: dict[str, Any] = {
        "description": "Request payload exceeds MAX_PAYLOAD_BYTES.",
        "content": {"application/json": {"schema": err_ref}},
    }

    record_id_param: dict[str, Any] = {
        "name": "record_id",
        "in": "path",
        "required": True,
        "schema": {"type": "string"},
        "description": "Unique identifier of the streaming evaluation record.",
    }

    idempotency_header_param: dict[str, Any] = {
        "name": "Idempotency-Key",
        "in": "header",
        "required": True,
        "schema": {"type": "string"},
        "description": "Client-supplied idempotency key scoping deduplication per tenant.",
    }

    sse_content: dict[str, Any] = {
        "text/event-stream": {
            "schema": {
                "type": "string",
                "description": "Server-Sent Events stream of JSON-encoded SSEProgressEvent frames.",
            },
            "itemSchema": {"$ref": "#/components/schemas/SSEProgressEvent"},
        }
    }

    own14_extension: dict[str, dict[str, Any]] = {
        contract_id: {
            "version": desc.version,
            "owner": desc.owner,
            "freeze_window": desc.freeze_window,
            "frozen": desc.frozen,
            "transport": desc.transport,
            "schema": desc.schema_model.__name__,
            "description": desc.description,
        }
        for contract_id, desc in OWN14_CONTRACTS.items()
    }

    grpc_extension: dict[str, Any] = {
        "contract_id": GRPC_CONTRACT_ID,
        "version": OWN14_CONTRACTS[GRPC_CONTRACT_ID].version,
        "freeze_window": CONTRACT_FREEZE_WINDOW,
        "proto_path": PROTO_RELATIVE_PATH,
        "package": "strataiq.r07.streaming.v1",
        "service": "StreamingLLMQualityEvaluatorService",
        "rpc": "EvaluateStream",
        "request_message": "StreamEvalChunkRequest",
        "response_message": "StreamEvalChunkResponse",
        "streaming": "bidirectional",
    }

    return {
        "openapi": "3.1.0",
        "info": {
            "title": "R07-F02 Streaming LLM Quality Evaluators API",
            "version": "1.0.0",
            "description": (
                "REST, Server-Sent Events (SSE), and bidirectional gRPC contracts for real-time LLM quality evaluation."
            ),
        },
        "x-own14-contracts": own14_extension,
        "x-grpc-proto": grpc_extension,
        "paths": {
            BASE_ROUTE_PATH: {
                "post": {
                    "operationId": "evaluateStreamingBatch",
                    "summary": "Evaluate a batch of LLM samples via JSON or SSE stream.",
                    "parameters": [idempotency_header_param],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {"schema": {"$ref": "#/components/schemas/StreamingEvalRequest"}}
                        },
                    },
                    "responses": {
                        "201": {
                            "description": "New evaluation record created and completed.",
                            "content": {
                                "application/json": {"schema": {"$ref": "#/components/schemas/StreamingEvalResponse"}}
                            },
                        },
                        "200": {
                            "description": "Idempotent replay (JSON) or progressive evaluation stream (SSE).",
                            "content": {
                                "application/json": {"schema": {"$ref": "#/components/schemas/StreamingEvalResponse"}},
                                **sse_content,
                            },
                        },
                        "409": conflict_error,
                        "413": payload_too_large_error,
                        **common_errors,
                    },
                },
                "get": {
                    "operationId": "listEvaluationRecords",
                    "summary": "List persisted streaming evaluation records.",
                    "parameters": [
                        {
                            "name": "limit",
                            "in": "query",
                            "required": False,
                            "schema": {"type": "integer", "minimum": 1, "maximum": 500, "default": 50},
                        },
                        {
                            "name": "offset",
                            "in": "query",
                            "required": False,
                            "schema": {"type": "integer", "minimum": 0, "maximum": 100000, "default": 0},
                        },
                    ],
                    "responses": {
                        "200": {
                            "description": "List of tenant-scoped evaluation records and total count.",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/EvaluationRecordListResponse"}
                                }
                            },
                        },
                        **common_errors,
                    },
                },
            },
            f"{BASE_ROUTE_PATH}/{{record_id}}": {
                "get": {
                    "operationId": "getEvaluationRecord",
                    "summary": "Fetch a single streaming evaluation record by ID.",
                    "parameters": [record_id_param],
                    "responses": {
                        "200": {
                            "description": "Evaluation record found.",
                            "content": {
                                "application/json": {"schema": {"$ref": "#/components/schemas/StreamingEvalResponse"}}
                            },
                        },
                        "404": not_found_error,
                        **common_errors,
                    },
                }
            },
            f"{BASE_ROUTE_PATH}/{{record_id}}/transition": {
                "post": {
                    "operationId": "transitionEvaluationRecord",
                    "summary": "Transition the lifecycle state of an evaluation record.",
                    "parameters": [record_id_param],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {"schema": {"$ref": "#/components/schemas/StateTransitionRequest"}}
                        },
                    },
                    "responses": {
                        "200": {
                            "description": "Lifecycle transition applied.",
                            "content": {
                                "application/json": {"schema": {"$ref": "#/components/schemas/StreamingEvalResponse"}}
                            },
                        },
                        "404": not_found_error,
                        "409": conflict_error,
                        **common_errors,
                    },
                }
            },
            f"{BASE_ROUTE_PATH}/{{record_id}}/stream": {
                "get": {
                    "operationId": "streamEvaluationRecordEvents",
                    "summary": "Stream Server-Sent Events progress frames for an evaluation record.",
                    "parameters": [record_id_param],
                    "responses": {
                        "200": {
                            "description": "SSE stream of evaluation progress events.",
                            "content": sse_content,
                        },
                        "404": not_found_error,
                        **common_errors,
                    },
                }
            },
            f"{BASE_ROUTE_PATH}/healthz": {
                "get": {
                    "operationId": "healthzProbe",
                    "summary": "Health and readiness probe matching adapter.healthz_probe().",
                    "responses": {
                        "200": {
                            "description": "Service health probe payload from adapter.healthz_probe().",
                            "content": {
                                "application/json": {"schema": {"$ref": "#/components/schemas/HealthzResponse"}}
                            },
                        },
                        "503": _provider_unavailable_response(),
                    },
                }
            },
        },
        "components": {
            "schemas": component_schemas,
            "securitySchemes": {
                "BearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                    "bearerFormat": "JWT",
                }
            },
        },
    }


__all__ = [
    "CONTRACT_FREEZE_WINDOW",
    "CONTRACT_OWNER",
    "ContractDescriptor",
    "OWN14_CONTRACTS",
    "PROTO_FILE_PATH",
    "PROTO_RELATIVE_PATH",
    "build_openapi_spec",
    "is_backward_compatible",
    "parse_semver",
    "validate_contract_payload",
]
