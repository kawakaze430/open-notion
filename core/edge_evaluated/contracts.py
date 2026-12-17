from __future__ import annotations

import re
from typing import Any, Final

from .edge_evaluated_feature_flags_schema import (
    BASE_ROUTE_PATH,
    DOMAIN_EVENT_TYPE,
    ENTITY_TABLE_NAME,
    FEATURE_ID,
    FEATURE_NAME,
    FREEZE_WINDOW,
    OWNER_CODE,
    OWNERSHIP_ROLE,
    EdgeFlagQueryRequest,
    EdgeFlagQueryResponse,
    FeatureFlagDefinition,
    HealthStatusResponse,
    QueryExecutionPlan,
    RankedFlagEvaluation,
    SSEEventEnvelope,
    StateRecord,
)

_SEMVER_RE: Final[re.Pattern[str]] = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")

FROZEN_CONTRACTS: Final[dict[str, dict[str, Any]]] = {
    "contracts.telemetry.otel.v1": {
        "contract_id": "contracts.telemetry.otel.v1",
        "version": "1.0.0",
        "owner": OWNER_CODE,
        "ownership_role": OWNERSHIP_ROLE,
        "freeze_window": FREEZE_WINDOW,
        "feature_id": FEATURE_ID,
        "buffer_capacity": 1000,
        "required_fields": [
            "trace_id",
            "span_id",
            "name",
            "start_time_ns",
            "end_time_ns",
            "duration_ms",
            "status",
            "attributes",
        ],
    },
    "contracts.flags.eval.v1": {
        "contract_id": "contracts.flags.eval.v1",
        "version": "1.0.0",
        "owner": OWNER_CODE,
        "ownership_role": OWNERSHIP_ROLE,
        "freeze_window": FREEZE_WINDOW,
        "feature_id": FEATURE_ID,
        "event_type": DOMAIN_EVENT_TYPE,
        "route_path": BASE_ROUTE_PATH,
        "entity_table": ENTITY_TABLE_NAME,
        "required_headers": ["Authorization", "Idempotency-Key"],
        "sla_p95_complex_query_ms": 120.0,
        "sla_fallback_max_ms": 500.0,
    },
}


def export_json_schemas() -> dict[str, dict[str, Any]]:
    """Export Pydantic v2 JSON schemas for all public R07-F06 models."""
    return {
        "EdgeFlagQueryRequest": EdgeFlagQueryRequest.model_json_schema(),
        "EdgeFlagQueryResponse": EdgeFlagQueryResponse.model_json_schema(),
        "FeatureFlagDefinition": FeatureFlagDefinition.model_json_schema(),
        "QueryExecutionPlan": QueryExecutionPlan.model_json_schema(),
        "RankedFlagEvaluation": RankedFlagEvaluation.model_json_schema(),
        "StateRecord": StateRecord.model_json_schema(),
        "SSEEventEnvelope": SSEEventEnvelope.model_json_schema(),
        "HealthStatusResponse": HealthStatusResponse.model_json_schema(),
    }


def generate_openapi_schema() -> dict[str, Any]:
    """Generate an OpenAPI 3.1.0 specification for R07-F06 endpoints."""
    schemas = export_json_schemas()
    return {
        "openapi": "3.1.0",
        "info": {
            "title": f"{FEATURE_ID}: {FEATURE_NAME}",
            "version": "1.0.0",
            "x-owner": OWNER_CODE,
            "x-ownership-role": OWNERSHIP_ROLE,
            "x-freeze-window": FREEZE_WINDOW,
            "x-domain-event": DOMAIN_EVENT_TYPE,
        },
        "paths": {
            BASE_ROUTE_PATH: {
                "post": {
                    "operationId": "executeEdgeFlagQuery",
                    "summary": "Execute cost-planned, R22-prefiltered edge feature flag query",
                    "parameters": [
                        {
                            "name": "Idempotency-Key",
                            "in": "header",
                            "required": True,
                            "schema": {"type": "string", "minLength": 1},
                        }
                    ],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {"schema": {"$ref": "#/components/schemas/EdgeFlagQueryRequest"}}
                        },
                    },
                    "responses": {
                        "201": {
                            "description": "Query executed and persisted",
                            "content": {
                                "application/json": {"schema": {"$ref": "#/components/schemas/EdgeFlagQueryResponse"}},
                                "text/event-stream": {"schema": {"$ref": "#/components/schemas/SSEEventEnvelope"}},
                            },
                        },
                        "200": {
                            "description": "Idempotent replay or SSE stream",
                            "content": {
                                "application/json": {"schema": {"$ref": "#/components/schemas/EdgeFlagQueryResponse"}},
                                "text/event-stream": {"schema": {"$ref": "#/components/schemas/SSEEventEnvelope"}},
                            },
                        },
                        "401": {"description": "Unauthorized"},
                        "403": {"description": "Forbidden"},
                        "409": {"description": "OWN14_IDEMPOTENCY_CONFLICT"},
                        "422": {"description": "Validation or memory budget error"},
                        "503": {"description": "OWN14_PROVIDER_UNAVAILABLE"},
                    },
                },
                "get": {
                    "operationId": "listEdgeFlagQueryRecords",
                    "summary": "List tenant-scoped edge flag query records",
                    "responses": {
                        "200": {
                            "description": "List of records",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "array",
                                        "items": {"$ref": "#/components/schemas/EdgeFlagQueryResponse"},
                                    }
                                }
                            },
                        }
                    },
                },
            },
            f"{BASE_ROUTE_PATH}/healthz": {
                "get": {
                    "operationId": "edgeFlagHealthz",
                    "summary": "Check R07-F06 service, circuit breaker, and fallback store health",
                    "responses": {
                        "200": {
                            "description": "Health status",
                            "content": {
                                "application/json": {"schema": {"$ref": "#/components/schemas/HealthStatusResponse"}}
                            },
                        }
                    },
                }
            },
            f"{BASE_ROUTE_PATH}/{{pk}}": {
                "get": {
                    "operationId": "getEdgeFlagQueryRecord",
                    "summary": "Retrieve a single tenant-scoped edge flag query record",
                    "parameters": [
                        {
                            "name": "pk",
                            "in": "path",
                            "required": True,
                            "schema": {"type": "string"},
                        }
                    ],
                    "responses": {
                        "200": {
                            "description": "Record found",
                            "content": {
                                "application/json": {"schema": {"$ref": "#/components/schemas/EdgeFlagQueryResponse"}}
                            },
                        },
                        "404": {"description": "Record not found"},
                    },
                }
            },
        },
        "components": {"schemas": schemas},
    }


def _parse_semver(version: str) -> tuple[int, int, int]:
    match = _SEMVER_RE.match(version.strip())
    if not match:
        raise ValueError(f"Invalid semantic version: '{version}'")
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def validate_semver_compatibility(
    baseline_version: str,
    candidate_version: str,
) -> bool:
    """Return True if candidate_version is SemVer-compatible with baseline_version."""
    base_major, base_minor, base_patch = _parse_semver(baseline_version)
    cand_major, cand_minor, cand_patch = _parse_semver(candidate_version)
    if cand_major != base_major:
        return False
    return (cand_minor, cand_patch) >= (base_minor, base_patch)
