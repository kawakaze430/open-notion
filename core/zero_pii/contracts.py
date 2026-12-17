from __future__ import annotations

import re
from typing import Any

from core.zero_pii.zero_pii_edge_ingress_scrubbing_schema import (
    BASE_ROUTE_PATH,
    CONTRACT_FLAGS,
    CONTRACT_FREEZE_WINDOW,
    CONTRACT_TELEMETRY,
    DOMAIN_EVENT_TYPE,
    ENTITY_TABLE_NAME,
    FEATURE_ID,
    FEATURE_NAME,
    OWNERSHIP_DOMAIN,
    OWNERSHIP_ROLE,
    CloudEventEnvelope,
    HealthStatusResponse,
    IntegrityVerificationResponse,
    ScrubIngressRequest,
    ScrubRecordResponse,
)

_SEMVER_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")

FROZEN_CONTRACTS: dict[str, Any] = {
    "feature_id": FEATURE_ID,
    "feature_name": FEATURE_NAME,
    "ownership_domain": OWNERSHIP_DOMAIN,
    "ownership_role": OWNERSHIP_ROLE,
    "freeze_window": CONTRACT_FREEZE_WINDOW,
    "base_route_path": BASE_ROUTE_PATH,
    "domain_event_type": DOMAIN_EVENT_TYPE,
    "entity_table_name": ENTITY_TABLE_NAME,
    "contracts": {
        CONTRACT_TELEMETRY: {
            "version": "1.0.0",
            "status": "FROZEN",
            "freeze_window": CONTRACT_FREEZE_WINDOW,
            "owner": OWNERSHIP_DOMAIN,
        },
        CONTRACT_FLAGS: {
            "version": "1.0.0",
            "status": "FROZEN",
            "freeze_window": CONTRACT_FREEZE_WINDOW,
            "owner": OWNERSHIP_DOMAIN,
        },
        DOMAIN_EVENT_TYPE: {
            "version": "1.0.0",
            "status": "FROZEN",
            "freeze_window": CONTRACT_FREEZE_WINDOW,
            "owner": OWNERSHIP_DOMAIN,
            "specversion": "1.0",
        },
    },
}


def export_json_schemas() -> dict[str, dict[str, Any]]:
    """Export JSON Schemas for all public Pydantic v2 models."""
    return {
        "ScrubIngressRequest": ScrubIngressRequest.model_json_schema(),
        "ScrubRecordResponse": ScrubRecordResponse.model_json_schema(),
        "CloudEventEnvelope": CloudEventEnvelope.model_json_schema(),
        "IntegrityVerificationResponse": IntegrityVerificationResponse.model_json_schema(),
        "HealthStatusResponse": HealthStatusResponse.model_json_schema(),
    }


def generate_openapi_schema() -> dict[str, Any]:
    """Generate a deterministic OpenAPI 3.1.0 specification for R07-F07."""
    schemas = export_json_schemas()
    return {
        "openapi": "3.1.0",
        "info": {
            "title": f"{FEATURE_ID}: {FEATURE_NAME}",
            "version": "1.0.0",
            "x-ownership-domain": OWNERSHIP_DOMAIN,
            "x-ownership-role": OWNERSHIP_ROLE,
            "x-freeze-window": CONTRACT_FREEZE_WINDOW,
        },
        "paths": {
            BASE_ROUTE_PATH: {
                "post": {
                    "operationId": "scrubAndDispatchIngress",
                    "summary": "Scrub PII from ingress event and dispatch CloudEvent 1.0",
                    "parameters": [
                        {
                            "name": "Idempotency-Key",
                            "in": "header",
                            "required": True,
                            "schema": {"type": "string"},
                        },
                        {
                            "name": "Accept",
                            "in": "header",
                            "required": False,
                            "schema": {"type": "string"},
                        },
                    ],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/ScrubIngressRequest"},
                            }
                        },
                    },
                    "responses": {
                        "201": {
                            "description": "Created and scrubbed",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/ScrubRecordResponse"},
                                }
                            },
                        },
                        "200": {
                            "description": "Idempotent replay or SSE stream",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/ScrubRecordResponse"},
                                },
                                "text/event-stream": {"schema": {"type": "string"}},
                            },
                        },
                        "409": {"description": "OWN14_IDEMPOTENCY_CONFLICT"},
                        "422": {"description": "OWN14_VALIDATION_ERROR"},
                        "503": {"description": "OWN14_PROVIDER_UNAVAILABLE"},
                    },
                },
                "get": {
                    "operationId": "listScrubbedRecords",
                    "summary": "List tenant-isolated scrubbed ingress records",
                    "responses": {"200": {"description": "List of scrubbed records"}},
                },
            },
            f"{BASE_ROUTE_PATH}/healthz": {
                "get": {
                    "operationId": "zeroPiiHealthz",
                    "summary": "Health and circuit breaker status",
                    "responses": {
                        "200": {
                            "description": "Service health",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/HealthStatusResponse"},
                                }
                            },
                        }
                    },
                }
            },
            f"{BASE_ROUTE_PATH}/{{record_id}}": {
                "get": {
                    "operationId": "getScrubbedRecord",
                    "summary": "Retrieve a scrubbed record by ID",
                    "parameters": [
                        {
                            "name": "record_id",
                            "in": "path",
                            "required": True,
                            "schema": {"type": "string"},
                        }
                    ],
                    "responses": {
                        "200": {
                            "description": "Scrubbed record",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/ScrubRecordResponse"},
                                }
                            },
                        },
                        "404": {"description": "OWN14_RECORD_NOT_FOUND"},
                    },
                }
            },
        },
        "components": {"schemas": schemas},
    }


def _parse_semver(version: str) -> tuple[int, int, int]:
    match = _SEMVER_RE.match(version.strip())
    if not match:
        raise ValueError(f"Invalid SemVer string: '{version}'")
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def validate_semver_compatibility(current_version: str, candidate_version: str) -> bool:
    """Return True if candidate_version is backwards-compatible with current_version."""
    cur_major, cur_minor, cur_patch = _parse_semver(current_version)
    cand_major, cand_minor, cand_patch = _parse_semver(candidate_version)
    if cand_major != cur_major:
        return False
    return (cand_minor, cand_patch) >= (cur_minor, cur_patch)
