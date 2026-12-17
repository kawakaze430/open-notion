from __future__ import annotations

import re
from typing import Any, Final

from core.ai.ai_session_replay_frustration_summary_schema import (
    BASE_ROUTE_PATH,
    DOMAIN_EVENT_TYPE,
    ENTITY_TABLE_NAME,
    FEATURE_ID,
    FLAGS_CONTRACT_ID,
    FROZEN_QUARTER,
    OTEL_BUFFER_MAXLEN,
    OTEL_CONTRACT_ID,
    OWNER_ID,
    OWNERSHIP_MODE,
    SCHEMA_VERSION,
    CheckVerificationRequest,
    CheckVerificationResponse,
    DomainEventEnvelope,
    FrustrationSummaryRecord,
    FrustrationSummaryRequest,
    HealthzResponse,
)

_SEMVER_RE: Final[re.Pattern[str]] = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")

FROZEN_CONTRACTS: Final[dict[str, dict[str, Any]]] = {
    OTEL_CONTRACT_ID: {
        "contract_id": OTEL_CONTRACT_ID,
        "owner": OWNER_ID,
        "frozen_quarter": FROZEN_QUARTER,
        "ownership_mode": OWNERSHIP_MODE,
        "version": SCHEMA_VERSION,
        "buffer_maxlen": OTEL_BUFFER_MAXLEN,
    },
    FLAGS_CONTRACT_ID: {
        "contract_id": FLAGS_CONTRACT_ID,
        "owner": OWNER_ID,
        "frozen_quarter": FROZEN_QUARTER,
        "ownership_mode": OWNERSHIP_MODE,
        "version": SCHEMA_VERSION,
        "default_flags": [
            "r07_f05_enable_ed25519_verification",
            "r07_f05_enable_lru_verification_cache",
            "r07_f05_enable_sqlite_wal_fallback",
            "r07_f05_enable_sse_streaming",
        ],
    },
    DOMAIN_EVENT_TYPE: {
        "contract_id": DOMAIN_EVENT_TYPE,
        "feature_id": FEATURE_ID,
        "owner": OWNER_ID,
        "frozen_quarter": FROZEN_QUARTER,
        "ownership_mode": OWNERSHIP_MODE,
        "version": SCHEMA_VERSION,
        "route": BASE_ROUTE_PATH,
        "entity_table": ENTITY_TABLE_NAME,
    },
}


def export_json_schemas() -> dict[str, dict[str, Any]]:
    return {
        "FrustrationSummaryRequest": FrustrationSummaryRequest.model_json_schema(),
        "FrustrationSummaryRecord": FrustrationSummaryRecord.model_json_schema(),
        "CheckVerificationRequest": CheckVerificationRequest.model_json_schema(),
        "CheckVerificationResponse": CheckVerificationResponse.model_json_schema(),
        "DomainEventEnvelope": DomainEventEnvelope.model_json_schema(),
        "HealthzResponse": HealthzResponse.model_json_schema(),
    }


def generate_openapi_schema() -> dict[str, Any]:
    schemas = export_json_schemas()
    return {
        "openapi": "3.1.0",
        "info": {
            "title": "AI Session Replay Frustration Summary API",
            "version": SCHEMA_VERSION,
            "x-feature-id": FEATURE_ID,
            "x-owner-id": OWNER_ID,
            "x-frozen-quarter": FROZEN_QUARTER,
            "x-ownership-mode": OWNERSHIP_MODE,
        },
        "paths": {
            BASE_ROUTE_PATH: {
                "post": {
                    "operationId": "createFrustrationSummary",
                    "summary": "Evaluate session replay frustration DAG and persist signed summary",
                    "parameters": [
                        {
                            "name": "Idempotency-Key",
                            "in": "header",
                            "required": True,
                            "schema": {"type": "string"},
                        },
                        {
                            "name": "X-Tenant-Id",
                            "in": "header",
                            "required": False,
                            "schema": {"type": "string"},
                        },
                    ],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {"schema": {"$ref": "#/components/schemas/FrustrationSummaryRequest"}}
                        },
                    },
                    "responses": {
                        "201": {
                            "description": "Created frustration summary record",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/FrustrationSummaryRecord"}
                                },
                                "text/event-stream": {"schema": {"$ref": "#/components/schemas/DomainEventEnvelope"}},
                            },
                        },
                        "200": {
                            "description": "Idempotent replay of existing summary record",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/FrustrationSummaryRecord"}
                                }
                            },
                        },
                        "401": {"description": "Unauthenticated"},
                        "403": {"description": "Cross-tenant IDOR or missing permission"},
                        "409": {"description": "OWN14_IDEMPOTENCY_CONFLICT"},
                        "422": {"description": "Validation or cyclic DAG error"},
                        "503": {"description": "OWN14_PROVIDER_UNAVAILABLE"},
                    },
                },
                "get": {
                    "operationId": "listFrustrationSummaries",
                    "summary": "List frustration summary records for the authenticated tenant",
                    "responses": {
                        "200": {
                            "description": "List of frustration summary records",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "array",
                                        "items": {"$ref": "#/components/schemas/FrustrationSummaryRecord"},
                                    }
                                }
                            },
                        },
                        "401": {"description": "Unauthenticated"},
                        "403": {"description": "Forbidden"},
                    },
                },
            },
            f"{BASE_ROUTE_PATH}/check": {
                "post": {
                    "operationId": "checkFrustrationSummaryIntegrity",
                    "summary": "Low-latency cached cryptographic & audit chain verification",
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {"schema": {"$ref": "#/components/schemas/CheckVerificationRequest"}}
                        },
                    },
                    "responses": {
                        "200": {
                            "description": "Verification status",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/CheckVerificationResponse"}
                                }
                            },
                        },
                        "404": {"description": "Record not found"},
                    },
                }
            },
            f"{BASE_ROUTE_PATH}/healthz": {
                "get": {
                    "operationId": "frustrationSummaryHealthz",
                    "summary": "Health and circuit breaker status",
                    "responses": {
                        "200": {
                            "description": "Service health status",
                            "content": {
                                "application/json": {"schema": {"$ref": "#/components/schemas/HealthzResponse"}}
                            },
                        }
                    },
                }
            },
            f"{BASE_ROUTE_PATH}/{{record_id}}": {
                "get": {
                    "operationId": "retrieveFrustrationSummary",
                    "summary": "Retrieve a single frustration summary record",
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
                            "description": "Frustration summary record",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/FrustrationSummaryRecord"}
                                }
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
    if match is None:
        raise ValueError(f"Invalid semantic version: '{version}'")
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def validate_semver_compatibility(current: str, candidate: str) -> bool:
    curr_major, curr_minor, curr_patch = _parse_semver(current)
    cand_major, cand_minor, cand_patch = _parse_semver(candidate)
    if cand_major != curr_major:
        return False
    return (cand_minor, cand_patch) >= (curr_minor, curr_patch)
