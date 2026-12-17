from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

FEATURE_ID = "R07-F22"
FEATURE_NAME = "R11 CRDT Multiplayer Co-Editing & Presence"
ADAPTER_PATTERN = "THIN-ADAPTER"
OWNERSHIP_BOUNDARY = "OWN-06"
CONTRACT_ID = "contracts.collab.yjs.ws.v1"
OWNER_SERVICE = "R11"
ENDPOINT_PATH = "/api/v2/open_notion/r11-crdt-multiplayer-co-editing-presence"
CLOUDEVENT_TYPE = "com.strataiq.r07.r11_crdt_multiplayer_co_editing_presence.v1"
CLOUDEVENT_SOURCE = "/open_notion/collab/crdt/r07-f22"
SQLITE_TABLE_NAME = "open_notion_collab_crdt_snapshots_f22"
SLA_PROPAGATION_P95_MS = 40.0
SLA_CONCURRENT_EDITORS = 25


class CRDTOperationKind(StrEnum):
    INSERT = "insert"
    DELETE = "delete"
    UPDATE_ATTR = "update_attr"
    COMPACT = "compact"


class PresenceStatus(StrEnum):
    ACTIVE = "active"
    IDLE = "idle"
    AWAY = "away"
    OFFLINE = "offline"


class RelayMode(StrEnum):
    PRIMARY_WS = "primary_ws"
    DEGRADED_SQLITE = "degraded_sqlite"


class AuditAction(StrEnum):
    DELTA_APPLIED = "delta_applied"
    DELTA_SYNCED = "delta_synced"
    SNAPSHOT_COMPACTED = "snapshot_compacted"
    PRESENCE_UPDATED = "presence_updated"
    PRESENCE_REMOVED = "presence_removed"
    BENCHMARK_EXECUTED = "benchmark_executed"
    RELAY_DEGRADED = "relay_degraded"


class Role(StrEnum):
    VIEWER = "viewer"
    EDITOR = "editor"
    ADMIN = "admin"


class CloudEventEnvelope(BaseModel):
    model_config = ConfigDict(extra="forbid")

    specversion: str = "1.0"
    id: str = Field(default_factory=lambda: str(uuid4()))
    source: str = CLOUDEVENT_SOURCE
    type: str = CLOUDEVENT_TYPE
    time: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())
    datacontenttype: str = "application/json"
    subject: str
    tenant_id: str
    data: dict[str, Any] = Field(default_factory=dict)


class ContractDescriptor(BaseModel):
    model_config = ConfigDict(extra="forbid")

    feature_id: str = FEATURE_ID
    feature_name: str = FEATURE_NAME
    adapter_pattern: str = ADAPTER_PATTERN
    ownership_boundary: str = OWNERSHIP_BOUNDARY
    contract_id: str = CONTRACT_ID
    owner_service: str = OWNER_SERVICE
    endpoint: str = ENDPOINT_PATH
    cloudevent_type: str = CLOUDEVENT_TYPE
    sqlite_table: str = SQLITE_TABLE_NAME
    sla_propagation_p95_ms: float = SLA_PROPAGATION_P95_MS
    sla_concurrent_editors: int = SLA_CONCURRENT_EDITORS


def build_cloud_event(
    *,
    subject: str,
    tenant_id: str,
    data: dict[str, Any],
    event_id: str | None = None,
) -> CloudEventEnvelope:
    return CloudEventEnvelope(
        id=event_id or str(uuid4()),
        subject=subject,
        tenant_id=tenant_id,
        data=data,
    )


def get_contract_descriptor() -> ContractDescriptor:
    return ContractDescriptor()


class CRDTError(Exception):
    status_code: int = 500
    error_code: str = "crdt_internal_error"

    def __init__(self, message: str, *, status_code: int | None = None, error_code: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        if status_code is not None:
            self.status_code = status_code
        if error_code is not None:
            self.error_code = error_code


class AuthenticationError(CRDTError):
    status_code = 401
    error_code = "authentication_failed"


class TenantIsolationError(CRDTError):
    status_code = 403
    error_code = "cross_tenant_access_denied"


class PermissionDeniedError(CRDTError):
    status_code = 403
    error_code = "permission_denied"


class ResourceNotFoundError(CRDTError):
    status_code = 404
    error_code = "resource_not_found"


class IdempotencyConflictError(CRDTError):
    status_code = 409
    error_code = "idempotency_key_conflict"


class ValidationFailureError(CRDTError):
    status_code = 422
    error_code = "validation_error"


class RelayUnavailableError(CRDTError):
    status_code = 503
    error_code = "r11_relay_unavailable"
