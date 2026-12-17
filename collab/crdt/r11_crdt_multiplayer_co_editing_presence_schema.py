from __future__ import annotations

import time
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from .contracts import SLA_PROPAGATION_P95_MS, AuditAction, CRDTOperationKind, PresenceStatus, RelayMode


class CRDTOperation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    op_id: str = Field(min_length=1, max_length=128)
    client_id: str = Field(min_length=1, max_length=128)
    clock: int = Field(ge=1)
    kind: CRDTOperationKind
    block_id: str = Field(min_length=1, max_length=128)
    position: int = Field(default=0, ge=0)
    content: str = Field(default="")
    attributes: dict[str, Any] = Field(default_factory=dict)
    timestamp_ms: int = Field(default_factory=lambda: int(time.time() * 1000), ge=0)


class CRDTDeltaRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(min_length=1, max_length=128)
    workspace_id: str = Field(min_length=1, max_length=128)
    document_id: str = Field(min_length=1, max_length=128)
    client_id: str = Field(min_length=1, max_length=128)
    operations: list[CRDTOperation] = Field(min_length=1)
    client_state_vector: dict[str, int] = Field(default_factory=dict)
    idempotency_key: str | None = Field(default=None, max_length=256)


class CRDTDeltaSyncRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(min_length=1, max_length=128)
    workspace_id: str = Field(min_length=1, max_length=128)
    document_id: str = Field(min_length=1, max_length=128)
    client_state_vector: dict[str, int] = Field(default_factory=dict)


class CRDTCompactRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(min_length=1, max_length=128)
    workspace_id: str = Field(min_length=1, max_length=128)
    document_id: str = Field(min_length=1, max_length=128)
    idempotency_key: str | None = Field(default=None, max_length=256)


class CRDTSnapshot(BaseModel):
    model_config = ConfigDict(extra="forbid")

    snapshot_id: str
    tenant_id: str
    workspace_id: str
    document_id: str
    version: int = Field(ge=0)
    lamport_clock: int = Field(ge=0)
    state_vector: dict[str, int] = Field(default_factory=dict)
    blocks: dict[str, dict[str, Any]] = Field(default_factory=dict)
    operation_count: int = Field(ge=0)
    compacted: bool = False
    relay_mode: RelayMode = RelayMode.PRIMARY_WS
    state_hash: str
    updated_at: str
    replayed: bool = False


class MissingDeltaResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: str
    document_id: str
    server_state_vector: dict[str, int] = Field(default_factory=dict)
    missing_operations: list[CRDTOperation] = Field(default_factory=list)
    relay_mode: RelayMode = RelayMode.PRIMARY_WS


class CursorPosition(BaseModel):
    model_config = ConfigDict(extra="forbid")

    block_id: str = Field(min_length=1, max_length=128)
    offset: int = Field(default=0, ge=0)
    selection_end: int | None = Field(default=None, ge=0)


class PresenceUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(min_length=1, max_length=128)
    workspace_id: str = Field(min_length=1, max_length=128)
    document_id: str = Field(min_length=1, max_length=128)
    client_id: str = Field(min_length=1, max_length=128)
    user_id: str = Field(min_length=1, max_length=128)
    display_name: str = Field(min_length=1, max_length=128)
    color: str = Field(default="#2563EB", max_length=32)
    status: PresenceStatus = PresenceStatus.ACTIVE
    cursor: CursorPosition | None = None


class PresenceState(BaseModel):
    model_config = ConfigDict(extra="forbid")

    client_id: str
    user_id: str
    display_name: str
    color: str
    status: PresenceStatus
    cursor: CursorPosition | None = None
    last_seen_ms: int


class PresenceSnapshotResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: str
    document_id: str
    active_count: int
    editors: list[PresenceState] = Field(default_factory=list)
    relay_mode: RelayMode = RelayMode.PRIMARY_WS


class AuditEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    seq: int = Field(ge=1)
    entry_id: str
    tenant_id: str
    document_id: str
    actor: str
    action: AuditAction
    payload_hash: str
    prev_hash: str
    entry_hash: str
    timestamp: str


class AuditVerificationResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    valid: bool
    checked_entries: int = Field(ge=0)
    broken_at_seq: int | None = None
    reason: str | None = None
    head_hash: str


class PropagationBenchmarkRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(min_length=1, max_length=128)
    workspace_id: str = Field(min_length=1, max_length=128)
    document_id: str = Field(min_length=1, max_length=128)
    concurrent_editors: int = Field(default=25, ge=2, le=200)
    edits_per_editor: int = Field(default=4, ge=1, le=50)


class PropagationBenchmarkResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    document_id: str
    concurrent_editors: int
    total_edits: int
    total_deliveries: int
    p50_ms: float
    p95_ms: float
    p99_ms: float
    max_ms: float
    sla_target_ms: float = SLA_PROPAGATION_P95_MS
    sla_met: bool
    converged: bool
    final_state_hash: str


class MetricsSnapshot(BaseModel):
    model_config = ConfigDict(extra="forbid")

    service: str
    feature_id: str
    relay_mode: RelayMode
    counters: dict[str, int] = Field(default_factory=dict)
    histograms_ms: dict[str, dict[str, float]] = Field(default_factory=dict)
    gauges: dict[str, float] = Field(default_factory=dict)
    timestamp: str
