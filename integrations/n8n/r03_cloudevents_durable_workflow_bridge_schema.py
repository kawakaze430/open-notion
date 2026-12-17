"""Pydantic v2 schemas, canonical hashing, HMAC signing, and domain exceptions for R07-F13."""

from __future__ import annotations

import hmac
import json
import hashlib
from collections.abc import Mapping
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .contracts import (
    CLOUDEVENT_SPEC_VERSION,
    CLOUDEVENT_TYPE,
    CONTRACT_ID,
    CONTRACT_VERSION,
    ENQUEUE_SLA_MS,
    FEATURE_ID,
    OUTBOX_TABLE_NAME,
)

GENESIS_AUDIT_HASH = "0" * 64


def canonical_json_bytes(data: Any) -> bytes:
    """Serialize data into deterministic canonical UTF-8 JSON bytes."""
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    ).encode("utf-8")


def sha256_hex(data: bytes | str) -> str:
    """Compute a lowercase hexadecimal SHA-256 digest."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def compute_payload_hash(payload: Mapping[str, Any]) -> str:
    """Compute a deterministic SHA-256 digest of a mapping payload."""
    return sha256_hex(canonical_json_bytes(dict(payload)))


def compute_hmac_signature(secret: str, payload: bytes, *, timestamp: str | None = None) -> str:
    """Generate an X-OpenNotion-Signature HMAC-SHA256 header value."""
    if not secret:
        raise ValueError("Webhook signing secret must not be empty")
    secret_bytes = secret.encode("utf-8")
    if timestamp is not None:
        signed_bytes = f"{timestamp}.".encode() + payload
        digest = hmac.new(secret_bytes, signed_bytes, hashlib.sha256).hexdigest()
        return f"t={timestamp},v1={digest}"
    digest = hmac.new(secret_bytes, payload, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_hmac_signature(secret: str, payload: bytes, signature_header: str) -> bool:
    """Verify an X-OpenNotion-Signature header value using constant-time comparison."""
    if not secret or not signature_header:
        return False
    header = signature_header.strip()
    if header.startswith("sha256="):
        expected = compute_hmac_signature(secret, payload)
        return hmac.compare_digest(header, expected)

    parts: dict[str, str] = {}
    for segment in header.split(","):
        if "=" not in segment:
            return False
        key, value = segment.split("=", 1)
        parts[key.strip()] = value.strip()

    timestamp = parts.get("t")
    sig_v1 = parts.get("v1")
    if not timestamp or not sig_v1:
        return False
    expected = compute_hmac_signature(secret, payload, timestamp=timestamp)
    return hmac.compare_digest(f"t={timestamp},v1={sig_v1}", expected)


def compute_audit_entry_hash(
    *,
    prev_hash: str,
    record_id: str,
    tenant_id: str,
    action: str,
    actor: str,
    status: str,
    details_hash: str,
    created_at: str,
) -> str:
    """Compute a tamper-evident SHA-256 chain hash for an audit entry."""
    material = {
        "prev_hash": prev_hash,
        "record_id": record_id,
        "tenant_id": tenant_id,
        "action": action,
        "actor": actor,
        "status": status,
        "details_hash": details_hash,
        "created_at": created_at,
    }
    return sha256_hex(canonical_json_bytes(material))


class OutboxStatus(str, Enum):
    """Lifecycle states of a CloudEvents outbox record."""

    ENQUEUED = "ENQUEUED"
    DISPATCHING = "DISPATCHING"
    DELIVERED = "DELIVERED"
    DEAD_LETTERED = "DEAD_LETTERED"


class DegradedMode(str, Enum):
    """Operational mode of the durable workflow bridge."""

    NORMAL = "NORMAL"
    DEGRADED_SQLITE_RETENTION = "DEGRADED_SQLITE_RETENTION"


class AuditAction(str, Enum):
    """Audit event actions recorded in the tamper-evident chain."""

    ENQUEUED = "ENQUEUED"
    LEASE_ACQUIRED = "LEASE_ACQUIRED"
    DELIVERED = "DELIVERED"
    RETRY_SCHEDULED = "RETRY_SCHEDULED"
    DEAD_LETTERED = "DEAD_LETTERED"
    DLQ_REPLAYED = "DLQ_REPLAYED"
    DEGRADED_FALLBACK = "DEGRADED_FALLBACK"


class BridgeError(Exception):
    """Base domain exception for R07-F13."""

    status_code: int = 500
    error_code: str = "bridge_error"

    def __init__(self, detail: str, *, error_code: str | None = None, status_code: int | None = None) -> None:
        super().__init__(detail)
        self.detail = detail
        if error_code is not None:
            self.error_code = error_code
        if status_code is not None:
            self.status_code = status_code


class ValidationBridgeError(BridgeError):
    """Raised when input payload validation fails."""

    status_code: int = 400
    error_code: str = "validation_error"


class RecordNotFoundError(BridgeError):
    """Raised when a requested outbox record does not exist."""

    status_code: int = 404
    error_code: str = "record_not_found"


class IdempotencyConflictError(BridgeError):
    """Raised when an idempotency key is reused with a different payload."""

    status_code: int = 409
    error_code: str = "idempotency_conflict"


class InvalidStateTransitionError(BridgeError):
    """Raised when an outbox record cannot transition to the requested state."""

    status_code: int = 409
    error_code: str = "invalid_state_transition"


class AuditIntegrityError(BridgeError):
    """Raised when an audit trail fails cryptographic verification."""

    status_code: int = 422
    error_code: str = "audit_integrity_failed"


class DeliveryTransportError(BridgeError):
    """Raised when the remote n8n/workflow webhook transport is unreachable."""

    status_code: int = 502
    error_code: str = "delivery_transport_error"


class CloudEventEnvelope(BaseModel):
    """CloudEvents 1.0 JSON envelope for durable workflow delivery."""

    model_config = ConfigDict(extra="forbid")

    specversion: str = Field(default=CLOUDEVENT_SPEC_VERSION)
    id: str
    source: str
    type: str = Field(default=CLOUDEVENT_TYPE)
    subject: str | None = None
    time: str
    datacontenttype: str = Field(default="application/json")
    tenantid: str
    idempotencykey: str
    data: dict[str, Any] = Field(default_factory=dict)


class EnqueueWorkflowEventRequest(BaseModel):
    """Request payload for enqueueing a CloudEvent into the transactional outbox."""

    model_config = ConfigDict(extra="forbid")

    workflow_key: str = Field(..., min_length=1, max_length=128)
    target_url: str = Field(..., min_length=8, max_length=2048)
    source: str = Field(default="/open-notion/workflows", min_length=1, max_length=256)
    subject: str | None = Field(default=None, max_length=256)
    event_type: str = Field(default=CLOUDEVENT_TYPE, min_length=3, max_length=256)
    idempotency_key: str = Field(..., min_length=1, max_length=256)
    payload: dict[str, Any] = Field(default_factory=dict)
    max_retries: int = Field(default=3, ge=0, le=20)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("target_url")
    @classmethod
    def _validate_target_url(cls, value: str) -> str:
        stripped = value.strip()
        if not (stripped.startswith("https://") or stripped.startswith("http://")):
            raise ValueError("target_url must use http:// or https://")
        return stripped


class OutboxRecord(BaseModel):
    """Persisted transactional outbox record."""

    model_config = ConfigDict(from_attributes=True)

    record_id: str
    tenant_id: str
    workflow_key: str
    target_url: str
    idempotency_key: str
    payload_hash: str
    cloudevent: CloudEventEnvelope
    status: OutboxStatus
    attempt_count: int = 0
    max_retries: int = 3
    next_attempt_at: str
    lease_owner: str | None = None
    lease_expires_at: str | None = None
    signature_header: str
    last_http_status: int | None = None
    last_error: str | None = None
    degraded_mode: DegradedMode = DegradedMode.NORMAL
    enqueue_latency_ms: float = 0.0
    created_at: str
    updated_at: str
    delivered_at: str | None = None


class EnqueueWorkflowEventResponse(BaseModel):
    """Response returned when an event is enqueued or idempotently replayed."""

    record: OutboxRecord
    replayed: bool = False
    sla_met: bool = True
    contract_id: str = Field(default=CONTRACT_ID)
    feature_id: str = Field(default=FEATURE_ID)


class DispatchBatchRequest(BaseModel):
    """Parameters for polling and dispatching a batch of due outbox records."""

    model_config = ConfigDict(extra="forbid")

    worker_id: str = Field(default="poller-1", min_length=1, max_length=128)
    batch_size: int = Field(default=25, ge=1, le=200)
    lease_seconds: int = Field(default=30, ge=5, le=600)


class DispatchResultItem(BaseModel):
    """Per-record outcome from a dispatch polling cycle."""

    record_id: str
    status: OutboxStatus
    attempt_count: int
    http_status: int | None = None
    error: str | None = None
    next_attempt_at: str | None = None
    degraded_mode: DegradedMode = DegradedMode.NORMAL


class DispatchBatchResponse(BaseModel):
    """Aggregate summary of a single outbox polling cycle."""

    worker_id: str
    processed_count: int
    delivered_count: int
    retried_count: int
    dead_lettered_count: int
    degraded_mode: DegradedMode
    items: list[DispatchResultItem] = Field(default_factory=list)


class AuditEntry(BaseModel):
    """Single hash-chained audit trail record."""

    entry_id: int
    record_id: str
    tenant_id: str
    action: AuditAction
    actor: str
    status: OutboxStatus
    details: dict[str, Any] = Field(default_factory=dict)
    details_hash: str
    prev_hash: str
    entry_hash: str
    created_at: str


class AuditVerificationResult(BaseModel):
    """Result of verifying a record's SHA-256 audit hash chain."""

    record_id: str
    tenant_id: str
    valid: bool
    checked_entries: int
    head_hash: str | None = None
    broken_at_entry_id: int | None = None
    reason: str | None = None


class MetricsSnapshot(BaseModel):
    """OpenTelemetry-compatible metrics snapshot for the bridge."""

    feature_id: str = Field(default=FEATURE_ID)
    contract_id: str = Field(default=CONTRACT_ID)
    enqueued_total: int = 0
    idempotent_replays_total: int = 0
    idempotency_conflicts_total: int = 0
    delivered_total: int = 0
    retry_scheduled_total: int = 0
    dead_lettered_total: int = 0
    dlq_replayed_total: int = 0
    degraded_fallback_total: int = 0
    duplicate_deliveries_prevented_total: int = 0
    enqueue_latency_ms_p50: float = 0.0
    enqueue_latency_ms_p95: float = 0.0
    enqueue_latency_ms_max: float = 0.0
    enqueue_sla_ms: float = Field(default=ENQUEUE_SLA_MS)
    otel_attributes: dict[str, str] = Field(default_factory=dict)


class HealthStatusResponse(BaseModel):
    """Health probe payload for R07-F13."""

    status: str
    feature_id: str = Field(default=FEATURE_ID)
    contract_id: str = Field(default=CONTRACT_ID)
    contract_version: str = Field(default=CONTRACT_VERSION)
    table_name: str = Field(default=OUTBOX_TABLE_NAME)
    store_ok: bool
    degraded_mode: DegradedMode
    pending_outbox_count: int
    dead_letter_count: int
