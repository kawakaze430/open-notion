"""Contract metadata, SemVer helpers, and typed protocols for R07-F13."""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import asdict, dataclass
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

if TYPE_CHECKING:
    from .auth import Principal
    from .r03_cloudevents_durable_workflow_bridge_schema import (
        AuditAction,
        AuditEntry,
        AuditVerificationResult,
        DegradedMode,
        DispatchBatchRequest,
        DispatchBatchResponse,
        EnqueueWorkflowEventRequest,
        EnqueueWorkflowEventResponse,
        HealthStatusResponse,
        MetricsSnapshot,
        OutboxRecord,
        OutboxStatus,
    )

FEATURE_ID = "R07-F13"
FEATURE_NAME = "R03 CloudEvents & Durable Workflow Bridge"
ADAPTER_PATTERN = "THIN-ADAPTER"
OWNER_ID = "OWN-05"
CONTRACT_ID = "contracts.workflow.cloudevents.v1"
CONTRACT_VERSION = "1.0.0"
ENDPOINT_PATH = "/api/v2/open_notion/r03-cloudevents-durable-workflow-bridge"
CLOUDEVENT_TYPE = "com.strataiq.r07.r03_cloudevents_durable_workflow_bridge.v1"
CLOUDEVENT_SPEC_VERSION = "1.0"
OUTBOX_TABLE_NAME = "open_notion_cloudevents_outbox_f13"
SIGNATURE_HEADER = "X-OpenNotion-Signature"
ENQUEUE_SLA_MS = 50.0

_SEMVER_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")


@dataclass(frozen=True)
class ContractMetadata:
    """Immutable metadata descriptor for the R07-F13 workflow bridge contract."""

    feature_id: str = FEATURE_ID
    feature_name: str = FEATURE_NAME
    owner_id: str = OWNER_ID
    contract_id: str = CONTRACT_ID
    contract_version: str = CONTRACT_VERSION
    adapter_pattern: str = ADAPTER_PATTERN
    endpoint_path: str = ENDPOINT_PATH
    cloudevent_type: str = CLOUDEVENT_TYPE
    cloudevent_spec_version: str = CLOUDEVENT_SPEC_VERSION
    table_name: str = OUTBOX_TABLE_NAME
    signature_header: str = SIGNATURE_HEADER
    enqueue_sla_ms: float = ENQUEUE_SLA_MS

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return asdict(self)


def get_contract_metadata() -> ContractMetadata:
    """Return the canonical contract metadata for R07-F13."""
    return ContractMetadata()


def parse_semver(version: str) -> tuple[int, int, int]:
    """Parse a strict MAJOR.MINOR.PATCH semantic version string."""
    match = _SEMVER_RE.match(version.strip())
    if not match:
        raise ValueError(f"Invalid SemVer string: {version!r}")
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def is_semver_compatible(consumer_version: str, provider_version: str = CONTRACT_VERSION) -> bool:
    """Return True if provider_version satisfies consumer_version under SemVer rules."""
    c_major, c_minor, c_patch = parse_semver(consumer_version)
    p_major, p_minor, p_patch = parse_semver(provider_version)
    if c_major != p_major:
        return False
    if c_major == 0:
        return p_minor == c_minor and p_patch >= c_patch
    if p_minor > c_minor:
        return True
    return p_minor == c_minor and p_patch >= c_patch


@runtime_checkable
class WorkflowWebhookTransportProtocol(Protocol):
    """Transport protocol for delivering signed CloudEvents to n8n or workflow endpoints."""

    def send(
        self,
        target_url: str,
        headers: dict[str, str],
        payload: bytes,
        timeout_seconds: float,
    ) -> tuple[int, str]:
        """Send an HTTP POST request and return (status_code, response_body)."""
        ...


@runtime_checkable
class OutboxStateStoreProtocol(Protocol):
    """Durable state store protocol for transactional outbox and audit persistence."""

    def initialize(self) -> None:
        """Ensure underlying schema and indexes exist."""
        ...

    def enqueue_with_audit(
        self,
        record: OutboxRecord,
        actor: str,
        audit_details: dict[str, Any],
    ) -> OutboxRecord:
        """Atomically persist an outbox record and its initial audit entry."""
        ...

    def get_record(self, record_id: str) -> OutboxRecord | None:
        """Fetch an outbox record by ID."""
        ...

    def get_by_idempotency_key(self, tenant_id: str, idempotency_key: str) -> OutboxRecord | None:
        """Fetch an outbox record by tenant and idempotency key."""
        ...

    def list_records(
        self,
        tenant_id: str,
        status: OutboxStatus | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[OutboxRecord]:
        """List outbox records scoped to a tenant."""
        ...

    def acquire_due_leases(
        self,
        tenant_id: str,
        worker_id: str,
        now_iso: str,
        lease_expires_iso: str,
        batch_size: int,
        actor: str,
    ) -> list[OutboxRecord]:
        """Deterministically acquire leases on due outbox records."""
        ...

    def mark_delivered(
        self,
        record_id: str,
        worker_id: str,
        http_status: int,
        now_iso: str,
        actor: str,
        degraded_mode: DegradedMode,
    ) -> bool:
        """Mark a leased outbox record as delivered."""
        ...

    def mark_retry_or_dead_letter(
        self,
        record_id: str,
        worker_id: str,
        new_status: OutboxStatus,
        attempt_count: int,
        next_attempt_at: str,
        http_status: int | None,
        error_message: str,
        now_iso: str,
        actor: str,
        audit_action: AuditAction,
        degraded_mode: DegradedMode,
    ) -> bool:
        """Transition a leased record to retry (ENQUEUED) or DEAD_LETTERED."""
        ...

    def requeue_dead_letter(
        self,
        record_id: str,
        now_iso: str,
        actor: str,
    ) -> OutboxRecord | None:
        """Requeue a dead-lettered record back to ENQUEUED."""
        ...

    def get_audit_entries(self, record_id: str) -> list[AuditEntry]:
        """Return ordered audit entries for a record."""
        ...

    def count_by_status(self, tenant_id: str | None = None) -> dict[str, int]:
        """Return record counts keyed by OutboxStatus."""
        ...

    def health_check(self) -> bool:
        """Return True if the backing store is reachable and healthy."""
        ...


@runtime_checkable
class CloudEventsBridgeServiceProtocol(Protocol):
    """Service protocol for R07-F13 CloudEvents & Durable Workflow Bridge."""

    def enqueue_event(
        self,
        principal: Principal,
        request: EnqueueWorkflowEventRequest,
    ) -> EnqueueWorkflowEventResponse:
        """Enqueue a CloudEvent into the transactional outbox."""
        ...

    def get_record(self, principal: Principal, record_id: str) -> OutboxRecord:
        """Retrieve a single outbox record with tenant isolation."""
        ...

    def list_records(
        self,
        principal: Principal,
        status: OutboxStatus | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[OutboxRecord]:
        """List outbox records for the caller's tenant."""
        ...

    def poll_and_dispatch(
        self,
        principal: Principal,
        request: DispatchBatchRequest | None = None,
    ) -> DispatchBatchResponse:
        """Poll due outbox records and dispatch them to workflow targets."""
        ...

    def replay_dead_letter(self, principal: Principal, record_id: str) -> OutboxRecord:
        """Replay a dead-lettered outbox record."""
        ...

    def verify_audit_chain(self, principal: Principal, record_id: str) -> AuditVerificationResult:
        """Verify the SHA-256 hash chain for a record's audit trail."""
        ...

    def stream_events(
        self,
        principal: Principal,
        status: OutboxStatus | None = None,
        limit: int = 50,
    ) -> Iterator[str]:
        """Yield CloudEvents 1.0 Server-Sent Event frames."""
        ...

    def get_metrics_snapshot(self, principal: Principal) -> MetricsSnapshot:
        """Return an OTel-compatible metrics snapshot."""
        ...

    def health_check(self) -> HealthStatusResponse:
        """Return bridge and outbox store health status."""
        ...
