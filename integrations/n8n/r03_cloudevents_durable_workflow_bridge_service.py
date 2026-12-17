"""Transactional outbox, polling worker, audit chain, metrics, and SSE service for R07-F13."""

from __future__ import annotations

import json
import math
import time
import uuid
import threading
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

from .auth import LocalRBACPolicy, Permission, Principal
from .contracts import CLOUDEVENT_SPEC_VERSION, CONTRACT_ID, ENQUEUE_SLA_MS, FEATURE_ID, OUTBOX_TABLE_NAME
from .r03_cloudevents_durable_workflow_bridge_adapter import N8nCloudEventsThinAdapter, SQLiteFallbackStateStore
from .r03_cloudevents_durable_workflow_bridge_schema import (
    GENESIS_AUDIT_HASH,
    AuditAction,
    AuditVerificationResult,
    CloudEventEnvelope,
    DegradedMode,
    DispatchBatchRequest,
    DispatchBatchResponse,
    DispatchResultItem,
    EnqueueWorkflowEventRequest,
    EnqueueWorkflowEventResponse,
    HealthStatusResponse,
    IdempotencyConflictError,
    InvalidStateTransitionError,
    MetricsSnapshot,
    OutboxRecord,
    OutboxStatus,
    RecordNotFoundError,
    canonical_json_bytes,
    compute_audit_entry_hash,
    compute_hmac_signature,
    compute_payload_hash,
)


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _format_iso_utc(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _percentile(samples: list[float], pct: float) -> float:
    if not samples:
        return 0.0
    ordered = sorted(samples)
    rank = max(0, min(len(ordered) - 1, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return round(ordered[rank], 4)


class CloudEventsWorkflowBridgeService:
    """Core service for R07-F13 transactional CloudEvents outbox and n8n workflow delivery."""

    def __init__(
        self,
        *,
        store: SQLiteFallbackStateStore,
        adapter: N8nCloudEventsThinAdapter,
        rbac_policy: LocalRBACPolicy | None = None,
        webhook_secret: str = "r07-f13-default-webhook-signing-secret",
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if not webhook_secret or len(webhook_secret) < 16:
            raise ValueError("webhook_secret must be at least 16 characters long")
        self._store = store
        self._adapter = adapter
        self._rbac = rbac_policy or LocalRBACPolicy()
        self._webhook_secret = webhook_secret
        self._clock = clock or _utc_now
        self._metrics_lock = threading.RLock()
        self._counters: dict[str, int] = {
            "enqueued_total": 0,
            "idempotent_replays_total": 0,
            "idempotency_conflicts_total": 0,
            "delivered_total": 0,
            "retry_scheduled_total": 0,
            "dead_lettered_total": 0,
            "dlq_replayed_total": 0,
            "degraded_fallback_total": 0,
            "duplicate_deliveries_prevented_total": 0,
        }
        self._enqueue_latencies_ms: list[float] = []

    @property
    def store(self) -> SQLiteFallbackStateStore:
        """Expose backing store for diagnostics and verification."""
        return self._store

    @property
    def adapter(self) -> N8nCloudEventsThinAdapter:
        """Expose thin dispatch adapter."""
        return self._adapter

    def _inc_metric(self, key: str, delta: int = 1) -> None:
        with self._metrics_lock:
            self._counters[key] = self._counters.get(key, 0) + delta

    def _record_latency(self, latency_ms: float) -> None:
        with self._metrics_lock:
            self._enqueue_latencies_ms.append(latency_ms)
            if len(self._enqueue_latencies_ms) > 1000:
                self._enqueue_latencies_ms = self._enqueue_latencies_ms[-1000:]

    def enqueue_event(
        self,
        principal: Principal,
        request: EnqueueWorkflowEventRequest,
    ) -> EnqueueWorkflowEventResponse:
        """Atomically enqueue a CloudEvent into the outbox with <50ms target latency."""
        self._rbac.authorize(principal, Permission.OUTBOX_ENQUEUE)
        started = time.perf_counter()

        fingerprint_material: dict[str, Any] = {
            "workflow_key": request.workflow_key,
            "target_url": request.target_url,
            "source": request.source,
            "subject": request.subject,
            "event_type": request.event_type,
            "payload": request.payload,
            "metadata": request.metadata,
        }
        payload_hash = compute_payload_hash(fingerprint_material)

        existing = self._store.get_by_idempotency_key(principal.tenant_id, request.idempotency_key)
        if existing is not None:
            if existing.payload_hash != payload_hash:
                self._inc_metric("idempotency_conflicts_total")
                raise IdempotencyConflictError(
                    f"Idempotency key {request.idempotency_key!r} already exists with a different payload"
                )
            self._inc_metric("idempotent_replays_total")
            latency_ms = round((time.perf_counter() - started) * 1000.0, 4)
            return EnqueueWorkflowEventResponse(
                record=existing,
                replayed=True,
                sla_met=latency_ms < ENQUEUE_SLA_MS,
            )

        now_dt = self._clock()
        now_iso = _format_iso_utc(now_dt)
        record_id = f"ce_{uuid.uuid4().hex}"
        envelope = CloudEventEnvelope(
            specversion=CLOUDEVENT_SPEC_VERSION,
            id=record_id,
            source=request.source,
            type=request.event_type,
            subject=request.subject or request.workflow_key,
            time=now_iso,
            datacontenttype="application/json",
            tenantid=principal.tenant_id,
            idempotencykey=request.idempotency_key,
            data=request.payload,
        )
        canonical_envelope = canonical_json_bytes(envelope.model_dump(mode="json"))
        signature_header = compute_hmac_signature(
            self._webhook_secret,
            canonical_envelope,
            timestamp=str(int(now_dt.timestamp())),
        )

        record = OutboxRecord(
            record_id=record_id,
            tenant_id=principal.tenant_id,
            workflow_key=request.workflow_key,
            target_url=request.target_url,
            idempotency_key=request.idempotency_key,
            payload_hash=payload_hash,
            cloudevent=envelope,
            status=OutboxStatus.ENQUEUED,
            attempt_count=0,
            max_retries=request.max_retries,
            next_attempt_at=now_iso,
            lease_owner=None,
            lease_expires_at=None,
            signature_header=signature_header,
            last_http_status=None,
            last_error=None,
            degraded_mode=self._adapter.degraded_mode,
            enqueue_latency_ms=0.0,
            created_at=now_iso,
            updated_at=now_iso,
            delivered_at=None,
        )

        self._store.enqueue_with_audit(
            record=record,
            actor=principal.subject,
            audit_details={
                "workflow_key": request.workflow_key,
                "target_url": request.target_url,
                "idempotency_key": request.idempotency_key,
                "payload_hash": payload_hash,
            },
        )
        latency_ms = round((time.perf_counter() - started) * 1000.0, 4)
        self._store.update_enqueue_latency(record_id, latency_ms)
        persisted = record.model_copy(update={"enqueue_latency_ms": latency_ms})
        self._inc_metric("enqueued_total")
        self._record_latency(latency_ms)

        return EnqueueWorkflowEventResponse(
            record=persisted,
            replayed=False,
            sla_met=latency_ms < ENQUEUE_SLA_MS,
        )

    def get_record(self, principal: Principal, record_id: str) -> OutboxRecord:
        """Retrieve a single outbox record, enforcing RBAC and tenant isolation."""
        self._rbac.authorize(principal, Permission.OUTBOX_READ)
        record = self._store.get_record(record_id)
        if record is None:
            raise RecordNotFoundError(f"Outbox record {record_id!r} not found")
        self._rbac.assert_tenant_access(principal, record.tenant_id)
        return record

    def list_records(
        self,
        principal: Principal,
        status: OutboxStatus | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[OutboxRecord]:
        """List outbox records for the caller's tenant."""
        self._rbac.authorize(principal, Permission.OUTBOX_READ)
        bounded_limit = max(1, min(limit, 200))
        bounded_offset = max(0, offset)
        return self._store.list_records(
            tenant_id=principal.tenant_id,
            status=status,
            limit=bounded_limit,
            offset=bounded_offset,
        )

    def poll_and_dispatch(
        self,
        principal: Principal,
        request: DispatchBatchRequest | None = None,
    ) -> DispatchBatchResponse:
        """Poll due outbox records with deterministic leases and dispatch to n8n targets."""
        self._rbac.authorize(principal, Permission.OUTBOX_DISPATCH)
        batch_req = request or DispatchBatchRequest()
        now_dt = self._clock()
        now_iso = _format_iso_utc(now_dt)
        lease_expires_iso = _format_iso_utc(now_dt + timedelta(seconds=batch_req.lease_seconds))

        leased = self._store.acquire_due_leases(
            tenant_id=principal.tenant_id,
            worker_id=batch_req.worker_id,
            now_iso=now_iso,
            lease_expires_iso=lease_expires_iso,
            batch_size=batch_req.batch_size,
            actor=principal.subject,
        )

        items: list[DispatchResultItem] = []
        delivered_count = 0
        retried_count = 0
        dead_lettered_count = 0

        for record in leased:
            if record.status == OutboxStatus.DELIVERED:
                self._inc_metric("duplicate_deliveries_prevented_total")
                continue

            outcome = self._adapter.dispatch_record(record)
            finish_dt = self._clock()
            finish_iso = _format_iso_utc(finish_dt)

            if outcome.delivered:
                transitioned = self._store.mark_delivered(
                    record_id=record.record_id,
                    worker_id=batch_req.worker_id,
                    http_status=outcome.http_status or 200,
                    now_iso=finish_iso,
                    actor=principal.subject,
                    degraded_mode=outcome.degraded_mode,
                )
                if not transitioned:
                    self._inc_metric("duplicate_deliveries_prevented_total")
                    continue
                delivered_count += 1
                self._inc_metric("delivered_total")
                items.append(
                    DispatchResultItem(
                        record_id=record.record_id,
                        status=OutboxStatus.DELIVERED,
                        attempt_count=record.attempt_count + 1,
                        http_status=outcome.http_status,
                        error=None,
                        next_attempt_at=None,
                        degraded_mode=outcome.degraded_mode,
                    )
                )
                continue

            next_attempt_count = record.attempt_count + 1
            if outcome.unreachable:
                self._inc_metric("degraded_fallback_total")

            if next_attempt_count > record.max_retries:
                new_status = OutboxStatus.DEAD_LETTERED
                next_attempt_iso = finish_iso
                audit_action = AuditAction.DEAD_LETTERED
            else:
                new_status = OutboxStatus.ENQUEUED
                delay_seconds = self._adapter.compute_backoff_seconds(record.record_id, next_attempt_count)
                next_attempt_iso = _format_iso_utc(finish_dt + timedelta(seconds=delay_seconds))
                audit_action = AuditAction.DEGRADED_FALLBACK if outcome.unreachable else AuditAction.RETRY_SCHEDULED

            transitioned = self._store.mark_retry_or_dead_letter(
                record_id=record.record_id,
                worker_id=batch_req.worker_id,
                new_status=new_status,
                attempt_count=next_attempt_count,
                next_attempt_at=next_attempt_iso,
                http_status=outcome.http_status,
                error_message=outcome.error or "Unknown delivery failure",
                now_iso=finish_iso,
                actor=principal.subject,
                audit_action=audit_action,
                degraded_mode=outcome.degraded_mode,
            )
            if not transitioned:
                self._inc_metric("duplicate_deliveries_prevented_total")
                continue

            if new_status == OutboxStatus.DEAD_LETTERED:
                dead_lettered_count += 1
                self._inc_metric("dead_lettered_total")
            else:
                retried_count += 1
                self._inc_metric("retry_scheduled_total")

            items.append(
                DispatchResultItem(
                    record_id=record.record_id,
                    status=new_status,
                    attempt_count=next_attempt_count,
                    http_status=outcome.http_status,
                    error=outcome.error,
                    next_attempt_at=next_attempt_iso if new_status == OutboxStatus.ENQUEUED else None,
                    degraded_mode=outcome.degraded_mode,
                )
            )

        return DispatchBatchResponse(
            worker_id=batch_req.worker_id,
            processed_count=len(items),
            delivered_count=delivered_count,
            retried_count=retried_count,
            dead_lettered_count=dead_lettered_count,
            degraded_mode=self._adapter.degraded_mode,
            items=items,
        )

    def replay_dead_letter(self, principal: Principal, record_id: str) -> OutboxRecord:
        """Requeue a DEAD_LETTERED outbox record back to ENQUEUED."""
        self._rbac.authorize(principal, Permission.OUTBOX_REPLAY)
        record = self._store.get_record(record_id)
        if record is None:
            raise RecordNotFoundError(f"Outbox record {record_id!r} not found")
        self._rbac.assert_tenant_access(principal, record.tenant_id)
        if record.status != OutboxStatus.DEAD_LETTERED:
            raise InvalidStateTransitionError(
                f"Cannot replay record {record_id!r} in status {record.status.value}; expected DEAD_LETTERED"
            )
        now_iso = _format_iso_utc(self._clock())
        requeued = self._store.requeue_dead_letter(record_id=record_id, now_iso=now_iso, actor=principal.subject)
        if requeued is None:
            raise InvalidStateTransitionError(f"Failed to requeue dead-letter record {record_id!r}")
        self._inc_metric("dlq_replayed_total")
        return requeued

    def verify_audit_chain(self, principal: Principal, record_id: str) -> AuditVerificationResult:
        """Verify the SHA-256 hash chain for a record's audit log."""
        self._rbac.authorize(principal, Permission.OUTBOX_VERIFY)
        record = self._store.get_record(record_id)
        if record is None:
            raise RecordNotFoundError(f"Outbox record {record_id!r} not found")
        self._rbac.assert_tenant_access(principal, record.tenant_id)

        entries = self._store.get_audit_entries(record_id)
        if not entries:
            return AuditVerificationResult(
                record_id=record_id,
                tenant_id=record.tenant_id,
                valid=False,
                checked_entries=0,
                head_hash=None,
                broken_at_entry_id=None,
                reason="No audit entries found for record",
            )

        expected_prev = GENESIS_AUDIT_HASH
        head_hash: str | None = None
        for entry in entries:
            if entry.prev_hash != expected_prev:
                return AuditVerificationResult(
                    record_id=record_id,
                    tenant_id=record.tenant_id,
                    valid=False,
                    checked_entries=len(entries),
                    head_hash=head_hash,
                    broken_at_entry_id=entry.entry_id,
                    reason=f"Broken prev_hash link at entry {entry.entry_id}",
                )
            recomputed_details_hash = compute_payload_hash(entry.details)
            if recomputed_details_hash != entry.details_hash:
                return AuditVerificationResult(
                    record_id=record_id,
                    tenant_id=record.tenant_id,
                    valid=False,
                    checked_entries=len(entries),
                    head_hash=head_hash,
                    broken_at_entry_id=entry.entry_id,
                    reason=f"Tampered audit details payload at entry {entry.entry_id}",
                )
            expected_entry_hash = compute_audit_entry_hash(
                prev_hash=entry.prev_hash,
                record_id=entry.record_id,
                tenant_id=entry.tenant_id,
                action=entry.action.value,
                actor=entry.actor,
                status=entry.status.value,
                details_hash=entry.details_hash,
                created_at=entry.created_at,
            )
            if expected_entry_hash != entry.entry_hash:
                return AuditVerificationResult(
                    record_id=record_id,
                    tenant_id=record.tenant_id,
                    valid=False,
                    checked_entries=len(entries),
                    head_hash=head_hash,
                    broken_at_entry_id=entry.entry_id,
                    reason=f"Audit entry hash mismatch at entry {entry.entry_id}",
                )
            expected_prev = entry.entry_hash
            head_hash = entry.entry_hash

        return AuditVerificationResult(
            record_id=record_id,
            tenant_id=record.tenant_id,
            valid=True,
            checked_entries=len(entries),
            head_hash=head_hash,
            broken_at_entry_id=None,
            reason=None,
        )

    def stream_events(
        self,
        principal: Principal,
        status: OutboxStatus | None = None,
        limit: int = 50,
    ) -> Iterator[str]:
        """Yield CloudEvents 1.0 frames formatted for Server-Sent Events (SSE)."""
        self._rbac.authorize(principal, Permission.OUTBOX_STREAM)
        records = self.list_records(principal, status=status, limit=limit, offset=0)
        for record in records:
            frame_payload = {
                "record_id": record.record_id,
                "status": record.status.value,
                "attempt_count": record.attempt_count,
                "degraded_mode": record.degraded_mode.value,
                "cloudevent": record.cloudevent.model_dump(mode="json"),
            }
            encoded = json.dumps(frame_payload, sort_keys=True, separators=(",", ":"))
            yield f"id: {record.record_id}\nevent: {record.cloudevent.type}\ndata: {encoded}\n\n"
        summary = json.dumps(
            {
                "feature_id": FEATURE_ID,
                "contract_id": CONTRACT_ID,
                "count": len(records),
                "degraded_mode": self._adapter.degraded_mode.value,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        yield f"event: cloudevents.stream.complete\ndata: {summary}\n\n"

    def get_metrics_snapshot(self, principal: Principal) -> MetricsSnapshot:
        """Return an OpenTelemetry-compatible metrics snapshot."""
        self._rbac.authorize(principal, Permission.METRICS_READ)
        with self._metrics_lock:
            samples = list(self._enqueue_latencies_ms)
            counters = dict(self._counters)
        return MetricsSnapshot(
            enqueued_total=counters["enqueued_total"],
            idempotent_replays_total=counters["idempotent_replays_total"],
            idempotency_conflicts_total=counters["idempotency_conflicts_total"],
            delivered_total=counters["delivered_total"],
            retry_scheduled_total=counters["retry_scheduled_total"],
            dead_lettered_total=counters["dead_lettered_total"],
            dlq_replayed_total=counters["dlq_replayed_total"],
            degraded_fallback_total=counters["degraded_fallback_total"],
            duplicate_deliveries_prevented_total=counters["duplicate_deliveries_prevented_total"],
            enqueue_latency_ms_p50=_percentile(samples, 50.0),
            enqueue_latency_ms_p95=_percentile(samples, 95.0),
            enqueue_latency_ms_max=round(max(samples), 4) if samples else 0.0,
            enqueue_sla_ms=ENQUEUE_SLA_MS,
            otel_attributes={
                "service.name": "open-notion-r07-f13-bridge",
                "feature.id": FEATURE_ID,
                "contract.id": CONTRACT_ID,
                "tenant.id": principal.tenant_id,
                "outbox.table": OUTBOX_TABLE_NAME,
            },
        )

    def health_check(self) -> HealthStatusResponse:
        """Return bridge health including SQLite store status and outbox queue depth."""
        store_ok = self._store.health_check()
        counts = self._store.count_by_status() if store_ok else {}
        pending = counts.get(OutboxStatus.ENQUEUED.value, 0) + counts.get(OutboxStatus.DISPATCHING.value, 0)
        dead_letter = counts.get(OutboxStatus.DEAD_LETTERED.value, 0)
        degraded_mode = self._adapter.degraded_mode
        overall = "ok" if (store_ok and degraded_mode == DegradedMode.NORMAL) else "degraded"
        return HealthStatusResponse(
            status=overall,
            store_ok=store_ok,
            degraded_mode=degraded_mode,
            pending_outbox_count=pending,
            dead_letter_count=dead_letter,
        )
