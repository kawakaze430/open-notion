"""Core orchestration service for R07-F24 deterministic PDF & branded report export."""

from __future__ import annotations

import json
import math
import uuid
import base64
import threading
from datetime import UTC, datetime
from typing import Any

from .auth import AuthPrincipal, HmacTokenAuthenticator, Permission, enforce_permission, enforce_tenant_access
from .contracts import (
    ADAPTER_MODE,
    CLOUDEVENT_SOURCE,
    CLOUDEVENT_TYPE,
    CONTRACT_ID,
    ENDPOINT_PATH,
    FEATURE_ID,
    FEATURE_NAME,
    OWNER_ID,
    OWNERSHIP_TIER,
    PRIMARY_TABLE_NAME,
    RENDER_SLA_P95_MS,
    AuditEventType,
    AuditTrailEntry,
    AuditVerificationResult,
    CloudEventEnvelope,
    ExportJobRecord,
    ExportJobStatus,
    IdempotencyConflictError,
    JobNotFoundError,
    OtelMetricsSnapshot,
    PdfExportRequest,
    RendererMode,
    TenantIsolationError,
)
from .r01_deterministic_pdf_branded_report_export_adapter import R01PdfRendererAdapter, SQLiteFallbackStateStore
from .r01_deterministic_pdf_branded_report_export_schema import DeterministicHtmlSerializer, canonical_sha256


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return round(ordered[index], 3)


class R01PdfExportService:
    """Orchestrates deterministic PDF/A export jobs, idempotency, audit, and telemetry."""

    def __init__(
        self,
        *,
        store: SQLiteFallbackStateStore | None = None,
        serializer: DeterministicHtmlSerializer | None = None,
        renderer: R01PdfRendererAdapter | None = None,
        authenticator: HmacTokenAuthenticator | None = None,
    ) -> None:
        self.store = store if store is not None else SQLiteFallbackStateStore(":memory:")
        self.serializer = serializer if serializer is not None else DeterministicHtmlSerializer()
        self.renderer = renderer if renderer is not None else R01PdfRendererAdapter()
        self.authenticator = authenticator if authenticator is not None else HmacTokenAuthenticator()

        self._metrics_lock = threading.RLock()
        self._total_exports = 0
        self._completed_exports = 0
        self._degraded_exports = 0
        self._failed_exports = 0
        self._idempotent_replays = 0
        self._idempotency_conflicts = 0
        self._tenant_idor_blocks = 0
        self._render_latencies_ms: list[float] = []
        self._sla_met_count = 0

    def _build_cloudevent(self, job: ExportJobRecord, *, is_replay: bool = False) -> CloudEventEnvelope:
        return CloudEventEnvelope(
            id=f"ce-{uuid.uuid4().hex}",
            source=CLOUDEVENT_SOURCE,
            type=CLOUDEVENT_TYPE,
            subject=f"export-job/{job.job_id}",
            time=datetime.now(UTC).isoformat(),
            tenantid=job.tenant_id,
            data={
                "feature_id": FEATURE_ID,
                "contract_id": CONTRACT_ID,
                "job_id": job.job_id,
                "document_id": job.document_id,
                "status": job.status.value,
                "pdf_sha256": job.pdf_sha256,
                "html_sha256": job.html_sha256,
                "ast_canonical_sha256": job.ast_canonical_sha256,
                "pdf_size_bytes": job.pdf_size_bytes,
                "page_count": job.page_count,
                "conformance": job.conformance.value,
                "renderer_mode": job.renderer_mode.value,
                "render_duration_ms": job.render_duration_ms,
                "sla_met": job.sla_met,
                "idempotent_replay": is_replay,
            },
        )

    def create_export(
        self,
        principal: AuthPrincipal,
        request: PdfExportRequest,
        *,
        idempotency_key: str | None = None,
    ) -> tuple[ExportJobRecord, CloudEventEnvelope, bool]:
        """Create a deterministic PDF/A export job with idempotency and hash-chained auditing."""
        enforce_permission(principal, Permission.EXPORT_CREATE)

        normalized_key = idempotency_key.strip() if idempotency_key and idempotency_key.strip() else None
        request_fingerprint = canonical_sha256(request.model_dump(mode="json"))

        if normalized_key is not None:
            existing = self.store.get_job_by_idempotency_key(principal.tenant_id, normalized_key)
            if existing is not None:
                if existing.request_fingerprint == request_fingerprint:
                    with self._metrics_lock:
                        self._idempotent_replays += 1
                    self.store.append_audit_entry(
                        tenant_id=principal.tenant_id,
                        actor_id=principal.actor_id,
                        job_id=existing.job_id,
                        event_type=AuditEventType.IDEMPOTENT_REPLAY,
                        payload_hash=existing.pdf_sha256,
                        details={"idempotency_key": normalized_key},
                    )
                    return (existing, self._build_cloudevent(existing, is_replay=True), True)
                with self._metrics_lock:
                    self._idempotency_conflicts += 1
                raise IdempotencyConflictError(normalized_key)

        created_at = datetime.now(UTC).isoformat()
        job_id = f"pdfexp-{uuid.uuid4().hex[:16]}"

        try:
            serialized = self.serializer.serialize(request)
            artifact = self.renderer.render(request, serialized)
        except Exception:
            with self._metrics_lock:
                self._total_exports += 1
                self._failed_exports += 1
            self.store.append_audit_entry(
                tenant_id=principal.tenant_id,
                actor_id=principal.actor_id,
                job_id=job_id,
                event_type=AuditEventType.EXPORT_FAILED,
                payload_hash=request_fingerprint,
                details={"document_id": request.document_id},
            )
            raise

        completed_at = datetime.now(UTC).isoformat()
        sla_met = artifact.render_duration_ms < RENDER_SLA_P95_MS
        is_degraded = artifact.renderer_mode == RendererMode.LOCAL_FALLBACK
        status = ExportJobStatus.DEGRADED_COMPLETED if is_degraded else ExportJobStatus.COMPLETED

        job = ExportJobRecord(
            job_id=job_id,
            tenant_id=principal.tenant_id,
            actor_id=principal.actor_id,
            document_id=request.document_id,
            title=request.title,
            template_id=request.template_id,
            status=status,
            idempotency_key=normalized_key,
            request_fingerprint=request_fingerprint,
            pdf_sha256=artifact.pdf_sha256,
            html_sha256=artifact.html_sha256,
            ast_canonical_sha256=artifact.ast_canonical_sha256,
            pdf_size_bytes=artifact.pdf_size_bytes,
            page_count=artifact.page_count,
            conformance=artifact.conformance,
            renderer_mode=artifact.renderer_mode,
            render_duration_ms=artifact.render_duration_ms,
            sla_met=sla_met,
            created_at=created_at,
            completed_at=completed_at,
            sanitized_html=artifact.sanitized_html,
            pdf_base64=artifact.pdf_base64,
            metadata=dict(request.metadata),
        )
        self.store.save_job(job)

        audit_event = AuditEventType.EXPORT_DEGRADED if is_degraded else AuditEventType.EXPORT_COMPLETED
        self.store.append_audit_entry(
            tenant_id=principal.tenant_id,
            actor_id=principal.actor_id,
            job_id=job.job_id,
            event_type=audit_event,
            payload_hash=job.pdf_sha256,
            details={
                "document_id": job.document_id,
                "renderer_mode": job.renderer_mode.value,
                "pdf_size_bytes": job.pdf_size_bytes,
                "render_duration_ms": job.render_duration_ms,
                "sla_met": job.sla_met,
            },
        )

        with self._metrics_lock:
            self._total_exports += 1
            if is_degraded:
                self._degraded_exports += 1
            else:
                self._completed_exports += 1
            self._render_latencies_ms.append(artifact.render_duration_ms)
            if len(self._render_latencies_ms) > 2048:
                self._render_latencies_ms = self._render_latencies_ms[-2048:]
            if sla_met:
                self._sla_met_count += 1

        return (job, self._build_cloudevent(job, is_replay=False), False)

    def get_export(self, principal: AuthPrincipal, job_id: str) -> ExportJobRecord:
        """Retrieve a single export job with strict multi-tenant isolation."""
        enforce_permission(principal, Permission.EXPORT_READ)
        job = self.store.get_job(job_id)
        if job is None:
            raise JobNotFoundError(job_id)
        try:
            enforce_tenant_access(principal, job.tenant_id)
        except TenantIsolationError:
            with self._metrics_lock:
                self._tenant_idor_blocks += 1
            self.store.append_audit_entry(
                tenant_id=principal.tenant_id,
                actor_id=principal.actor_id,
                job_id=job_id,
                event_type=AuditEventType.TENANT_ACCESS_DENIED,
                payload_hash=canonical_sha256({"job_id": job_id, "actor_id": principal.actor_id}),
                details={"reason": "cross_tenant_idor_blocked"},
            )
            raise
        return job

    def list_exports(self, principal: AuthPrincipal, *, limit: int = 50, offset: int = 0) -> list[ExportJobRecord]:
        """List export jobs belonging exclusively to the caller's tenant."""
        enforce_permission(principal, Permission.EXPORT_READ)
        bounded_limit = max(1, min(200, limit))
        bounded_offset = max(0, offset)
        return self.store.list_jobs(principal.tenant_id, limit=bounded_limit, offset=bounded_offset)

    def download_pdf_bytes(self, principal: AuthPrincipal, job_id: str) -> tuple[bytes, ExportJobRecord]:
        """Return decoded PDF/A bytes for an authorized export job."""
        job = self.get_export(principal, job_id)
        return (base64.b64decode(job.pdf_base64.encode("ascii")), job)

    def verify_audit_trail(self, principal: AuthPrincipal) -> AuditVerificationResult:
        """Verify SHA-256 hash-chain integrity for the caller's tenant audit trail."""
        enforce_permission(principal, Permission.AUDIT_VERIFY)
        return self.store.verify_audit_chain(principal.tenant_id)

    def list_audit_entries(self, principal: AuthPrincipal) -> list[AuditTrailEntry]:
        """List tamper-evident audit trail entries for the caller's tenant."""
        enforce_permission(principal, Permission.AUDIT_VERIFY)
        return self.store.list_audit_entries(principal.tenant_id)

    def get_metrics_snapshot(self, principal: AuthPrincipal) -> OtelMetricsSnapshot:
        """Return an OpenTelemetry-compatible snapshot of export metrics and SLA health."""
        enforce_permission(principal, Permission.METRICS_READ)
        with self._metrics_lock:
            latencies = list(self._render_latencies_ms)
            total_rendered = self._completed_exports + self._degraded_exports
            sla_ratio = round(self._sla_met_count / total_rendered, 4) if total_rendered > 0 else 1.0
            return OtelMetricsSnapshot(
                total_exports=self._total_exports,
                completed_exports=self._completed_exports,
                degraded_exports=self._degraded_exports,
                failed_exports=self._failed_exports,
                idempotent_replays=self._idempotent_replays,
                idempotency_conflicts=self._idempotency_conflicts,
                tenant_idor_blocks=self._tenant_idor_blocks,
                render_p50_ms=_percentile(latencies, 50.0),
                render_p95_ms=_percentile(latencies, 95.0),
                sla_compliance_ratio=sla_ratio,
                renderer_mode=self.renderer.configured_mode,
            )

    def stream_export_sse_events(self, principal: AuthPrincipal, job_id: str) -> list[str]:
        """Build Server-Sent Events (SSE) frames with CloudEvents 1.0 payloads for an export job."""
        job = self.get_export(principal, job_id)
        cloudevent = self._build_cloudevent(job, is_replay=False)
        frames = [
            (
                f"event: export.status\n"
                f"id: {job.job_id}-1\n"
                f"data: {json.dumps({'job_id': job.job_id, 'status': job.status.value, 'sla_met': job.sla_met})}\n\n"
            ),
            (f"event: export.artifact\nid: {job.job_id}-2\ndata: {json.dumps(cloudevent.model_dump(mode='json'))}\n\n"),
            (
                f"event: export.complete\n"
                f"id: {job.job_id}-3\n"
                f"data: {json.dumps({'job_id': job.job_id, 'pdf_sha256': job.pdf_sha256})}\n\n"
            ),
        ]
        return frames

    def health_payload(self) -> dict[str, Any]:
        """Return service metadata and readiness status."""
        return {
            "status": "ok",
            "feature_id": FEATURE_ID,
            "feature_name": FEATURE_NAME,
            "contract_id": CONTRACT_ID,
            "owner": OWNER_ID,
            "adapter_mode": ADAPTER_MODE,
            "ownership_tier": OWNERSHIP_TIER,
            "endpoint": ENDPOINT_PATH,
            "cloudevent_type": CLOUDEVENT_TYPE,
            "primary_table": PRIMARY_TABLE_NAME,
            "renderer_mode": self.renderer.configured_mode.value,
            "sla_target_p95_ms": RENDER_SLA_P95_MS,
        }
