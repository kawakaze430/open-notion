from __future__ import annotations

import uuid
import threading
from typing import Any

from .auth import AuthPrincipal, HMACTokenAuthority, enforce_tenant_isolation, require_role
from .contracts import (
    CLOUDEVENT_SOURCE,
    CLOUDEVENT_TYPE,
    FEATURE_ID,
    GENESIS_AUDIT_HASH,
    LCP_SLA_BUDGET_MS,
    IdempotencyConflictError,
    InvalidStageTransitionError,
    LcpSlaBreachError,
    OnboardingStage,
    PayloadValidationError,
    ResourceNotFoundError,
    Role,
    TemplateCategory,
    TenantIsolationError,
    canonical_json,
    compute_sha256_hex,
    is_valid_transition,
    utc_now_iso,
)
from .zero_friction_importer_interactive_templates_adapter import ExternalImporterGateway, SQLiteFallbackStateStore
from .zero_friction_importer_interactive_templates_schema import (
    ActivateWorkspaceRequest,
    AuditTrailEntry,
    AuditVerificationReport,
    CloudEventEnvelope,
    ConnectSourceRequest,
    ExecuteImportRequest,
    OnboardingProgressRecord,
    OtelMetricsSnapshot,
    SelectTemplateRequest,
    StartOnboardingRequest,
    TransitionRequest,
)


def compute_audit_entry_hash(
    *,
    sequence: int,
    tenant_id: str,
    progress_id: str,
    actor: str,
    action: str,
    from_stage: OnboardingStage | None,
    to_stage: OnboardingStage,
    lcp_ms: float,
    timestamp: str,
    payload_hash: str,
    prev_hash: str,
) -> str:
    body = canonical_json(
        {
            "sequence": sequence,
            "tenant_id": tenant_id,
            "progress_id": progress_id,
            "actor": actor,
            "action": action,
            "from_stage": from_stage.value if from_stage is not None else None,
            "to_stage": to_stage.value,
            "lcp_ms": lcp_ms,
            "timestamp": timestamp,
            "payload_hash": payload_hash,
            "prev_hash": prev_hash,
        }
    )
    return compute_sha256_hex(body)


class ZeroFrictionOnboardingService:
    """Core R07-F19 service for zero-friction importing, interactive templates, and progressive onboarding."""

    def __init__(
        self,
        *,
        store: SQLiteFallbackStateStore | None = None,
        gateway: ExternalImporterGateway | None = None,
        token_authority: HMACTokenAuthority | None = None,
    ) -> None:
        self._store = store or SQLiteFallbackStateStore()
        self._gateway = gateway or ExternalImporterGateway()
        self._token_authority = token_authority or HMACTokenAuthority()
        self._metrics_lock = threading.RLock()
        self._counters: dict[str, int] = {
            "onboarding_started_total": 0,
            "sources_connected_total": 0,
            "templates_selected_total": 0,
            "imports_completed_total": 0,
            "workspaces_activated_total": 0,
            "invalid_transitions_total": 0,
            "lcp_sla_breaches_total": 0,
            "idempotency_replays_total": 0,
            "idempotency_conflicts_total": 0,
            "degraded_fallbacks_total": 0,
            "tenant_idor_blocked_total": 0,
            "audit_verifications_total": 0,
        }
        self._lcp_samples: list[float] = []
        self._degraded_active: bool = False

    @property
    def store(self) -> SQLiteFallbackStateStore:
        return self._store

    @property
    def gateway(self) -> ExternalImporterGateway:
        return self._gateway

    @property
    def token_authority(self) -> HMACTokenAuthority:
        return self._token_authority

    def _inc_counter(self, name: str, delta: int = 1) -> None:
        with self._metrics_lock:
            self._counters[name] = self._counters.get(name, 0) + delta

    def _record_lcp_sample(self, lcp_ms: float) -> None:
        with self._metrics_lock:
            self._lcp_samples.append(lcp_ms)

    def _check_lcp_budget(self, *, lcp_ms: float, enforce_lcp_sla: bool) -> bool:
        self._record_lcp_sample(lcp_ms)
        if lcp_ms >= LCP_SLA_BUDGET_MS:
            self._inc_counter("lcp_sla_breaches_total")
            if enforce_lcp_sla:
                raise LcpSlaBreachError(lcp_ms, LCP_SLA_BUDGET_MS)
            return False
        return True

    def _load_owned_progress(self, principal: AuthPrincipal, progress_id: str) -> OnboardingProgressRecord:
        record = self._store.get_progress(progress_id)
        if record is None:
            raise ResourceNotFoundError(f"Onboarding progress '{progress_id}' not found")
        try:
            enforce_tenant_isolation(principal, record.tenant_id)
        except TenantIsolationError:
            self._inc_counter("tenant_idor_blocked_total")
            raise
        return record

    def _check_idempotency(
        self,
        *,
        tenant_id: str,
        idempotency_key: str | None,
        operation: str,
        progress_id: str | None,
        payload: dict[str, Any],
    ) -> tuple[str | None, OnboardingProgressRecord | None]:
        if not idempotency_key:
            return None, None
        request_hash = compute_sha256_hex(
            canonical_json(
                {
                    "operation": operation,
                    "progress_id": progress_id,
                    "payload": payload,
                }
            )
        )
        existing = self._store.get_idempotency_record(tenant_id, idempotency_key)
        if existing is None:
            return request_hash, None
        stored_hash, stored_response = existing
        if stored_hash != request_hash:
            self._inc_counter("idempotency_conflicts_total")
            raise IdempotencyConflictError(idempotency_key)
        self._inc_counter("idempotency_replays_total")
        return request_hash, OnboardingProgressRecord.model_validate(stored_response)

    def _append_audit_and_event(
        self,
        *,
        record: OnboardingProgressRecord,
        actor: str,
        action: str,
        from_stage: OnboardingStage | None,
        to_stage: OnboardingStage,
        lcp_ms: float,
        event_data: dict[str, Any],
    ) -> None:
        existing_entries = self._store.list_audit_entries(record.progress_id)
        sequence = len(existing_entries) + 1
        prev_hash = existing_entries[-1].entry_hash if existing_entries else GENESIS_AUDIT_HASH
        timestamp = utc_now_iso()
        payload_hash = compute_sha256_hex(canonical_json(event_data))
        entry_hash = compute_audit_entry_hash(
            sequence=sequence,
            tenant_id=record.tenant_id,
            progress_id=record.progress_id,
            actor=actor,
            action=action,
            from_stage=from_stage,
            to_stage=to_stage,
            lcp_ms=lcp_ms,
            timestamp=timestamp,
            payload_hash=payload_hash,
            prev_hash=prev_hash,
        )
        audit_entry = AuditTrailEntry(
            entry_id=f"aud-{uuid.uuid4().hex[:16]}",
            sequence=sequence,
            tenant_id=record.tenant_id,
            progress_id=record.progress_id,
            actor=actor,
            action=action,
            from_stage=from_stage,
            to_stage=to_stage,
            lcp_ms=lcp_ms,
            timestamp=timestamp,
            payload_hash=payload_hash,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )
        self._store.append_audit_entry(audit_entry)

        event = CloudEventEnvelope(
            id=f"evt-{uuid.uuid4().hex[:16]}",
            source=CLOUDEVENT_SOURCE,
            type=CLOUDEVENT_TYPE,
            subject=record.progress_id,
            time=timestamp,
            tenantid=record.tenant_id,
            featureid=FEATURE_ID,
            data={
                "action": action,
                "progress_id": record.progress_id,
                "from_stage": from_stage.value if from_stage is not None else None,
                "to_stage": to_stage.value,
                "lcp_ms": lcp_ms,
                "lcp_sla_compliant": record.lcp_sla_compliant,
                "degraded_mode": record.degraded_mode,
                "audit_entry_hash": entry_hash,
                **event_data,
            },
        )
        self._store.append_event(event)

    def _assert_transition(self, current: OnboardingStage, target: OnboardingStage) -> None:
        if not is_valid_transition(current, target):
            self._inc_counter("invalid_transitions_total")
            raise InvalidStageTransitionError(current, target)

    def list_templates(
        self,
        principal: AuthPrincipal,
        *,
        category: TemplateCategory | None = None,
    ) -> dict[str, Any]:
        require_role(principal, Role.VIEWER)
        templates, degraded, reason = self._gateway.list_templates(category=category)
        if degraded:
            self._inc_counter("degraded_fallbacks_total")
            self._degraded_active = True
        return {
            "feature_id": FEATURE_ID,
            "degraded_mode": degraded,
            "fallback_reason": reason,
            "templates": [tpl.model_dump() for tpl in templates],
        }

    def list_progress(self, principal: AuthPrincipal) -> list[OnboardingProgressRecord]:
        require_role(principal, Role.VIEWER)
        return self._store.list_progress(principal.tenant_id)

    def get_progress(self, principal: AuthPrincipal, progress_id: str) -> OnboardingProgressRecord:
        require_role(principal, Role.VIEWER)
        return self._load_owned_progress(principal, progress_id)

    def start_onboarding(
        self,
        principal: AuthPrincipal,
        request: StartOnboardingRequest,
        *,
        idempotency_key: str | None = None,
    ) -> OnboardingProgressRecord:
        require_role(principal, Role.EDITOR)
        request_hash, cached = self._check_idempotency(
            tenant_id=principal.tenant_id,
            idempotency_key=idempotency_key,
            operation="start_onboarding",
            progress_id=None,
            payload=request.model_dump(),
        )
        if cached is not None:
            return cached

        sla_ok = self._check_lcp_budget(lcp_ms=request.lcp_ms, enforce_lcp_sla=request.enforce_lcp_sla)
        now = utc_now_iso()
        record = OnboardingProgressRecord(
            progress_id=f"onb-{uuid.uuid4().hex[:16]}",
            tenant_id=principal.tenant_id,
            owner_subject=principal.subject,
            workspace_name=request.workspace_name.strip(),
            stage=OnboardingStage.STARTED,
            lcp_samples_ms=[request.lcp_ms],
            max_lcp_ms=request.lcp_ms,
            lcp_sla_compliant=sla_ok,
            metadata=dict(request.metadata),
            created_at=now,
            updated_at=now,
            version=1,
        )
        self._store.save_progress(record)
        self._append_audit_and_event(
            record=record,
            actor=principal.subject,
            action="onboarding.started",
            from_stage=None,
            to_stage=OnboardingStage.STARTED,
            lcp_ms=request.lcp_ms,
            event_data={"workspace_name": record.workspace_name},
        )
        if idempotency_key and request_hash:
            self._store.save_idempotency_record(
                principal.tenant_id,
                idempotency_key,
                request_hash,
                record.model_dump(),
            )
        self._inc_counter("onboarding_started_total")
        return record

    def connect_source(
        self,
        principal: AuthPrincipal,
        progress_id: str,
        request: ConnectSourceRequest,
        *,
        idempotency_key: str | None = None,
    ) -> OnboardingProgressRecord:
        require_role(principal, Role.EDITOR)
        record = self._load_owned_progress(principal, progress_id)
        request_hash, cached = self._check_idempotency(
            tenant_id=principal.tenant_id,
            idempotency_key=idempotency_key,
            operation="connect_source",
            progress_id=progress_id,
            payload=request.model_dump(),
        )
        if cached is not None:
            return cached

        self._assert_transition(record.stage, OnboardingStage.SOURCE_CONNECTED)
        sla_ok = self._check_lcp_budget(lcp_ms=request.lcp_ms, enforce_lcp_sla=request.enforce_lcp_sla)

        ast, degraded, reason = self._gateway.parse_source(
            source_format=request.source_format,
            source_name=request.source_name,
            raw_content=request.raw_content,
        )
        if degraded:
            self._inc_counter("degraded_fallbacks_total")
            self._degraded_active = True

        samples = [*record.lcp_samples_ms, request.lcp_ms]
        max_lcp = max(samples)
        prev_stage = record.stage
        updated = record.model_copy(
            update={
                "stage": OnboardingStage.SOURCE_CONNECTED,
                "source_format": request.source_format,
                "source_name": request.source_name,
                "imported_ast": ast,
                "lcp_samples_ms": samples,
                "max_lcp_ms": max_lcp,
                "lcp_sla_compliant": record.lcp_sla_compliant and sla_ok and max_lcp < LCP_SLA_BUDGET_MS,
                "degraded_mode": record.degraded_mode or degraded,
                "fallback_reason": reason or record.fallback_reason,
                "updated_at": utc_now_iso(),
                "version": record.version + 1,
            }
        )
        self._store.save_progress(updated)
        self._append_audit_and_event(
            record=updated,
            actor=principal.subject,
            action="onboarding.source_connected",
            from_stage=prev_stage,
            to_stage=OnboardingStage.SOURCE_CONNECTED,
            lcp_ms=request.lcp_ms,
            event_data={
                "source_format": request.source_format.value,
                "source_name": request.source_name,
                "block_count": len(ast.blocks),
                "content_sha256": ast.content_sha256,
                "stripped_unsafe_tokens": ast.stripped_unsafe_tokens,
            },
        )
        if idempotency_key and request_hash:
            self._store.save_idempotency_record(
                principal.tenant_id,
                idempotency_key,
                request_hash,
                updated.model_dump(),
            )
        self._inc_counter("sources_connected_total")
        return updated

    def select_template(
        self,
        principal: AuthPrincipal,
        progress_id: str,
        request: SelectTemplateRequest,
        *,
        idempotency_key: str | None = None,
    ) -> OnboardingProgressRecord:
        require_role(principal, Role.EDITOR)
        record = self._load_owned_progress(principal, progress_id)
        request_hash, cached = self._check_idempotency(
            tenant_id=principal.tenant_id,
            idempotency_key=idempotency_key,
            operation="select_template",
            progress_id=progress_id,
            payload=request.model_dump(),
        )
        if cached is not None:
            return cached

        self._assert_transition(record.stage, OnboardingStage.TEMPLATE_SELECTED)
        sla_ok = self._check_lcp_budget(lcp_ms=request.lcp_ms, enforce_lcp_sla=request.enforce_lcp_sla)

        templates, degraded, reason = self._gateway.list_templates()
        if degraded:
            self._inc_counter("degraded_fallbacks_total")
            self._degraded_active = True

        template_ids = {tpl.template_id for tpl in templates}
        if request.template_id not in template_ids:
            raise ResourceNotFoundError(f"Interactive template '{request.template_id}' not found")

        instantiated = self._gateway.local_catalog.instantiate_template(
            template_id=request.template_id,
            variables=request.template_variables,
            workspace_name=record.workspace_name,
        )
        samples = [*record.lcp_samples_ms, request.lcp_ms]
        max_lcp = max(samples)
        prev_stage = record.stage
        updated = record.model_copy(
            update={
                "stage": OnboardingStage.TEMPLATE_SELECTED,
                "selected_template_id": request.template_id,
                "instantiated_template_blocks": instantiated,
                "lcp_samples_ms": samples,
                "max_lcp_ms": max_lcp,
                "lcp_sla_compliant": record.lcp_sla_compliant and sla_ok and max_lcp < LCP_SLA_BUDGET_MS,
                "degraded_mode": record.degraded_mode or degraded,
                "fallback_reason": reason or record.fallback_reason,
                "updated_at": utc_now_iso(),
                "version": record.version + 1,
            }
        )
        self._store.save_progress(updated)
        self._append_audit_and_event(
            record=updated,
            actor=principal.subject,
            action="onboarding.template_selected",
            from_stage=prev_stage,
            to_stage=OnboardingStage.TEMPLATE_SELECTED,
            lcp_ms=request.lcp_ms,
            event_data={
                "template_id": request.template_id,
                "instantiated_block_count": len(instantiated),
            },
        )
        if idempotency_key and request_hash:
            self._store.save_idempotency_record(
                principal.tenant_id,
                idempotency_key,
                request_hash,
                updated.model_dump(),
            )
        self._inc_counter("templates_selected_total")
        return updated

    def execute_import(
        self,
        principal: AuthPrincipal,
        progress_id: str,
        request: ExecuteImportRequest,
        *,
        idempotency_key: str | None = None,
    ) -> OnboardingProgressRecord:
        require_role(principal, Role.EDITOR)
        record = self._load_owned_progress(principal, progress_id)
        request_hash, cached = self._check_idempotency(
            tenant_id=principal.tenant_id,
            idempotency_key=idempotency_key,
            operation="execute_import",
            progress_id=progress_id,
            payload=request.model_dump(),
        )
        if cached is not None:
            return cached

        self._assert_transition(record.stage, OnboardingStage.IMPORTED)
        sla_ok = self._check_lcp_budget(lcp_ms=request.lcp_ms, enforce_lcp_sla=request.enforce_lcp_sla)

        source_blocks = list(record.imported_ast.blocks) if record.imported_ast is not None else []
        merged = (
            [*record.instantiated_template_blocks, *source_blocks] if request.merge_with_template else source_blocks
        )
        samples = [*record.lcp_samples_ms, request.lcp_ms]
        max_lcp = max(samples)
        prev_stage = record.stage
        updated = record.model_copy(
            update={
                "stage": OnboardingStage.IMPORTED,
                "target_space": request.target_space,
                "merged_blocks": merged,
                "lcp_samples_ms": samples,
                "max_lcp_ms": max_lcp,
                "lcp_sla_compliant": record.lcp_sla_compliant and sla_ok and max_lcp < LCP_SLA_BUDGET_MS,
                "updated_at": utc_now_iso(),
                "version": record.version + 1,
            }
        )
        self._store.save_progress(updated)
        self._append_audit_and_event(
            record=updated,
            actor=principal.subject,
            action="onboarding.imported",
            from_stage=prev_stage,
            to_stage=OnboardingStage.IMPORTED,
            lcp_ms=request.lcp_ms,
            event_data={
                "target_space": request.target_space,
                "merged_block_count": len(merged),
                "merge_with_template": request.merge_with_template,
            },
        )
        if idempotency_key and request_hash:
            self._store.save_idempotency_record(
                principal.tenant_id,
                idempotency_key,
                request_hash,
                updated.model_dump(),
            )
        self._inc_counter("imports_completed_total")
        return updated

    def activate_workspace(
        self,
        principal: AuthPrincipal,
        progress_id: str,
        request: ActivateWorkspaceRequest,
        *,
        idempotency_key: str | None = None,
    ) -> OnboardingProgressRecord:
        require_role(principal, Role.EDITOR)
        record = self._load_owned_progress(principal, progress_id)
        request_hash, cached = self._check_idempotency(
            tenant_id=principal.tenant_id,
            idempotency_key=idempotency_key,
            operation="activate_workspace",
            progress_id=progress_id,
            payload=request.model_dump(),
        )
        if cached is not None:
            return cached

        self._assert_transition(record.stage, OnboardingStage.ACTIVATED)
        sla_ok = self._check_lcp_budget(lcp_ms=request.lcp_ms, enforce_lcp_sla=request.enforce_lcp_sla)

        samples = [*record.lcp_samples_ms, request.lcp_ms]
        max_lcp = max(samples)
        prev_stage = record.stage
        updated_meta = {**record.metadata, "guided_tour_enabled": request.enable_guided_tour}
        updated = record.model_copy(
            update={
                "stage": OnboardingStage.ACTIVATED,
                "lcp_samples_ms": samples,
                "max_lcp_ms": max_lcp,
                "lcp_sla_compliant": record.lcp_sla_compliant and sla_ok and max_lcp < LCP_SLA_BUDGET_MS,
                "metadata": updated_meta,
                "updated_at": utc_now_iso(),
                "version": record.version + 1,
            }
        )
        self._store.save_progress(updated)
        self._append_audit_and_event(
            record=updated,
            actor=principal.subject,
            action="onboarding.activated",
            from_stage=prev_stage,
            to_stage=OnboardingStage.ACTIVATED,
            lcp_ms=request.lcp_ms,
            event_data={
                "enable_guided_tour": request.enable_guided_tour,
                "total_blocks": len(updated.merged_blocks),
            },
        )
        if idempotency_key and request_hash:
            self._store.save_idempotency_record(
                principal.tenant_id,
                idempotency_key,
                request_hash,
                updated.model_dump(),
            )
        self._inc_counter("workspaces_activated_total")
        return updated

    def transition_stage(
        self,
        principal: AuthPrincipal,
        progress_id: str,
        request: TransitionRequest,
        *,
        idempotency_key: str | None = None,
    ) -> OnboardingProgressRecord:
        require_role(principal, Role.EDITOR)
        record = self._load_owned_progress(principal, progress_id)
        self._assert_transition(record.stage, request.target_stage)

        if request.target_stage == OnboardingStage.SOURCE_CONNECTED:
            if request.source_format is None or not request.source_name or not request.raw_content:
                raise PayloadValidationError(
                    "source_format, source_name, and raw_content are required for SOURCE_CONNECTED"
                )
            return self.connect_source(
                principal,
                progress_id,
                ConnectSourceRequest(
                    source_format=request.source_format,
                    source_name=request.source_name,
                    raw_content=request.raw_content,
                    lcp_ms=request.lcp_ms,
                    enforce_lcp_sla=request.enforce_lcp_sla,
                ),
                idempotency_key=idempotency_key,
            )
        if request.target_stage == OnboardingStage.TEMPLATE_SELECTED:
            if not request.template_id:
                raise PayloadValidationError("template_id is required for TEMPLATE_SELECTED")
            return self.select_template(
                principal,
                progress_id,
                SelectTemplateRequest(
                    template_id=request.template_id,
                    template_variables=request.template_variables,
                    lcp_ms=request.lcp_ms,
                    enforce_lcp_sla=request.enforce_lcp_sla,
                ),
                idempotency_key=idempotency_key,
            )
        if request.target_stage == OnboardingStage.IMPORTED:
            return self.execute_import(
                principal,
                progress_id,
                ExecuteImportRequest(
                    target_space=request.target_space,
                    merge_with_template=request.merge_with_template,
                    lcp_ms=request.lcp_ms,
                    enforce_lcp_sla=request.enforce_lcp_sla,
                ),
                idempotency_key=idempotency_key,
            )
        return self.activate_workspace(
            principal,
            progress_id,
            ActivateWorkspaceRequest(
                lcp_ms=request.lcp_ms,
                enforce_lcp_sla=request.enforce_lcp_sla,
                enable_guided_tour=request.enable_guided_tour,
            ),
            idempotency_key=idempotency_key,
        )

    def list_audit_entries(self, principal: AuthPrincipal, progress_id: str) -> list[AuditTrailEntry]:
        require_role(principal, Role.VIEWER)
        self._load_owned_progress(principal, progress_id)
        return self._store.list_audit_entries(progress_id)

    def verify_audit_trail(self, principal: AuthPrincipal, progress_id: str) -> AuditVerificationReport:
        require_role(principal, Role.VIEWER)
        record = self._load_owned_progress(principal, progress_id)
        self._inc_counter("audit_verifications_total")
        entries = self._store.list_audit_entries(progress_id)
        expected_prev = GENESIS_AUDIT_HASH

        for idx, entry in enumerate(entries, start=1):
            if entry.sequence != idx:
                return AuditVerificationReport(
                    progress_id=progress_id,
                    tenant_id=record.tenant_id,
                    valid=False,
                    checked_entries=idx,
                    broken_at_sequence=entry.sequence,
                    reason=f"Sequence gap detected: expected {idx}, got {entry.sequence}",
                )
            if entry.prev_hash != expected_prev:
                return AuditVerificationReport(
                    progress_id=progress_id,
                    tenant_id=record.tenant_id,
                    valid=False,
                    checked_entries=idx,
                    broken_at_sequence=entry.sequence,
                    reason="Previous hash chain link mismatch",
                )
            recomputed = compute_audit_entry_hash(
                sequence=entry.sequence,
                tenant_id=entry.tenant_id,
                progress_id=entry.progress_id,
                actor=entry.actor,
                action=entry.action,
                from_stage=entry.from_stage,
                to_stage=entry.to_stage,
                lcp_ms=entry.lcp_ms,
                timestamp=entry.timestamp,
                payload_hash=entry.payload_hash,
                prev_hash=entry.prev_hash,
            )
            if entry.entry_hash != recomputed:
                return AuditVerificationReport(
                    progress_id=progress_id,
                    tenant_id=record.tenant_id,
                    valid=False,
                    checked_entries=idx,
                    broken_at_sequence=entry.sequence,
                    reason="Entry SHA-256 digest verification failed",
                )
            expected_prev = entry.entry_hash

        return AuditVerificationReport(
            progress_id=progress_id,
            tenant_id=record.tenant_id,
            valid=True,
            checked_entries=len(entries),
        )

    def list_events(
        self,
        principal: AuthPrincipal,
        *,
        progress_id: str | None = None,
    ) -> list[CloudEventEnvelope]:
        require_role(principal, Role.VIEWER)
        if progress_id is not None:
            self._load_owned_progress(principal, progress_id)
        return self._store.list_events(principal.tenant_id, progress_id=progress_id)

    def format_sse_stream(
        self,
        principal: AuthPrincipal,
        *,
        progress_id: str | None = None,
    ) -> str:
        events = self.list_events(principal, progress_id=progress_id)
        chunks: list[str] = []
        for evt in events:
            chunks.append(f"id: {evt.id}\nevent: {evt.type}\ndata: {evt.model_dump_json()}\n\n")
        if not chunks:
            return ": keep-alive\n\n"
        return "".join(chunks)

    def get_metrics_snapshot(self, principal: AuthPrincipal) -> OtelMetricsSnapshot:
        require_role(principal, Role.VIEWER)
        with self._metrics_lock:
            samples = sorted(self._lcp_samples)
            counters = dict(self._counters)
            degraded_gauge = 1.0 if self._degraded_active else 0.0

        if samples:
            p95_idx = min(len(samples) - 1, max(0, int(len(samples) * 0.95) - 1))
            lcp_hist: dict[str, float] = {
                "count": float(len(samples)),
                "min": samples[0],
                "max": samples[-1],
                "avg": round(sum(samples) / len(samples), 2),
                "p95": samples[p95_idx],
            }
        else:
            lcp_hist = {"count": 0.0, "min": 0.0, "max": 0.0, "avg": 0.0, "p95": 0.0}

        return OtelMetricsSnapshot(
            generated_at=utc_now_iso(),
            counters=counters,
            gauges={
                "lcp_sla_budget_ms": LCP_SLA_BUDGET_MS,
                "degraded_mode_active": degraded_gauge,
            },
            histograms={"lcp_ms": lcp_hist},
        )
