from __future__ import annotations

import json
import math
import time
import uuid
import threading
from collections import deque
from typing import Any

from .auth import AuthTokenManager, Permission, Principal, enforce_permission, enforce_tenant_access
from .contracts import (
    CLOUDEVENT_SOURCE,
    CLOUDEVENT_SPECVERSION,
    CLOUDEVENT_TYPE,
    FEATURE_ID,
    OWNER_ID,
    WIDGET_RENDER_P95_SLA_MS,
    AuditEntry,
    AuditVerificationReport,
    CloudEventEnvelope,
    EmbedTokenError,
    EmbedTokenMintRequest,
    EmbedTokenMintResponse,
    EmbedTokenVerifyRequest,
    EmbedTokenVerifyResponse,
    EngineHealthStatus,
    IdempotencyConflictError,
    MetricsSnapshot,
    NotFoundError,
    ReportScheduleCreateRequest,
    ReportScheduleRecord,
    ReportScheduleUpdateRequest,
    ScheduleStatus,
    TenantIsolationError,
    WidgetRenderRequest,
    WidgetRenderResponse,
    utc_now,
)
from .r37_embedded_analytics_executive_dashboards_adapter import (
    EmbedJWTKeyProvider,
    R37BIEngineAdapter,
    SQLiteFallbackStateStore,
    compute_sha256_hex,
)


def _canonical_request_hash(payload: dict[str, Any]) -> str:
    return compute_sha256_hex(json.dumps(payload, separators=(",", ":"), sort_keys=True, default=str))


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = max(0, min(len(ordered) - 1, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return round(ordered[rank], 3)


class R37EmbeddedAnalyticsService:
    """Core service for R07-F23 R37 Embedded Analytics & Executive Dashboards."""

    def __init__(
        self,
        *,
        state_store: SQLiteFallbackStateStore | None = None,
        jwt_provider: EmbedJWTKeyProvider | None = None,
        bi_engine: R37BIEngineAdapter | None = None,
        auth_manager: AuthTokenManager | None = None,
    ) -> None:
        self.state_store = state_store or SQLiteFallbackStateStore(":memory:")
        self.jwt_provider = jwt_provider or EmbedJWTKeyProvider()
        self.bi_engine = bi_engine or R37BIEngineAdapter()
        self.auth_manager = auth_manager or AuthTokenManager("r07-f23-default-hmac-secret-key-2026")

        self._metrics_lock = threading.RLock()
        self._render_latencies_ms: deque[float] = deque(maxlen=500)
        self._events: deque[CloudEventEnvelope] = deque(maxlen=500)
        self._total_tokens_minted = 0
        self._total_tokens_verified = 0
        self._total_widgets_rendered = 0
        self._fallback_render_count = 0
        self._idempotency_hits = 0
        self._idempotency_conflicts = 0

    def _emit_cloud_event(
        self,
        *,
        tenant_id: str,
        subject: str,
        event_action: str,
        payload: dict[str, Any],
    ) -> CloudEventEnvelope:
        envelope = CloudEventEnvelope.model_validate(
            {
                "specversion": CLOUDEVENT_SPECVERSION,
                "id": f"ce_{uuid.uuid4().hex}",
                "source": CLOUDEVENT_SOURCE,
                "type": CLOUDEVENT_TYPE,
                "subject": subject,
                "time": utc_now(),
                "datacontenttype": "application/json",
                "tenantid": tenant_id,
                "data": {"action": event_action, **payload},
            }
        )
        with self._metrics_lock:
            self._events.append(envelope)
        return envelope

    def _check_idempotency(
        self,
        *,
        tenant_id: str,
        scope: str,
        idempotency_key: str | None,
        request_hash: str,
    ) -> dict[str, Any] | None:
        if not idempotency_key:
            return None
        existing = self.state_store.get_idempotency_record(
            tenant_id=tenant_id,
            scope=scope,
            idempotency_key=idempotency_key,
        )
        if existing is None:
            return None
        saved_hash, _status_code, saved_response = existing
        if saved_hash != request_hash:
            with self._metrics_lock:
                self._idempotency_conflicts += 1
            raise IdempotencyConflictError(
                f"Idempotency-Key '{idempotency_key}' was already used with a different request payload"
            )
        with self._metrics_lock:
            self._idempotency_hits += 1
        return saved_response

    def mint_embed_token(
        self,
        principal: Principal,
        request: EmbedTokenMintRequest,
        *,
        idempotency_key: str | None = None,
        now: int | None = None,
    ) -> EmbedTokenMintResponse:
        enforce_permission(principal, Permission.MINT_EMBED_JWT)
        req_hash = _canonical_request_hash(request.model_dump(mode="json"))
        cached = self._check_idempotency(
            tenant_id=principal.tenant_id,
            scope="mint_embed_token",
            idempotency_key=idempotency_key,
            request_hash=req_hash,
        )
        if cached is not None:
            return EmbedTokenMintResponse.model_validate(cached)

        response = self.jwt_provider.mint_token(
            tenant_id=principal.tenant_id,
            actor_subject=principal.subject,
            request=request,
            now=now,
        )
        with self._metrics_lock:
            self._total_tokens_minted += 1

        response_dict = response.model_dump(mode="json")
        if idempotency_key:
            self.state_store.save_idempotency_record(
                tenant_id=principal.tenant_id,
                scope="mint_embed_token",
                idempotency_key=idempotency_key,
                request_hash=req_hash,
                status_code=201,
                response_payload=response_dict,
            )

        self.state_store.append_audit_entry(
            tenant_id=principal.tenant_id,
            actor_id=principal.subject,
            action="embed_token.minted",
            resource_id=response.claims.jti,
            payload={
                "dashboard_id": request.dashboard_id,
                "allowed_widget_ids": request.allowed_widget_ids,
                "algorithm": response.algorithm.value,
                "kid": response.kid,
                "ttl_seconds": response.ttl_seconds,
            },
        )
        self._emit_cloud_event(
            tenant_id=principal.tenant_id,
            subject=f"embed_token/{response.claims.jti}",
            event_action="embed_token.minted",
            payload={
                "jti": response.claims.jti,
                "dashboard_id": request.dashboard_id,
                "kid": response.kid,
                "algorithm": response.algorithm.value,
            },
        )
        return response

    def verify_embed_token(
        self,
        principal: Principal,
        request: EmbedTokenVerifyRequest,
        *,
        now: int | None = None,
    ) -> EmbedTokenVerifyResponse:
        enforce_permission(principal, Permission.READ_DASHBOARD)
        result = self.jwt_provider.verify_token(
            request.token,
            expected_tenant_id=principal.tenant_id,
            expected_dashboard_id=request.expected_dashboard_id,
            required_widget_id=request.required_widget_id,
            now=now,
        )
        with self._metrics_lock:
            self._total_tokens_verified += 1
        self.state_store.append_audit_entry(
            tenant_id=principal.tenant_id,
            actor_id=principal.subject,
            action="embed_token.verified",
            resource_id=result.claims.jti if result.claims else "invalid_token",
            payload={"valid": result.valid, "reason": result.reason},
        )
        return result

    def create_report_schedule(
        self,
        principal: Principal,
        request: ReportScheduleCreateRequest,
        *,
        idempotency_key: str | None = None,
    ) -> ReportScheduleRecord:
        enforce_permission(principal, Permission.MANAGE_SCHEDULES)
        req_hash = _canonical_request_hash(request.model_dump(mode="json"))
        cached = self._check_idempotency(
            tenant_id=principal.tenant_id,
            scope="create_report_schedule",
            idempotency_key=idempotency_key,
            request_hash=req_hash,
        )
        if cached is not None:
            return ReportScheduleRecord.model_validate(cached)

        now_dt = utc_now()
        schedule_id = f"sched_{uuid.uuid4().hex[:16]}"
        record = ReportScheduleRecord.model_validate(
            {
                "schedule_id": schedule_id,
                "tenant_id": principal.tenant_id,
                "owner_id": principal.subject,
                "name": request.name,
                "dashboard_id": request.dashboard_id,
                "widget_ids": list(request.widget_ids),
                "frequency": request.frequency.value,
                "cron_expression": request.cron_expression,
                "delivery_channel": request.delivery_channel.value,
                "recipients": list(request.recipients),
                "timezone": request.timezone,
                "status": ScheduleStatus.ACTIVE.value,
                "rls_workspace_id": request.rls_workspace_id,
                "metadata": dict(request.metadata),
                "degraded_mode": False,
                "created_at": now_dt,
                "updated_at": now_dt,
            }
        )

        synced = self.bi_engine.sync_schedule(record)
        if not synced:
            record = record.model_copy(update={"status": ScheduleStatus.DEGRADED, "degraded_mode": True})

        self.state_store.save_schedule(record)
        record_dict = record.model_dump(mode="json")

        if idempotency_key:
            self.state_store.save_idempotency_record(
                tenant_id=principal.tenant_id,
                scope="create_report_schedule",
                idempotency_key=idempotency_key,
                request_hash=req_hash,
                status_code=201,
                response_payload=record_dict,
            )

        self.state_store.append_audit_entry(
            tenant_id=principal.tenant_id,
            actor_id=principal.subject,
            action="report_schedule.created",
            resource_id=record.schedule_id,
            payload={
                "name": record.name,
                "dashboard_id": record.dashboard_id,
                "degraded_mode": record.degraded_mode,
            },
        )
        self._emit_cloud_event(
            tenant_id=principal.tenant_id,
            subject=f"schedule/{record.schedule_id}",
            event_action="report_schedule.created",
            payload={
                "schedule_id": record.schedule_id,
                "dashboard_id": record.dashboard_id,
                "status": record.status.value,
                "degraded_mode": record.degraded_mode,
            },
        )
        return record

    def list_report_schedules(self, principal: Principal) -> list[ReportScheduleRecord]:
        enforce_permission(principal, Permission.READ_DASHBOARD)
        return self.state_store.list_schedules(principal.tenant_id)

    def get_report_schedule(self, principal: Principal, schedule_id: str) -> ReportScheduleRecord:
        enforce_permission(principal, Permission.READ_DASHBOARD)
        record = self.state_store.get_schedule(schedule_id)
        if record is None:
            raise NotFoundError(f"Report schedule '{schedule_id}' not found")
        enforce_tenant_access(principal, record.tenant_id, resource_label="report schedule")
        return record

    def update_report_schedule(
        self,
        principal: Principal,
        schedule_id: str,
        request: ReportScheduleUpdateRequest,
    ) -> ReportScheduleRecord:
        enforce_permission(principal, Permission.MANAGE_SCHEDULES)
        existing = self.state_store.get_schedule(schedule_id)
        if existing is None:
            raise NotFoundError(f"Report schedule '{schedule_id}' not found")
        enforce_tenant_access(principal, existing.tenant_id, resource_label="report schedule")

        updates = request.model_dump(exclude_none=True)
        updates["updated_at"] = utc_now()
        updated = existing.model_copy(update=updates)
        synced = self.bi_engine.sync_schedule(updated)
        if not synced:
            updated = updated.model_copy(update={"status": ScheduleStatus.DEGRADED, "degraded_mode": True})

        self.state_store.save_schedule(updated)
        self.state_store.append_audit_entry(
            tenant_id=principal.tenant_id,
            actor_id=principal.subject,
            action="report_schedule.updated",
            resource_id=updated.schedule_id,
            payload={"updated_fields": sorted(updates.keys()), "degraded_mode": updated.degraded_mode},
        )
        self._emit_cloud_event(
            tenant_id=principal.tenant_id,
            subject=f"schedule/{updated.schedule_id}",
            event_action="report_schedule.updated",
            payload={"schedule_id": updated.schedule_id, "status": updated.status.value},
        )
        return updated

    def delete_report_schedule(self, principal: Principal, schedule_id: str) -> dict[str, Any]:
        enforce_permission(principal, Permission.MANAGE_SCHEDULES)
        existing = self.state_store.get_schedule(schedule_id)
        if existing is None:
            raise NotFoundError(f"Report schedule '{schedule_id}' not found")
        enforce_tenant_access(principal, existing.tenant_id, resource_label="report schedule")

        self.state_store.delete_schedule(schedule_id)
        self.state_store.append_audit_entry(
            tenant_id=principal.tenant_id,
            actor_id=principal.subject,
            action="report_schedule.deleted",
            resource_id=schedule_id,
            payload={"dashboard_id": existing.dashboard_id},
        )
        self._emit_cloud_event(
            tenant_id=principal.tenant_id,
            subject=f"schedule/{schedule_id}",
            event_action="report_schedule.deleted",
            payload={"schedule_id": schedule_id},
        )
        return {"deleted": True, "schedule_id": schedule_id}

    def render_widget(
        self,
        principal: Principal,
        request: WidgetRenderRequest,
        *,
        now: int | None = None,
    ) -> WidgetRenderResponse:
        enforce_permission(principal, Permission.RENDER_WIDGET)
        start = time.perf_counter()

        base_check = self.jwt_provider.verify_token(request.embed_token, now=now)
        if not base_check.valid or base_check.claims is None:
            raise EmbedTokenError(base_check.reason or "Invalid embed JWT", status_code=401)

        if base_check.claims.tenant_id != principal.tenant_id:
            raise TenantIsolationError(
                f"Embed JWT tenant '{base_check.claims.tenant_id}' does not match principal tenant "
                f"'{principal.tenant_id}'"
            )

        scoped_check = self.jwt_provider.verify_token(
            request.embed_token,
            expected_tenant_id=principal.tenant_id,
            expected_dashboard_id=request.dashboard_id,
            required_widget_id=request.widget_id,
            now=now,
        )
        if not scoped_check.valid or scoped_check.claims is None:
            raise EmbedTokenError(scoped_check.reason or "Widget not authorized by embed JWT", status_code=403)

        claims = scoped_check.claims
        served_from_fallback = False
        try:
            payload = self.bi_engine.render_widget(
                tenant_id=principal.tenant_id,
                dashboard_id=request.dashboard_id,
                widget_id=request.widget_id,
                widget_type=request.widget_type,
                rls=claims.rls,
                filters=request.filters,
            )
            self.state_store.put_cached_widget(
                tenant_id=principal.tenant_id,
                dashboard_id=request.dashboard_id,
                widget_id=request.widget_id,
                widget_type=request.widget_type,
                payload=payload,
            )
        except RuntimeError:
            served_from_fallback = True
            cached_payload = self.state_store.get_cached_widget(
                tenant_id=principal.tenant_id,
                dashboard_id=request.dashboard_id,
                widget_id=request.widget_id,
            )
            if cached_payload is not None:
                payload = {**cached_payload, "fallback_source": "sqlite_widget_cache"}
            else:
                payload = {
                    "engine": "local_degraded_fallback",
                    "fallback_source": "synthetic_empty_snapshot",
                    "tenant_id": principal.tenant_id,
                    "dashboard_id": request.dashboard_id,
                    "widget_id": request.widget_id,
                    "widget_type": request.widget_type.value,
                    "rls_applied": claims.rls.row_filter_expression,
                    "result": {"status": "degraded_cached_unavailable", "rows": []},
                }

        render_ms = round((time.perf_counter() - start) * 1000.0, 3)
        within_sla = render_ms < WIDGET_RENDER_P95_SLA_MS

        with self._metrics_lock:
            self._total_widgets_rendered += 1
            if served_from_fallback:
                self._fallback_render_count += 1
            self._render_latencies_ms.append(render_ms)

        render_id = f"rnd_{uuid.uuid4().hex[:16]}"
        response = WidgetRenderResponse.model_validate(
            {
                "render_id": render_id,
                "tenant_id": principal.tenant_id,
                "dashboard_id": request.dashboard_id,
                "widget_id": request.widget_id,
                "widget_type": request.widget_type.value,
                "render_ms": render_ms,
                "sla_target_ms": WIDGET_RENDER_P95_SLA_MS,
                "within_sla": within_sla,
                "served_from_fallback": served_from_fallback,
                "data": payload,
                "rendered_at": utc_now(),
            }
        )

        self.state_store.append_audit_entry(
            tenant_id=principal.tenant_id,
            actor_id=principal.subject,
            action="widget.rendered",
            resource_id=render_id,
            payload={
                "dashboard_id": request.dashboard_id,
                "widget_id": request.widget_id,
                "render_ms": render_ms,
                "served_from_fallback": served_from_fallback,
            },
        )
        self._emit_cloud_event(
            tenant_id=principal.tenant_id,
            subject=f"widget/{request.dashboard_id}/{request.widget_id}",
            event_action="widget.rendered",
            payload={
                "render_id": render_id,
                "render_ms": render_ms,
                "served_from_fallback": served_from_fallback,
            },
        )
        return response

    def list_audit_entries(self, principal: Principal, *, limit: int = 100) -> list[AuditEntry]:
        enforce_permission(principal, Permission.VERIFY_AUDIT)
        return self.state_store.list_audit_entries(tenant_id=principal.tenant_id, limit=limit)

    def verify_audit_chain(self, principal: Principal) -> AuditVerificationReport:
        enforce_permission(principal, Permission.VERIFY_AUDIT)
        return self.state_store.verify_audit_chain()

    def get_metrics_snapshot(self, principal: Principal) -> MetricsSnapshot:
        enforce_permission(principal, Permission.READ_METRICS)
        with self._metrics_lock:
            latencies = list(self._render_latencies_ms)
            p50 = _percentile(latencies, 50.0)
            p95 = _percentile(latencies, 95.0)
            audit_report = self.state_store.verify_audit_chain()
            return MetricsSnapshot.model_validate(
                {
                    "feature_id": FEATURE_ID,
                    "owner": OWNER_ID,
                    "engine_status": self.bi_engine.health_check().value,
                    "total_schedules": self.state_store.count_schedules(principal.tenant_id),
                    "total_tokens_minted": self._total_tokens_minted,
                    "total_tokens_verified": self._total_tokens_verified,
                    "total_widgets_rendered": self._total_widgets_rendered,
                    "fallback_render_count": self._fallback_render_count,
                    "p50_render_ms": p50,
                    "p95_render_ms": p95,
                    "sla_target_ms": WIDGET_RENDER_P95_SLA_MS,
                    "sla_compliant": p95 < WIDGET_RENDER_P95_SLA_MS,
                    "idempotency_hits": self._idempotency_hits,
                    "idempotency_conflicts": self._idempotency_conflicts,
                    "audit_chain_length": audit_report.total_entries,
                    "captured_at": utc_now(),
                }
            )

    def list_cloud_events(self, principal: Principal, *, limit: int = 50) -> list[CloudEventEnvelope]:
        enforce_permission(principal, Permission.READ_DASHBOARD)
        with self._metrics_lock:
            tenant_events = [evt for evt in self._events if evt.tenantid == principal.tenant_id]
        return tenant_events[-limit:]

    def stream_sse_events(self, principal: Principal, *, limit: int = 20) -> list[str]:
        events = self.list_cloud_events(principal, limit=limit)
        frames: list[str] = []
        for evt in events:
            data_json = json.dumps(evt.model_dump(mode="json"), separators=(",", ":"))
            frames.append(f"id: {evt.id}\nevent: {evt.type}\ndata: {data_json}\n\n")
        if not frames:
            heartbeat = json.dumps(
                {
                    "specversion": CLOUDEVENT_SPECVERSION,
                    "type": CLOUDEVENT_TYPE,
                    "tenantid": principal.tenant_id,
                    "status": "connected",
                    "engine_status": self.bi_engine.health_check().value,
                },
                separators=(",", ":"),
            )
            frames.append(f"event: {CLOUDEVENT_TYPE}\ndata: {heartbeat}\n\n")
        return frames

    def health_summary(self) -> dict[str, Any]:
        status: EngineHealthStatus = self.bi_engine.health_check()
        return {
            "feature_id": FEATURE_ID,
            "owner": OWNER_ID,
            "status": "ok" if status == EngineHealthStatus.HEALTHY else "degraded",
            "engine_status": status.value,
            "rs256_available": self.jwt_provider.rs256_available,
        }
