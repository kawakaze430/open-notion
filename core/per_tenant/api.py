from __future__ import annotations

import json
import uuid
import asyncio
import threading
from collections.abc import AsyncIterator, Iterator, Mapping
from contextlib import suppress
from typing import Any

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import ValidationError as PydanticValidationError

from core.per_tenant.auth import LocalRBACPolicy, Permission, Principal, extract_bearer_token
from core.per_tenant.per_tenant_ai_cost_margin_finops_adapter import (
    PerTenantFinOpsAdapter,
    RealtimeSessionHub,
    decode_binary_frame,
    encode_binary_frame,
)
from core.per_tenant.per_tenant_ai_cost_margin_finops_schema import (
    BASE_ROUTE_PATH,
    BINARY_FRAME_VERSION,
    MAX_PAYLOAD_BYTES,
    BinaryFrameDecodeError,
    BinaryFrameEnvelope,
    BinaryFrameType,
    FinOpsDeltaEntry,
    FinOpsError,
    FinOpsSyncRequest,
    ReconnectCatchupRequest,
    StateStatus,
    StateTransitionRequest,
    StructuredErrorEnvelope,
    TenantAuthorizationError,
)
from core.per_tenant.per_tenant_ai_cost_margin_finops_service import PerTenantFinOpsService

try:
    from django.core.exceptions import ImproperlyConfigured as _DjangoImproperlyConfigured
except ImportError:  # pragma: no cover

    class _DjangoImproperlyConfigured(Exception):  # type: ignore[no-redef]
        pass


try:
    from django.http import StreamingHttpResponse

    from drf_spectacular.utils import OpenApiParameter, extend_schema
    from rest_framework import (
        serializers,
        status as drf_status,
        viewsets,
    )
    from rest_framework.renderers import BaseRenderer, JSONRenderer
    from rest_framework.request import Request as DRFRequest
    from rest_framework.response import Response as DRFResponse

    DRF_AVAILABLE = True
except (ImportError, _DjangoImproperlyConfigured):
    DRF_AVAILABLE = False

_DEFAULT_LOCK = threading.RLock()
_DEFAULT_ADAPTER: PerTenantFinOpsAdapter | None = None
_DEFAULT_SERVICE: PerTenantFinOpsService | None = None
_DEFAULT_RBAC_POLICY: LocalRBACPolicy | None = None
_DEFAULT_SESSION_HUB: RealtimeSessionHub | None = None


def get_default_session_hub() -> RealtimeSessionHub:
    """Return the process-level default RealtimeSessionHub singleton."""
    global _DEFAULT_SESSION_HUB
    with _DEFAULT_LOCK:
        if _DEFAULT_SESSION_HUB is None:
            _DEFAULT_SESSION_HUB = RealtimeSessionHub()
        return _DEFAULT_SESSION_HUB


def get_default_service() -> PerTenantFinOpsService:
    """Return the process-level default PerTenantFinOpsService singleton wired with session_hub."""
    global _DEFAULT_ADAPTER, _DEFAULT_SERVICE
    with _DEFAULT_LOCK:
        if _DEFAULT_SERVICE is None:
            _DEFAULT_ADAPTER = PerTenantFinOpsAdapter()
            _DEFAULT_SERVICE = PerTenantFinOpsService(
                persistence=_DEFAULT_ADAPTER,
                session_hub=get_default_session_hub(),
            )
        return _DEFAULT_SERVICE


def get_default_rbac_policy() -> LocalRBACPolicy:
    """Return the process-level default LocalRBACPolicy singleton."""
    global _DEFAULT_RBAC_POLICY
    with _DEFAULT_LOCK:
        if _DEFAULT_RBAC_POLICY is None:
            _DEFAULT_RBAC_POLICY = LocalRBACPolicy()
        return _DEFAULT_RBAC_POLICY


def configure_default_runtime(
    *,
    service: PerTenantFinOpsService | None = None,
    rbac_policy: LocalRBACPolicy | None = None,
    session_hub: RealtimeSessionHub | None = None,
) -> None:
    """Override process-level default singletons (used for Django/ASGI wiring and tests)."""
    global _DEFAULT_RBAC_POLICY, _DEFAULT_SERVICE, _DEFAULT_SESSION_HUB
    with _DEFAULT_LOCK:
        if session_hub is not None:
            _DEFAULT_SESSION_HUB = session_hub
        if service is not None:
            _DEFAULT_SERVICE = service
        if rbac_policy is not None:
            _DEFAULT_RBAC_POLICY = rbac_policy


def _resolve_correlation_id(headers: Mapping[str, str]) -> str:
    for key, value in headers.items():
        if key.lower() == "x-correlation-id" and value.strip():
            return value.strip()
    return f"corr-{uuid.uuid4().hex[:16]}"


def _extract_header(headers: Mapping[str, str], target_name: str) -> str | None:
    target_lower = target_name.lower()
    for key, value in headers.items():
        if key.lower() == target_lower and value.strip():
            return value.strip()
    return None


def _validation_error_envelope(
    exc: PydanticValidationError,
    correlation_id: str,
) -> StructuredErrorEnvelope:
    """Build a JSON-safe 422 error envelope from a Pydantic v2 ValidationError."""
    return StructuredErrorEnvelope(
        code="OWN14_VALIDATION_ERROR",
        message="Request validation failed.",
        retryable=False,
        degraded_fallback_used=False,
        correlation_id=correlation_id,
        details={"errors": exc.errors(include_url=False, include_context=False)},
    )


def _finops_error_envelope(
    exc: FinOpsError,
    correlation_id: str,
) -> StructuredErrorEnvelope:
    envelope = exc.to_envelope()
    if not envelope.correlation_id and correlation_id:
        return envelope.model_copy(update={"correlation_id": correlation_id})
    return envelope


def _bad_request_envelope(
    message: str,
    correlation_id: str,
    *,
    code: str = "OWN14_BAD_REQUEST",
) -> StructuredErrorEnvelope:
    return StructuredErrorEnvelope(
        code=code,
        message=message,
        retryable=False,
        degraded_fallback_used=False,
        correlation_id=correlation_id,
    )


def _payload_too_large_envelope(size_bytes: int, correlation_id: str) -> StructuredErrorEnvelope:
    return StructuredErrorEnvelope(
        code="OWN14_PAYLOAD_TOO_LARGE",
        message=f"Payload size {size_bytes} bytes exceeds maximum allowed {MAX_PAYLOAD_BYTES} bytes.",
        retryable=False,
        degraded_fallback_used=False,
        correlation_id=correlation_id,
        details={"max_payload_bytes": MAX_PAYLOAD_BYTES, "received_bytes": size_bytes},
    )


def _sse_disabled_envelope(correlation_id: str) -> StructuredErrorEnvelope:
    return StructuredErrorEnvelope(
        code="OWN14_SSE_DISABLED",
        message="SSE streaming is disabled by feature flag.",
        retryable=False,
        degraded_fallback_used=False,
        correlation_id=correlation_id,
        details={"flag_key": "r07_f03_enable_sse_streaming"},
    )


def _invoke_service_healthz(
    service: PerTenantFinOpsService,
    session_hub: RealtimeSessionHub,
) -> dict[str, Any]:
    persistence = getattr(service, "_persistence", None)
    probe_fn = getattr(persistence, "healthz_probe", None)
    payload: dict[str, Any] = dict(probe_fn()) if callable(probe_fn) else {"status": "ok"}
    payload["active_ws_sessions"] = session_hub.active_session_count()
    return payload


def _wants_sse(headers: Mapping[str, str], query_params: Mapping[str, str]) -> bool:
    stream_param = query_params.get("stream", "").lower()
    if stream_param in {"1", "true", "yes"}:
        return True
    accept = _extract_header(headers, "accept")
    return accept is not None and "text/event-stream" in accept.lower()


def _authenticate_and_authorize(
    rbac: LocalRBACPolicy,
    headers: Mapping[str, str],
    required_permission: Permission,
    target_tenant_id: str | None,
    correlation_id: str,
    *,
    query_token: str | None = None,
) -> tuple[Principal, str]:
    raw_token = extract_bearer_token(headers) or (query_token.strip() if query_token else None)
    principal = rbac.authenticate(raw_token, correlation_id=correlation_id)
    resolved_tenant = target_tenant_id or _extract_header(headers, "x-tenant-id") or principal.tenant_id
    rbac.authorize(
        principal,
        required_permission=required_permission,
        target_tenant_id=resolved_tenant,
        correlation_id=correlation_id,
    )
    return principal, resolved_tenant


def _parse_ws_deltas(payload: Mapping[str, Any]) -> list[FinOpsDeltaEntry]:
    raw_items: list[Any]
    if "deltas" in payload and isinstance(payload["deltas"], list):
        raw_items = list(payload["deltas"])
    elif "delta" in payload and isinstance(payload["delta"], Mapping):
        raw_items = [payload["delta"]]
    elif "delta_id" in payload:
        raw_items = [payload]
    else:
        raise ValueError("DELTA_PUSH payload must include 'deltas', 'delta', or a single delta object.")
    if not raw_items:
        raise ValueError("DELTA_PUSH must contain at least one FinOpsDeltaEntry.")
    return [FinOpsDeltaEntry.model_validate(item) for item in raw_items]


if DRF_AVAILABLE:

    class ServerSentEventRenderer(BaseRenderer):
        """DRF renderer for text/event-stream Server-Sent Events responses."""

        media_type = "text/event-stream"
        format = "sse"
        charset = "utf-8"
        render_style = "text"

        def render(
            self,
            data: Any,
            accepted_media_type: str | None = None,
            renderer_context: dict[str, Any] | None = None,
        ) -> bytes:
            if data is None:
                return b""
            if isinstance(data, bytes):
                return data
            if isinstance(data, str):
                return data.encode(self.charset)
            return f"data: {json.dumps(data, separators=(',', ':'))}\n\n".encode(self.charset)

    class FinOpsDeltaEntrySerializer(serializers.Serializer[Any]):
        delta_id = serializers.CharField(help_text="Unique causal delta identifier.")
        node_id = serializers.CharField(help_text="Originating writer node identifier.")
        lamport_clock = serializers.IntegerField(min_value=1, help_text="Logical Lamport clock for this delta.")
        vector_clock = serializers.DictField(
            child=serializers.IntegerField(min_value=0),
            required=False,
            help_text="Causal vector clock mapping node IDs to counters.",
        )
        model_id = serializers.CharField(help_text="LLM model identifier (e.g. gpt-4o, claude-3-7-sonnet).")
        provider = serializers.CharField(required=False, help_text="AI inference provider name.")
        input_tokens = serializers.IntegerField(min_value=0, help_text="Total prompt/input tokens consumed.")
        output_tokens = serializers.IntegerField(min_value=0, help_text="Total completion/output tokens generated.")
        cost_usd = serializers.FloatField(min_value=0.0, help_text="Computed AI inference cost in USD.")
        revenue_usd = serializers.FloatField(min_value=0.0, help_text="Recognized revenue attributed in USD.")
        operation_type = serializers.CharField(required=False, help_text="AI workload operation type.")
        metadata = serializers.DictField(
            child=serializers.JSONField(),
            required=False,
            help_text="Additional delta metadata.",
        )

    class FinOpsSyncRequestSerializer(serializers.Serializer[Any]):
        schema_version = serializers.CharField(required=False, help_text="Schema version ('v2', '2.0', or '2.0.0').")
        sync_batch_id = serializers.CharField(help_text="Client-generated batch identifier for this sync.")
        deltas = serializers.ListField(
            child=FinOpsDeltaEntrySerializer(),
            help_text="Ordered or unordered batch of CRDT FinOps delta entries.",
        )
        client_vector_clock = serializers.DictField(
            child=serializers.IntegerField(min_value=0),
            required=False,
            help_text="Client causal vector clock snapshot.",
        )
        force_compact = serializers.BooleanField(required=False, help_text="Force immediate snapshot compaction.")
        stream = serializers.BooleanField(required=False, help_text="Request SSE progress streaming.")

    class ModelCostBreakdownSerializer(serializers.Serializer[Any]):
        model_id = serializers.CharField(help_text="LLM model identifier.")
        provider = serializers.CharField(help_text="AI provider name.")
        delta_count = serializers.IntegerField(help_text="Total deltas aggregated for this model.")
        input_tokens = serializers.IntegerField(help_text="Total input tokens for this model.")
        output_tokens = serializers.IntegerField(help_text="Total output tokens for this model.")
        cost_usd = serializers.FloatField(help_text="Total cost in USD for this model.")
        revenue_usd = serializers.FloatField(help_text="Total revenue in USD for this model.")
        gross_margin_usd = serializers.FloatField(help_text="Gross margin in USD for this model.")
        gross_margin_pct = serializers.FloatField(help_text="Gross margin percentage for this model.")

    class FinOpsCompactedSnapshotSerializer(serializers.Serializer[Any]):
        tenant_id = serializers.CharField(help_text="Tenant identifier for this compacted snapshot.")
        lamport_clock = serializers.IntegerField(help_text="Highest Lamport clock included in the snapshot.")
        vector_clock = serializers.DictField(
            child=serializers.IntegerField(),
            help_text="Merged vector clock across all records in the snapshot.",
        )
        total_deltas_applied = serializers.IntegerField(help_text="Total CRDT deltas applied for this tenant.")
        compacted_delta_count = serializers.IntegerField(help_text="Number of compacted deltas folded into base.")
        total_input_tokens = serializers.IntegerField(help_text="Aggregated input tokens.")
        total_output_tokens = serializers.IntegerField(help_text="Aggregated output tokens.")
        total_cost_usd = serializers.FloatField(help_text="Aggregated AI inference cost in USD.")
        total_revenue_usd = serializers.FloatField(help_text="Aggregated tenant revenue in USD.")
        gross_margin_usd = serializers.FloatField(help_text="Aggregated gross margin in USD.")
        gross_margin_pct = serializers.FloatField(help_text="Aggregated gross margin percentage.")
        per_model_breakdown = serializers.ListField(
            child=ModelCostBreakdownSerializer(),
            help_text="Per-model cost and margin attribution breakdown.",
        )
        snapshot_checksum = serializers.CharField(help_text="SHA-256 deterministic snapshot checksum.")

    class StateTransitionRecordSerializer(serializers.Serializer[Any]):
        from_status = serializers.ChoiceField(
            choices=[status.value for status in StateStatus],
            allow_null=True,
            help_text="Previous lifecycle status before transition.",
        )
        to_status = serializers.ChoiceField(
            choices=[status.value for status in StateStatus],
            help_text="New lifecycle status after transition.",
        )
        timestamp = serializers.CharField(help_text="UTC ISO-8601 transition timestamp.")
        previous_audit_checksum = serializers.CharField(help_text="Audit checksum prior to transition.")
        audit_checksum = serializers.CharField(help_text="Audit checksum after transition.")
        reason = serializers.CharField(required=False, allow_blank=True, help_text="Transition audit reason.")

    class DomainEventEnvelopeSerializer(serializers.Serializer[Any]):
        event_id = serializers.CharField(help_text="Unique domain event identifier.")
        event_type = serializers.CharField(help_text="CloudEvents-style domain event type.")
        spec_version = serializers.CharField(help_text="Domain event specification version.")
        tenant_id = serializers.CharField(help_text="Tenant identifier.")
        record_id = serializers.CharField(help_text="Associated FinOps state record identifier.")
        correlation_id = serializers.CharField(help_text="Distributed tracing correlation identifier.")
        occurred_at = serializers.CharField(help_text="UTC ISO-8601 occurrence timestamp.")
        payload = serializers.DictField(help_text="Domain event payload.")

    class FinOpsSyncResponseSerializer(serializers.Serializer[Any]):
        id = serializers.CharField(help_text="Unique FinOps state record identifier.")
        tenant_id = serializers.CharField(help_text="Tenant identifier owning this record.")
        idempotency_key = serializers.CharField(help_text="Idempotency key bound to this record.")
        status = serializers.ChoiceField(
            choices=[status.value for status in StateStatus],
            help_text="Current lifecycle status of the FinOps state record.",
        )
        audit_checksum = serializers.CharField(help_text="Chained SHA-256 audit log checksum.")
        previous_audit_checksum = serializers.CharField(help_text="Previous audit chain checksum.")
        version = serializers.IntegerField(help_text="Monotonic record version.")
        lamport_clock = serializers.IntegerField(help_text="Logical Lamport clock value.")
        vector_clock = serializers.DictField(
            child=serializers.IntegerField(),
            help_text="Causal vector clock mapping node IDs to counters.",
        )
        idempotent_replay = serializers.BooleanField(help_text="True if served from an existing idempotent record.")
        degraded_fallback_used = serializers.BooleanField(help_text="True if persisted via SQLite fallback.")
        correlation_id = serializers.CharField(help_text="Distributed tracing correlation identifier.")
        snapshot = FinOpsCompactedSnapshotSerializer(help_text="Compacted FinOps cost and margin snapshot.")
        transitions = serializers.ListField(
            child=StateTransitionRecordSerializer(),
            help_text="Ordered history of state transitions.",
        )
        domain_event = DomainEventEnvelopeSerializer(help_text="Emitted domain event envelope.")

    class StateTransitionRequestSerializer(serializers.Serializer[Any]):
        target_status = serializers.ChoiceField(
            choices=[status.value for status in StateStatus],
            help_text="Target lifecycle status for the FinOps state record.",
        )
        reason = serializers.CharField(
            required=False,
            allow_blank=True,
            help_text="Audit reason explaining the state transition.",
        )

    class ReconnectCatchupRequestSerializer(serializers.Serializer[Any]):
        since_lamport = serializers.IntegerField(
            min_value=0,
            required=False,
            help_text="Last Lamport clock observed by the reconnecting client.",
        )
        client_vector_clock = serializers.DictField(
            child=serializers.IntegerField(min_value=0),
            required=False,
            help_text="Client causal vector clock.",
        )
        limit = serializers.IntegerField(
            min_value=1,
            max_value=2000,
            required=False,
            help_text="Maximum number of missed deltas to return.",
        )

    class ReconnectCatchupResponseSerializer(serializers.Serializer[Any]):
        tenant_id = serializers.CharField(help_text="Tenant identifier.")
        from_lamport = serializers.IntegerField(help_text="Requested baseline Lamport clock.")
        current_lamport = serializers.IntegerField(help_text="Latest Lamport clock on the server.")
        vector_clock = serializers.DictField(
            child=serializers.IntegerField(),
            help_text="Current tenant vector clock.",
        )
        missed_deltas = serializers.ListField(
            child=FinOpsDeltaEntrySerializer(),
            help_text="Ordered missed deltas since the requested Lamport clock.",
        )
        snapshot = FinOpsCompactedSnapshotSerializer(help_text="Current compacted tenant snapshot.")
        catchup_complete = serializers.BooleanField(help_text="True when no additional missed deltas remain.")

    class RecordListResponseSerializer(serializers.Serializer[Any]):
        items = serializers.ListField(
            child=FinOpsSyncResponseSerializer(),
            help_text="Tenant-scoped FinOps state records.",
        )
        count = serializers.IntegerField(help_text="Number of returned records.")

    class HealthzResponseSerializer(serializers.Serializer[Any]):
        status = serializers.CharField(help_text="Overall health status ('ok' or 'degraded').")
        circuit_state = serializers.CharField(help_text="Current primary persistence circuit breaker state.")
        active_ws_sessions = serializers.IntegerField(help_text="Number of active binary WebSocket sessions.")

    class StructuredErrorEnvelopeSerializer(serializers.Serializer[Any]):
        code = serializers.CharField(help_text="Stable machine-readable error code.")
        message = serializers.CharField(help_text="Human-readable error description.")
        retryable = serializers.BooleanField(help_text="Whether the caller may safely retry the request.")
        degraded_fallback_used = serializers.BooleanField(help_text="Whether SQLite fallback was active.")
        correlation_id = serializers.CharField(help_text="Request correlation identifier.")
        details = serializers.DictField(required=False, help_text="Optional structured error details.")

    class PerTenantFinOpsViewSet(viewsets.ViewSet):
        """Django REST Framework ViewSet for R07-F03 Per-Tenant AI Cost & Margin FinOps."""

        renderer_classes = [JSONRenderer, ServerSentEventRenderer]
        authentication_classes: list[Any] = []
        permission_classes: list[Any] = []

        def _get_service(self) -> PerTenantFinOpsService:
            return get_default_service()

        def _get_rbac(self) -> LocalRBACPolicy:
            return get_default_rbac_policy()

        def _get_hub(self) -> RealtimeSessionHub:
            return get_default_session_hub()

        def _drf_headers(self, request: DRFRequest) -> dict[str, str]:
            return {str(k): str(v) for k, v in request.headers.items()}

        @extend_schema(
            operation_id="r07_f03_finops_create",
            request=FinOpsSyncRequestSerializer,
            responses={
                201: FinOpsSyncResponseSerializer,
                200: FinOpsSyncResponseSerializer,
                400: StructuredErrorEnvelopeSerializer,
                401: StructuredErrorEnvelopeSerializer,
                403: StructuredErrorEnvelopeSerializer,
                409: StructuredErrorEnvelopeSerializer,
                413: StructuredErrorEnvelopeSerializer,
                422: StructuredErrorEnvelopeSerializer,
            },
        )
        def create(self, request: DRFRequest) -> DRFResponse | StreamingHttpResponse:
            headers = self._drf_headers(request)
            correlation_id = _resolve_correlation_id(headers)
            try:
                requested_tenant = request.query_params.get("tenant_id")
                _principal, tenant_id = _authenticate_and_authorize(
                    self._get_rbac(),
                    headers,
                    Permission.FINOPS_WRITE,
                    requested_tenant,
                    correlation_id,
                )
                idempotency_key = _extract_header(headers, "idempotency-key")
                if not idempotency_key:
                    env = _bad_request_envelope(
                        "Missing required Idempotency-Key header.",
                        correlation_id,
                        code="OWN14_MISSING_IDEMPOTENCY_KEY",
                    )
                    return DRFResponse(env.model_dump(mode="json"), status=drf_status.HTTP_400_BAD_REQUEST)

                raw_body = getattr(request, "body", b"") or b""
                if len(raw_body) > MAX_PAYLOAD_BYTES:
                    env = _payload_too_large_envelope(len(raw_body), correlation_id)
                    return DRFResponse(
                        env.model_dump(mode="json"),
                        status=drf_status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    )

                body = request.data if isinstance(request.data, Mapping) else {}
                sync_req = FinOpsSyncRequest.model_validate(dict(body))
                service = self._get_service()

                if sync_req.stream or _wants_sse(headers, dict(request.query_params)):
                    if not service.flag_evaluator.is_enabled("r07_f03_enable_sse_streaming", tenant_id=tenant_id):
                        env = _sse_disabled_envelope(correlation_id)
                        return DRFResponse(env.model_dump(mode="json"), status=drf_status.HTTP_403_FORBIDDEN)
                    events = list(
                        service.stream_sync(
                            tenant_id,
                            idempotency_key,
                            sync_req,
                            correlation_id=correlation_id,
                        )
                    )

                    def _iter_sse() -> Iterator[str]:
                        for event in events:
                            yield event.format_sse()

                    return StreamingHttpResponse(_iter_sse(), content_type="text/event-stream")

                sync_resp = service.execute_sync(
                    tenant_id,
                    idempotency_key,
                    sync_req,
                    correlation_id=correlation_id,
                )
                http_status = drf_status.HTTP_200_OK if sync_resp.idempotent_replay else drf_status.HTTP_201_CREATED
                return DRFResponse(sync_resp.model_dump(mode="json"), status=http_status)
            except PydanticValidationError as exc:
                env = _validation_error_envelope(exc, correlation_id)
                return DRFResponse(env.model_dump(mode="json"), status=422)
            except FinOpsError as exc:
                env = _finops_error_envelope(exc, correlation_id)
                return DRFResponse(env.model_dump(mode="json"), status=exc.http_status)
            except ValueError as exc:
                env = _bad_request_envelope(str(exc), correlation_id)
                return DRFResponse(env.model_dump(mode="json"), status=drf_status.HTTP_400_BAD_REQUEST)

        @extend_schema(
            operation_id="r07_f03_finops_list",
            parameters=[
                OpenApiParameter(name="tenant_id", type=str, required=False, description="Target tenant ID."),
                OpenApiParameter(name="limit", type=int, required=False, description="Max records to return."),
                OpenApiParameter(name="offset", type=int, required=False, description="Pagination offset."),
            ],
            responses={
                200: RecordListResponseSerializer,
                400: StructuredErrorEnvelopeSerializer,
                401: StructuredErrorEnvelopeSerializer,
                403: StructuredErrorEnvelopeSerializer,
            },
        )
        def list(self, request: DRFRequest) -> DRFResponse:
            headers = self._drf_headers(request)
            correlation_id = _resolve_correlation_id(headers)
            try:
                requested_tenant = request.query_params.get("tenant_id")
                _principal, tenant_id = _authenticate_and_authorize(
                    self._get_rbac(),
                    headers,
                    Permission.FINOPS_READ,
                    requested_tenant,
                    correlation_id,
                )
                limit = max(1, min(500, int(request.query_params.get("limit", "50"))))
                offset = max(0, int(request.query_params.get("offset", "0")))
                records = self._get_service().list_records(
                    tenant_id,
                    limit=limit,
                    offset=offset,
                    correlation_id=correlation_id,
                )
                items = [record.model_dump(mode="json") for record in records]
                return DRFResponse({"items": items, "count": len(items)}, status=drf_status.HTTP_200_OK)
            except PydanticValidationError as exc:
                env = _validation_error_envelope(exc, correlation_id)
                return DRFResponse(env.model_dump(mode="json"), status=422)
            except FinOpsError as exc:
                env = _finops_error_envelope(exc, correlation_id)
                return DRFResponse(env.model_dump(mode="json"), status=exc.http_status)
            except ValueError as exc:
                env = _bad_request_envelope(str(exc), correlation_id)
                return DRFResponse(env.model_dump(mode="json"), status=drf_status.HTTP_400_BAD_REQUEST)

        @extend_schema(
            operation_id="r07_f03_finops_retrieve",
            responses={
                200: FinOpsSyncResponseSerializer,
                401: StructuredErrorEnvelopeSerializer,
                403: StructuredErrorEnvelopeSerializer,
                404: StructuredErrorEnvelopeSerializer,
            },
        )
        def retrieve(self, request: DRFRequest, record_id: str) -> DRFResponse:
            headers = self._drf_headers(request)
            correlation_id = _resolve_correlation_id(headers)
            try:
                requested_tenant = request.query_params.get("tenant_id")
                _principal, tenant_id = _authenticate_and_authorize(
                    self._get_rbac(),
                    headers,
                    Permission.FINOPS_READ,
                    requested_tenant,
                    correlation_id,
                )
                record = self._get_service().get_record(tenant_id, record_id, correlation_id=correlation_id)
                return DRFResponse(record.model_dump(mode="json"), status=drf_status.HTTP_200_OK)
            except PydanticValidationError as exc:
                env = _validation_error_envelope(exc, correlation_id)
                return DRFResponse(env.model_dump(mode="json"), status=422)
            except FinOpsError as exc:
                env = _finops_error_envelope(exc, correlation_id)
                return DRFResponse(env.model_dump(mode="json"), status=exc.http_status)
            except ValueError as exc:
                env = _bad_request_envelope(str(exc), correlation_id)
                return DRFResponse(env.model_dump(mode="json"), status=drf_status.HTTP_400_BAD_REQUEST)

        @extend_schema(
            operation_id="r07_f03_finops_snapshot",
            parameters=[
                OpenApiParameter(name="tenant_id", type=str, required=False, description="Target tenant ID."),
            ],
            responses={
                200: FinOpsCompactedSnapshotSerializer,
                401: StructuredErrorEnvelopeSerializer,
                403: StructuredErrorEnvelopeSerializer,
            },
        )
        def snapshot(self, request: DRFRequest) -> DRFResponse:
            headers = self._drf_headers(request)
            correlation_id = _resolve_correlation_id(headers)
            try:
                requested_tenant = request.query_params.get("tenant_id")
                _principal, tenant_id = _authenticate_and_authorize(
                    self._get_rbac(),
                    headers,
                    Permission.FINOPS_READ,
                    requested_tenant,
                    correlation_id,
                )
                compacted = self._get_service().get_snapshot(tenant_id)
                return DRFResponse(compacted.model_dump(mode="json"), status=drf_status.HTTP_200_OK)
            except PydanticValidationError as exc:
                env = _validation_error_envelope(exc, correlation_id)
                return DRFResponse(env.model_dump(mode="json"), status=422)
            except FinOpsError as exc:
                env = _finops_error_envelope(exc, correlation_id)
                return DRFResponse(env.model_dump(mode="json"), status=exc.http_status)
            except ValueError as exc:
                env = _bad_request_envelope(str(exc), correlation_id)
                return DRFResponse(env.model_dump(mode="json"), status=drf_status.HTTP_400_BAD_REQUEST)

        @extend_schema(
            operation_id="r07_f03_finops_catchup",
            request=ReconnectCatchupRequestSerializer,
            responses={
                200: ReconnectCatchupResponseSerializer,
                400: StructuredErrorEnvelopeSerializer,
                401: StructuredErrorEnvelopeSerializer,
                403: StructuredErrorEnvelopeSerializer,
                422: StructuredErrorEnvelopeSerializer,
            },
        )
        def catchup(self, request: DRFRequest) -> DRFResponse:
            headers = self._drf_headers(request)
            correlation_id = _resolve_correlation_id(headers)
            try:
                requested_tenant = request.query_params.get("tenant_id")
                _principal, tenant_id = _authenticate_and_authorize(
                    self._get_rbac(),
                    headers,
                    Permission.FINOPS_READ,
                    requested_tenant,
                    correlation_id,
                )
                body = request.data if isinstance(request.data, Mapping) else {}
                catchup_req = ReconnectCatchupRequest.model_validate(dict(body))
                result = self._get_service().reconnect_catchup(tenant_id, catchup_req)
                return DRFResponse(result.model_dump(mode="json"), status=drf_status.HTTP_200_OK)
            except PydanticValidationError as exc:
                env = _validation_error_envelope(exc, correlation_id)
                return DRFResponse(env.model_dump(mode="json"), status=422)
            except FinOpsError as exc:
                env = _finops_error_envelope(exc, correlation_id)
                return DRFResponse(env.model_dump(mode="json"), status=exc.http_status)
            except ValueError as exc:
                env = _bad_request_envelope(str(exc), correlation_id)
                return DRFResponse(env.model_dump(mode="json"), status=drf_status.HTTP_400_BAD_REQUEST)

        @extend_schema(
            operation_id="r07_f03_finops_transition",
            request=StateTransitionRequestSerializer,
            responses={
                200: FinOpsSyncResponseSerializer,
                400: StructuredErrorEnvelopeSerializer,
                401: StructuredErrorEnvelopeSerializer,
                403: StructuredErrorEnvelopeSerializer,
                404: StructuredErrorEnvelopeSerializer,
                409: StructuredErrorEnvelopeSerializer,
                422: StructuredErrorEnvelopeSerializer,
            },
        )
        def transition(self, request: DRFRequest, record_id: str) -> DRFResponse:
            headers = self._drf_headers(request)
            correlation_id = _resolve_correlation_id(headers)
            try:
                requested_tenant = request.query_params.get("tenant_id")
                _principal, tenant_id = _authenticate_and_authorize(
                    self._get_rbac(),
                    headers,
                    Permission.FINOPS_WRITE,
                    requested_tenant,
                    correlation_id,
                )
                body = request.data if isinstance(request.data, Mapping) else {}
                transition_req = StateTransitionRequest.model_validate(dict(body))
                updated = self._get_service().transition_record(
                    tenant_id,
                    record_id,
                    transition_req.target_status,
                    reason=transition_req.reason,
                    correlation_id=correlation_id,
                )
                return DRFResponse(updated.model_dump(mode="json"), status=drf_status.HTTP_200_OK)
            except PydanticValidationError as exc:
                env = _validation_error_envelope(exc, correlation_id)
                return DRFResponse(env.model_dump(mode="json"), status=422)
            except FinOpsError as exc:
                env = _finops_error_envelope(exc, correlation_id)
                return DRFResponse(env.model_dump(mode="json"), status=exc.http_status)
            except ValueError as exc:
                env = _bad_request_envelope(str(exc), correlation_id)
                return DRFResponse(env.model_dump(mode="json"), status=drf_status.HTTP_400_BAD_REQUEST)

        @extend_schema(
            operation_id="r07_f03_finops_stream",
            responses={
                200: serializers.CharField(help_text="Server-Sent Events stream of FinOps progress events."),
                401: StructuredErrorEnvelopeSerializer,
                403: StructuredErrorEnvelopeSerializer,
                404: StructuredErrorEnvelopeSerializer,
            },
        )
        def stream(self, request: DRFRequest, record_id: str) -> DRFResponse | StreamingHttpResponse:
            headers = self._drf_headers(request)
            correlation_id = _resolve_correlation_id(headers)
            try:
                requested_tenant = request.query_params.get("tenant_id")
                _principal, tenant_id = _authenticate_and_authorize(
                    self._get_rbac(),
                    headers,
                    Permission.FINOPS_READ,
                    requested_tenant,
                    correlation_id,
                )
                service = self._get_service()
                if not service.flag_evaluator.is_enabled("r07_f03_enable_sse_streaming", tenant_id=tenant_id):
                    env = _sse_disabled_envelope(correlation_id)
                    return DRFResponse(env.model_dump(mode="json"), status=drf_status.HTTP_403_FORBIDDEN)

                events = list(
                    service.stream_record_events(
                        tenant_id,
                        record_id,
                        correlation_id=correlation_id,
                    )
                )

                def _iter_events() -> Iterator[str]:
                    for event in events:
                        yield event.format_sse()

                return StreamingHttpResponse(_iter_events(), content_type="text/event-stream")
            except PydanticValidationError as exc:
                env = _validation_error_envelope(exc, correlation_id)
                return DRFResponse(env.model_dump(mode="json"), status=422)
            except FinOpsError as exc:
                env = _finops_error_envelope(exc, correlation_id)
                return DRFResponse(env.model_dump(mode="json"), status=exc.http_status)
            except ValueError as exc:
                env = _bad_request_envelope(str(exc), correlation_id)
                return DRFResponse(env.model_dump(mode="json"), status=drf_status.HTTP_400_BAD_REQUEST)

        @extend_schema(
            operation_id="r07_f03_finops_healthz",
            responses={200: HealthzResponseSerializer},
        )
        def healthz(self, request: DRFRequest) -> DRFResponse:
            payload = _invoke_service_healthz(self._get_service(), self._get_hub())
            return DRFResponse(payload, status=drf_status.HTTP_200_OK)


def create_standalone_asgi_app(
    service: PerTenantFinOpsService | None = None,
    rbac_policy: LocalRBACPolicy | None = None,
    session_hub: RealtimeSessionHub | None = None,
) -> FastAPI:
    """Create the standalone FastAPI ASGI application for R07-F03 HTTP, SSE, and Binary WebSocket endpoints."""
    resolved_hub = session_hub if session_hub is not None else RealtimeSessionHub()
    resolved_service = (
        service
        if service is not None
        else PerTenantFinOpsService(
            persistence=PerTenantFinOpsAdapter(),
            session_hub=resolved_hub,
        )
    )
    resolved_rbac = rbac_policy if rbac_policy is not None else LocalRBACPolicy()

    app = FastAPI(
        title="R07-F03 Per-Tenant AI Cost & Margin FinOps API",
        version="1.0.0",
    )
    app.state.service = resolved_service
    app.state.rbac_policy = resolved_rbac
    app.state.session_hub = resolved_hub

    base = BASE_ROUTE_PATH.rstrip("/")

    @app.post(base, response_model=None)
    async def create_finops_record(request: Request) -> JSONResponse | StreamingResponse:
        headers = dict(request.headers)
        correlation_id = _resolve_correlation_id(headers)
        try:
            requested_tenant = request.query_params.get("tenant_id")
            _principal, tenant_id = _authenticate_and_authorize(
                resolved_rbac,
                headers,
                Permission.FINOPS_WRITE,
                requested_tenant,
                correlation_id,
            )
            idempotency_key = _extract_header(headers, "idempotency-key")
            if not idempotency_key:
                env = _bad_request_envelope(
                    "Missing required Idempotency-Key header.",
                    correlation_id,
                    code="OWN14_MISSING_IDEMPOTENCY_KEY",
                )
                return JSONResponse(status_code=400, content=env.model_dump(mode="json"))

            raw_body = await request.body()
            if len(raw_body) > MAX_PAYLOAD_BYTES:
                env = _payload_too_large_envelope(len(raw_body), correlation_id)
                return JSONResponse(status_code=413, content=env.model_dump(mode="json"))

            try:
                parsed = json.loads(raw_body.decode("utf-8")) if raw_body else {}
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                env = _bad_request_envelope(f"Malformed JSON body: {exc}", correlation_id)
                return JSONResponse(status_code=400, content=env.model_dump(mode="json"))

            if not isinstance(parsed, dict):
                env = _bad_request_envelope("Request body must be a JSON object.", correlation_id)
                return JSONResponse(status_code=400, content=env.model_dump(mode="json"))

            sync_req = FinOpsSyncRequest.model_validate(parsed)

            if sync_req.stream or _wants_sse(headers, dict(request.query_params)):
                if not resolved_service.flag_evaluator.is_enabled("r07_f03_enable_sse_streaming", tenant_id=tenant_id):
                    env = _sse_disabled_envelope(correlation_id)
                    return JSONResponse(status_code=403, content=env.model_dump(mode="json"))

                stream_iter = resolved_service.astream_sync(
                    tenant_id,
                    idempotency_key,
                    sync_req,
                    correlation_id=correlation_id,
                )
                # Eagerly pull the first event before committing 200 SSE headers so 409/403/503 return JSON.
                first_event = await anext(stream_iter, None)

                async def _sse_generator() -> AsyncIterator[str]:
                    if first_event is not None:
                        yield first_event.format_sse()
                    async for event in stream_iter:
                        yield event.format_sse()

                return StreamingResponse(_sse_generator(), media_type="text/event-stream")

            sync_resp = resolved_service.execute_sync(
                tenant_id,
                idempotency_key,
                sync_req,
                correlation_id=correlation_id,
            )
            status_code = 200 if sync_resp.idempotent_replay else 201
            return JSONResponse(status_code=status_code, content=sync_resp.model_dump(mode="json"))
        except PydanticValidationError as exc:
            env = _validation_error_envelope(exc, correlation_id)
            return JSONResponse(status_code=422, content=env.model_dump(mode="json"))
        except FinOpsError as exc:
            env = _finops_error_envelope(exc, correlation_id)
            return JSONResponse(status_code=exc.http_status, content=env.model_dump(mode="json"))
        except ValueError as exc:
            env = _bad_request_envelope(str(exc), correlation_id)
            return JSONResponse(status_code=400, content=env.model_dump(mode="json"))

    @app.get(base, response_model=None)
    async def list_finops_records(request: Request) -> JSONResponse:
        headers = dict(request.headers)
        correlation_id = _resolve_correlation_id(headers)
        try:
            requested_tenant = request.query_params.get("tenant_id")
            _principal, tenant_id = _authenticate_and_authorize(
                resolved_rbac,
                headers,
                Permission.FINOPS_READ,
                requested_tenant,
                correlation_id,
            )
            limit = max(1, min(500, int(request.query_params.get("limit", "50"))))
            offset = max(0, int(request.query_params.get("offset", "0")))
            records = resolved_service.list_records(
                tenant_id,
                limit=limit,
                offset=offset,
                correlation_id=correlation_id,
            )
            items = [record.model_dump(mode="json") for record in records]
            return JSONResponse(status_code=200, content={"items": items, "count": len(items)})
        except PydanticValidationError as exc:
            env = _validation_error_envelope(exc, correlation_id)
            return JSONResponse(status_code=422, content=env.model_dump(mode="json"))
        except FinOpsError as exc:
            env = _finops_error_envelope(exc, correlation_id)
            return JSONResponse(status_code=exc.http_status, content=env.model_dump(mode="json"))
        except ValueError as exc:
            env = _bad_request_envelope(str(exc), correlation_id)
            return JSONResponse(status_code=400, content=env.model_dump(mode="json"))

    @app.get(f"{base}/healthz", response_model=None)
    async def finops_healthz() -> JSONResponse:
        payload = _invoke_service_healthz(resolved_service, resolved_hub)
        return JSONResponse(status_code=200, content=payload)

    @app.get(f"{base}/snapshot", response_model=None)
    async def get_finops_snapshot(request: Request) -> JSONResponse:
        headers = dict(request.headers)
        correlation_id = _resolve_correlation_id(headers)
        try:
            requested_tenant = request.query_params.get("tenant_id")
            _principal, tenant_id = _authenticate_and_authorize(
                resolved_rbac,
                headers,
                Permission.FINOPS_READ,
                requested_tenant,
                correlation_id,
            )
            snapshot = resolved_service.get_snapshot(tenant_id)
            return JSONResponse(status_code=200, content=snapshot.model_dump(mode="json"))
        except PydanticValidationError as exc:
            env = _validation_error_envelope(exc, correlation_id)
            return JSONResponse(status_code=422, content=env.model_dump(mode="json"))
        except FinOpsError as exc:
            env = _finops_error_envelope(exc, correlation_id)
            return JSONResponse(status_code=exc.http_status, content=env.model_dump(mode="json"))
        except ValueError as exc:
            env = _bad_request_envelope(str(exc), correlation_id)
            return JSONResponse(status_code=400, content=env.model_dump(mode="json"))

    @app.post(f"{base}/catchup", response_model=None)
    async def post_finops_catchup(request: Request) -> JSONResponse:
        headers = dict(request.headers)
        correlation_id = _resolve_correlation_id(headers)
        try:
            requested_tenant = request.query_params.get("tenant_id")
            _principal, tenant_id = _authenticate_and_authorize(
                resolved_rbac,
                headers,
                Permission.FINOPS_READ,
                requested_tenant,
                correlation_id,
            )
            raw_body = await request.body()
            if len(raw_body) > MAX_PAYLOAD_BYTES:
                env = _payload_too_large_envelope(len(raw_body), correlation_id)
                return JSONResponse(status_code=413, content=env.model_dump(mode="json"))

            try:
                parsed = json.loads(raw_body.decode("utf-8")) if raw_body else {}
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                env = _bad_request_envelope(f"Malformed JSON body: {exc}", correlation_id)
                return JSONResponse(status_code=400, content=env.model_dump(mode="json"))

            if not isinstance(parsed, dict):
                env = _bad_request_envelope("Request body must be a JSON object.", correlation_id)
                return JSONResponse(status_code=400, content=env.model_dump(mode="json"))

            catchup_req = ReconnectCatchupRequest.model_validate(parsed)
            response = resolved_service.reconnect_catchup(tenant_id, catchup_req)
            return JSONResponse(status_code=200, content=response.model_dump(mode="json"))
        except PydanticValidationError as exc:
            env = _validation_error_envelope(exc, correlation_id)
            return JSONResponse(status_code=422, content=env.model_dump(mode="json"))
        except FinOpsError as exc:
            env = _finops_error_envelope(exc, correlation_id)
            return JSONResponse(status_code=exc.http_status, content=env.model_dump(mode="json"))
        except ValueError as exc:
            env = _bad_request_envelope(str(exc), correlation_id)
            return JSONResponse(status_code=400, content=env.model_dump(mode="json"))

    @app.websocket(f"{base}/ws")
    async def finops_binary_websocket(websocket: WebSocket) -> None:
        headers = dict(websocket.headers)
        correlation_id = _resolve_correlation_id(headers)
        query_token = websocket.query_params.get("token")
        query_tenant = websocket.query_params.get("tenant_id")

        try:
            principal, tenant_id = _authenticate_and_authorize(
                resolved_rbac,
                headers,
                Permission.FINOPS_READ,
                query_tenant,
                correlation_id,
                query_token=query_token,
            )
        except FinOpsError:
            await websocket.close(code=1008)
            return

        if not resolved_service.flag_evaluator.is_enabled("r07_f03_enable_ws_binary_sync", tenant_id=tenant_id):
            await websocket.close(code=1008)
            return

        await websocket.accept()
        session_id = websocket.query_params.get("session_id") or f"ws-{uuid.uuid4().hex[:12]}"
        loop = asyncio.get_running_loop()
        session_queue = resolved_hub.register_async_session(tenant_id, session_id, loop)

        async def _forward_outbound() -> None:
            while True:
                frame_bytes = await session_queue.get()
                await websocket.send_bytes(frame_bytes)

        forwarder_task = asyncio.create_task(_forward_outbound())

        try:
            snapshot = resolved_service.get_snapshot(tenant_id)
            initial_envelope = BinaryFrameEnvelope(
                version=BINARY_FRAME_VERSION,
                frame_type=BinaryFrameType.SNAPSHOT_SYNC,
                tenant_id=tenant_id,
                session_id=session_id,
                lamport_clock=snapshot.lamport_clock,
                vector_clock=dict(snapshot.vector_clock),
                payload=snapshot.model_dump(mode="json"),
            )
            await websocket.send_bytes(encode_binary_frame(initial_envelope))

            while True:
                raw_frame = await websocket.receive_bytes()
                try:
                    incoming = decode_binary_frame(raw_frame)
                except BinaryFrameDecodeError:
                    await websocket.close(code=1003)
                    return

                if incoming.tenant_id != tenant_id:
                    await websocket.close(code=1008)
                    return

                if incoming.frame_type == BinaryFrameType.DELTA_PUSH:
                    try:
                        resolved_rbac.authorize(
                            principal,
                            required_permission=Permission.FINOPS_WRITE,
                            target_tenant_id=tenant_id,
                            correlation_id=correlation_id,
                        )
                    except TenantAuthorizationError:
                        await websocket.close(code=1008)
                        return

                    try:
                        deltas = _parse_ws_deltas(incoming.payload)
                    except (PydanticValidationError, ValueError) as exc:
                        error_envelope = BinaryFrameEnvelope(
                            version=BINARY_FRAME_VERSION,
                            frame_type=BinaryFrameType.ERROR,
                            tenant_id=tenant_id,
                            session_id=session_id,
                            lamport_clock=incoming.lamport_clock,
                            vector_clock=dict(incoming.vector_clock),
                            payload={
                                "code": "OWN14_VALIDATION_ERROR",
                                "message": str(exc),
                            },
                        )
                        await websocket.send_bytes(encode_binary_frame(error_envelope))
                        continue

                    compaction_enabled = resolved_service.flag_evaluator.is_enabled(
                        "r07_f03_enable_snapshot_compaction",
                        tenant_id=tenant_id,
                    )
                    updated_snapshot, newly_applied = resolved_service.reconciler.apply_deltas(
                        tenant_id,
                        deltas,
                        enable_compaction=compaction_enabled,
                    )
                    notified = resolved_hub.broadcast_frame(incoming)
                    ack_envelope = BinaryFrameEnvelope(
                        version=BINARY_FRAME_VERSION,
                        frame_type=BinaryFrameType.DELTA_ACK,
                        tenant_id=tenant_id,
                        session_id=session_id,
                        lamport_clock=updated_snapshot.lamport_clock,
                        vector_clock=dict(updated_snapshot.vector_clock),
                        payload={
                            "acked_session_id": incoming.session_id,
                            "lamport_clock": updated_snapshot.lamport_clock,
                            "applied_delta_ids": [d.delta_id for d in newly_applied],
                            "notified_sessions": notified,
                            "snapshot_checksum": updated_snapshot.snapshot_checksum,
                        },
                    )
                    await websocket.send_bytes(encode_binary_frame(ack_envelope))
                elif incoming.frame_type == BinaryFrameType.RECONNECT_CATCHUP:
                    since_lamport = int(
                        incoming.payload.get(
                            "since_lamport",
                            incoming.payload.get("since_lamport_clock", incoming.lamport_clock),
                        )
                    )
                    catchup_req = ReconnectCatchupRequest(
                        since_lamport=since_lamport,
                        client_vector_clock=dict(incoming.vector_clock),
                        limit=int(incoming.payload.get("limit", 500)),
                    )
                    catchup_resp = resolved_service.reconnect_catchup(tenant_id, catchup_req)
                    reply_envelope = BinaryFrameEnvelope(
                        version=BINARY_FRAME_VERSION,
                        frame_type=BinaryFrameType.RECONNECT_CATCHUP,
                        tenant_id=tenant_id,
                        session_id=session_id,
                        lamport_clock=catchup_resp.current_lamport,
                        vector_clock=dict(catchup_resp.vector_clock),
                        payload=catchup_resp.model_dump(mode="json"),
                    )
                    await websocket.send_bytes(encode_binary_frame(reply_envelope))
                elif incoming.frame_type == BinaryFrameType.HEARTBEAT:
                    hb_envelope = BinaryFrameEnvelope(
                        version=BINARY_FRAME_VERSION,
                        frame_type=BinaryFrameType.HEARTBEAT,
                        tenant_id=tenant_id,
                        session_id=session_id,
                        lamport_clock=incoming.lamport_clock,
                        vector_clock=dict(incoming.vector_clock),
                        payload={"status": "alive", "session_id": session_id},
                    )
                    await websocket.send_bytes(encode_binary_frame(hb_envelope))
                elif incoming.frame_type == BinaryFrameType.SNAPSHOT_SYNC:
                    refreshed = resolved_service.get_snapshot(tenant_id)
                    snap_envelope = BinaryFrameEnvelope(
                        version=BINARY_FRAME_VERSION,
                        frame_type=BinaryFrameType.SNAPSHOT_SYNC,
                        tenant_id=tenant_id,
                        session_id=session_id,
                        lamport_clock=refreshed.lamport_clock,
                        vector_clock=dict(refreshed.vector_clock),
                        payload=refreshed.model_dump(mode="json"),
                    )
                    await websocket.send_bytes(encode_binary_frame(snap_envelope))
        except WebSocketDisconnect:
            pass
        finally:
            forwarder_task.cancel()
            with suppress(asyncio.CancelledError):
                await forwarder_task
            resolved_hub.unregister_async_session(tenant_id, session_id)

    @app.get(f"{base}/{{record_id}}", response_model=None)
    async def get_finops_record(record_id: str, request: Request) -> JSONResponse:
        headers = dict(request.headers)
        correlation_id = _resolve_correlation_id(headers)
        try:
            requested_tenant = request.query_params.get("tenant_id")
            _principal, tenant_id = _authenticate_and_authorize(
                resolved_rbac,
                headers,
                Permission.FINOPS_READ,
                requested_tenant,
                correlation_id,
            )
            record = resolved_service.get_record(tenant_id, record_id, correlation_id=correlation_id)
            return JSONResponse(status_code=200, content=record.model_dump(mode="json"))
        except PydanticValidationError as exc:
            env = _validation_error_envelope(exc, correlation_id)
            return JSONResponse(status_code=422, content=env.model_dump(mode="json"))
        except FinOpsError as exc:
            env = _finops_error_envelope(exc, correlation_id)
            return JSONResponse(status_code=exc.http_status, content=env.model_dump(mode="json"))
        except ValueError as exc:
            env = _bad_request_envelope(str(exc), correlation_id)
            return JSONResponse(status_code=400, content=env.model_dump(mode="json"))

    @app.post(f"{base}/{{record_id}}/transition", response_model=None)
    async def transition_finops_record(record_id: str, request: Request) -> JSONResponse:
        headers = dict(request.headers)
        correlation_id = _resolve_correlation_id(headers)
        try:
            requested_tenant = request.query_params.get("tenant_id")
            _principal, tenant_id = _authenticate_and_authorize(
                resolved_rbac,
                headers,
                Permission.FINOPS_WRITE,
                requested_tenant,
                correlation_id,
            )
            raw_body = await request.body()
            if len(raw_body) > MAX_PAYLOAD_BYTES:
                env = _payload_too_large_envelope(len(raw_body), correlation_id)
                return JSONResponse(status_code=413, content=env.model_dump(mode="json"))

            try:
                parsed = json.loads(raw_body.decode("utf-8")) if raw_body else {}
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                env = _bad_request_envelope(f"Malformed JSON body: {exc}", correlation_id)
                return JSONResponse(status_code=400, content=env.model_dump(mode="json"))

            if not isinstance(parsed, dict):
                env = _bad_request_envelope("Request body must be a JSON object.", correlation_id)
                return JSONResponse(status_code=400, content=env.model_dump(mode="json"))

            transition_req = StateTransitionRequest.model_validate(parsed)
            updated = resolved_service.transition_record(
                tenant_id,
                record_id,
                transition_req.target_status,
                reason=transition_req.reason,
                correlation_id=correlation_id,
            )
            return JSONResponse(status_code=200, content=updated.model_dump(mode="json"))
        except PydanticValidationError as exc:
            env = _validation_error_envelope(exc, correlation_id)
            return JSONResponse(status_code=422, content=env.model_dump(mode="json"))
        except FinOpsError as exc:
            env = _finops_error_envelope(exc, correlation_id)
            return JSONResponse(status_code=exc.http_status, content=env.model_dump(mode="json"))
        except ValueError as exc:
            env = _bad_request_envelope(str(exc), correlation_id)
            return JSONResponse(status_code=400, content=env.model_dump(mode="json"))

    @app.get(f"{base}/{{record_id}}/stream", response_model=None)
    async def stream_finops_record(record_id: str, request: Request) -> JSONResponse | StreamingResponse:
        headers = dict(request.headers)
        correlation_id = _resolve_correlation_id(headers)
        try:
            requested_tenant = request.query_params.get("tenant_id")
            _principal, tenant_id = _authenticate_and_authorize(
                resolved_rbac,
                headers,
                Permission.FINOPS_READ,
                requested_tenant,
                correlation_id,
            )
            if not resolved_service.flag_evaluator.is_enabled("r07_f03_enable_sse_streaming", tenant_id=tenant_id):
                env = _sse_disabled_envelope(correlation_id)
                return JSONResponse(status_code=403, content=env.model_dump(mode="json"))

            events = list(
                resolved_service.stream_record_events(
                    tenant_id,
                    record_id,
                    correlation_id=correlation_id,
                )
            )

            async def _sse_stream() -> AsyncIterator[str]:
                for event in events:
                    yield event.format_sse()

            return StreamingResponse(_sse_stream(), media_type="text/event-stream")
        except PydanticValidationError as exc:
            env = _validation_error_envelope(exc, correlation_id)
            return JSONResponse(status_code=422, content=env.model_dump(mode="json"))
        except FinOpsError as exc:
            env = _finops_error_envelope(exc, correlation_id)
            return JSONResponse(status_code=exc.http_status, content=env.model_dump(mode="json"))
        except ValueError as exc:
            env = _bad_request_envelope(str(exc), correlation_id)
            return JSONResponse(status_code=400, content=env.model_dump(mode="json"))

    return app


__all__ = [
    "DRF_AVAILABLE",
    "configure_default_runtime",
    "create_standalone_asgi_app",
    "get_default_rbac_policy",
    "get_default_service",
    "get_default_session_hub",
]
if DRF_AVAILABLE:
    __all__ += [
        "PerTenantFinOpsViewSet",
        "ServerSentEventRenderer",
    ]
