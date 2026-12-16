"""REST, SSE, and bidirectional HTTP APIs for R07-F02 Streaming LLM Quality Evaluators (DRF + FastAPI)."""

from __future__ import annotations

import json
import uuid
import threading
from collections.abc import AsyncIterator, Iterator, Mapping
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import ValidationError as PydanticValidationError

from core.streaming.auth import LocalRBACPolicy, Permission, Principal, extract_bearer_token
from core.streaming.streaming_llm_quality_evaluators_adapter import (
    BidirectionalEvaluatorServicer,
    StreamingLLMQualityEvaluatorsAdapter,
)
from core.streaming.streaming_llm_quality_evaluators_schema import (
    BASE_ROUTE_PATH,
    MAX_PAYLOAD_BYTES,
    EvaluatorError,
    EvaluatorMetric,
    SSEProgressEvent,
    StateStatus,
    StateTransitionRequest,
    StreamEvalChunkRequest,
    StreamEvalChunkResponse,
    StreamingEvalRequest,
    StructuredErrorEnvelope,
)
from core.streaming.streaming_llm_quality_evaluators_service import StreamingLLMQualityEvaluatorsService

try:
    from django.core.exceptions import ImproperlyConfigured
except ImportError:

    class ImproperlyConfigured(Exception):  # type: ignore[no-redef]
        """Fallback sentinel when Django is not installed."""


DRF_AVAILABLE = False
try:
    from django.http import StreamingHttpResponse

    from drf_spectacular.utils import OpenApiParameter, OpenApiResponse, extend_schema
    from rest_framework import serializers, status, viewsets
    from rest_framework.renderers import BaseRenderer, JSONRenderer
    from rest_framework.request import Request as DRFRequest
    from rest_framework.response import Response as DRFResponse

    DRF_AVAILABLE = True
except (ImportError, ImproperlyConfigured):
    DRF_AVAILABLE = False


def _normalize_headers(headers: Mapping[str, Any]) -> dict[str, str]:
    return {str(key).lower(): str(value) for key, value in headers.items()}


def _resolve_correlation_id(headers: Mapping[str, str]) -> str:
    return headers.get("x-correlation-id", "").strip() or uuid.uuid4().hex


def _resolve_idempotency_key(headers: Mapping[str, str]) -> str:
    return (headers.get("idempotency-key") or headers.get("x-idempotency-key") or "").strip()


def _wants_sse(headers: Mapping[str, str], query_stream: str | None, body_stream: bool) -> bool:
    if body_stream:
        return True
    if query_stream is not None and query_stream.strip().lower() in {"1", "true", "yes"}:
        return True
    return "text/event-stream" in headers.get("accept", "").lower()


def _authenticate_and_authorize(
    rbac: LocalRBACPolicy,
    headers: Mapping[str, str],
    required_permission: Permission,
    correlation_id: str,
) -> tuple[Principal, str]:
    token = extract_bearer_token(headers)
    principal = rbac.authenticate(token, correlation_id=correlation_id)
    target_tenant_id = headers.get("x-tenant-id", "").strip() or principal.tenant_id
    rbac.authorize(
        principal=principal,
        required_permission=required_permission,
        target_tenant_id=target_tenant_id,
        correlation_id=correlation_id,
    )
    return principal, target_tenant_id


def _sanitize_validation_errors(exc: PydanticValidationError) -> list[dict[str, Any]]:
    sanitized: list[dict[str, Any]] = []
    for err in exc.errors(include_url=False):
        clean_err: dict[str, Any] = {
            "type": str(err.get("type", "")),
            "loc": list(err.get("loc", ())),
            "msg": str(err.get("msg", "")),
        }
        ctx = err.get("ctx")
        if isinstance(ctx, Mapping):
            clean_err["ctx"] = {
                str(key): (value if isinstance(value, (str, int, float, bool)) or value is None else str(value))
                for key, value in ctx.items()
            }
        sanitized.append(clean_err)
    return sanitized


def _validation_error_envelope(exc: PydanticValidationError, correlation_id: str) -> StructuredErrorEnvelope:
    return StructuredErrorEnvelope(
        code="OWN14_VALIDATION_ERROR",
        message="Request validation failed.",
        retryable=False,
        degraded_fallback_used=False,
        correlation_id=correlation_id,
        details={"errors": _sanitize_validation_errors(exc)},
    )


def _bad_request_envelope(exc: ValueError, correlation_id: str) -> StructuredErrorEnvelope:
    return StructuredErrorEnvelope(
        code="OWN14_BAD_REQUEST",
        message=str(exc),
        retryable=False,
        degraded_fallback_used=False,
        correlation_id=correlation_id,
        details={},
    )


def _parse_bounded_int(raw: str | None, *, default: int, minimum: int, maximum: int, field_name: str) -> int:
    if raw is None or not str(raw).strip():
        return default
    try:
        parsed = int(raw)
    except ValueError as exc:
        raise ValueError(f"Query parameter '{field_name}' must be an integer.") from exc
    if parsed < minimum or parsed > maximum:
        raise ValueError(f"Query parameter '{field_name}' must be between {minimum} and {maximum}.")
    return parsed


def _iter_sse_frames(events: Iterator[SSEProgressEvent]) -> Iterator[bytes]:
    for event in events:
        yield event.format_sse().encode("utf-8")


_DEFAULT_DRF_LOCK = threading.RLock()
_DEFAULT_DRF_SERVICE: StreamingLLMQualityEvaluatorsService | None = None
_DEFAULT_DRF_RBAC: LocalRBACPolicy | None = None


def _get_default_drf_service() -> StreamingLLMQualityEvaluatorsService:
    """Return the process-level singleton service for DRF endpoints."""
    global _DEFAULT_DRF_SERVICE
    with _DEFAULT_DRF_LOCK:
        if _DEFAULT_DRF_SERVICE is None:
            adapter = StreamingLLMQualityEvaluatorsAdapter(db_path=":memory:")
            _DEFAULT_DRF_SERVICE = StreamingLLMQualityEvaluatorsService(persistence=adapter)
        return _DEFAULT_DRF_SERVICE


def _get_default_drf_rbac() -> LocalRBACPolicy:
    """Return the process-level singleton local RBAC policy for DRF endpoints."""
    global _DEFAULT_DRF_RBAC
    with _DEFAULT_DRF_LOCK:
        if _DEFAULT_DRF_RBAC is None:
            _DEFAULT_DRF_RBAC = LocalRBACPolicy()
        return _DEFAULT_DRF_RBAC


def configure_drf_dependencies(
    *,
    service: StreamingLLMQualityEvaluatorsService | None = None,
    rbac_policy: LocalRBACPolicy | None = None,
) -> None:
    """Override the process-level DRF service and/or RBAC policy singletons."""
    global _DEFAULT_DRF_SERVICE, _DEFAULT_DRF_RBAC
    with _DEFAULT_DRF_LOCK:
        if service is not None:
            _DEFAULT_DRF_SERVICE = service
        if rbac_policy is not None:
            _DEFAULT_DRF_RBAC = rbac_policy


if DRF_AVAILABLE:

    class ServerSentEventRenderer(BaseRenderer):
        """DRF renderer enabling content negotiation for Accept: text/event-stream."""

        media_type = "text/event-stream"
        format = "sse"
        charset = "utf-8"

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
                return data.encode("utf-8")
            return json.dumps(data, default=str).encode("utf-8")

    class EvaluationSampleSerializer(serializers.Serializer):
        """Serializer for a single LLM evaluation sample."""

        sample_id = serializers.CharField(
            help_text="Unique identifier matching [A-Za-z0-9._:-]{1,128} for this evaluation sample.",
        )
        prompt = serializers.CharField(
            help_text="Input prompt text submitted to the LLM.",
        )
        response = serializers.CharField(
            help_text="Generated LLM response text to score.",
        )
        reference_context = serializers.CharField(
            required=False,
            allow_null=True,
            allow_blank=True,
            help_text="Optional grounding context used for groundedness scoring.",
        )
        expected_format = serializers.CharField(
            required=False,
            allow_null=True,
            allow_blank=True,
            help_text="Optional expected output format (e.g., json, markdown, bullet, xml, csv).",
        )
        metadata = serializers.DictField(
            child=serializers.JSONField(),
            required=False,
            default=dict,
            help_text="Arbitrary JSON metadata associated with the sample.",
        )

    class StreamingEvalRequestSerializer(serializers.Serializer):
        """Serializer for batch or streaming LLM quality evaluation submissions."""

        schema_version = serializers.ChoiceField(
            choices=[("v2", "v2"), ("2.0", "2.0"), ("2.0.0", "2.0.0")],
            required=False,
            default="v2",
            help_text="Contract schema version for the evaluation payload.",
        )
        batch_id = serializers.CharField(
            help_text="Caller-supplied batch identifier matching [A-Za-z0-9._:-]{1,128}.",
        )
        rubric_version = serializers.CharField(
            required=False,
            default="1.0.0",
            help_text="Deterministic rubric version identifier.",
        )
        metrics = serializers.ListField(
            child=serializers.ChoiceField(choices=[(m.value, m.value) for m in EvaluatorMetric]),
            required=False,
            help_text="Quality evaluator metrics to compute across every sample.",
        )
        samples = serializers.ListField(
            child=EvaluationSampleSerializer(),
            help_text="Ordered list of LLM prompt/response samples to evaluate.",
        )
        pass_threshold = serializers.FloatField(
            required=False,
            default=0.7,
            min_value=0.0,
            max_value=1.0,
            help_text="Minimum composite score in [0.0, 1.0] required for a sample to pass.",
        )
        stream = serializers.BooleanField(
            required=False,
            default=False,
            help_text="When true, stream Server-Sent Events progress frames instead of a single JSON response.",
        )
        max_concurrency = serializers.IntegerField(
            required=False,
            default=8,
            min_value=1,
            max_value=64,
            help_text="Maximum concurrent worker count for batch evaluation.",
        )

    class StateTransitionRequestSerializer(serializers.Serializer):
        """Serializer for lifecycle state transition requests."""

        target_status = serializers.ChoiceField(
            choices=[(s.value, s.value) for s in StateStatus],
            help_text="Target lifecycle state along an allowed transition edge.",
        )
        reason = serializers.CharField(
            required=False,
            allow_blank=True,
            default="",
            help_text="Human-readable rationale recorded in the SHA-256 audit chain.",
        )

    class StructuredErrorEnvelopeSerializer(serializers.Serializer):
        """Serializer for canonical structured API error responses."""

        code = serializers.CharField(help_text="Machine-readable OWN-14 error code.")
        message = serializers.CharField(help_text="Human-readable error explanation.")
        retryable = serializers.BooleanField(help_text="Whether the caller may safely retry the request.")
        degraded_fallback_used = serializers.BooleanField(
            help_text="Whether degraded local SQLite fallback was used.",
        )
        correlation_id = serializers.CharField(
            allow_blank=True,
            help_text="Correlation identifier for cross-service request tracing.",
        )
        details = serializers.DictField(
            child=serializers.JSONField(),
            required=False,
            help_text="Additional structured diagnostic metadata.",
        )

    class StreamingEvalResponseSerializer(serializers.Serializer):
        """Serializer for persisted streaming LLM quality evaluation responses."""

        id = serializers.CharField(help_text="Unique identifier of the evaluation state record.")
        tenant_id = serializers.CharField(help_text="Owning tenant identifier.")
        idempotency_key = serializers.CharField(help_text="Idempotency key bound to this evaluation record.")
        status = serializers.ChoiceField(
            choices=[(s.value, s.value) for s in StateStatus],
            help_text="Current lifecycle state of the evaluation record.",
        )
        audit_checksum = serializers.CharField(help_text="Head SHA-256 audit chain checksum.")
        previous_audit_checksum = serializers.CharField(help_text="Previous SHA-256 audit chain checksum.")
        version = serializers.IntegerField(help_text="Monotonic state transition version number.")
        idempotent_replay = serializers.BooleanField(
            help_text="True when the response was served from an idempotent replay.",
        )
        degraded_fallback_used = serializers.BooleanField(
            help_text="True when degraded L1 SQLite fallback persistence was used.",
        )
        correlation_id = serializers.CharField(
            allow_blank=True,
            help_text="Correlation identifier for tracing.",
        )
        summary = serializers.DictField(
            child=serializers.JSONField(),
            help_text="Aggregated batch evaluation metrics and per-sample scores.",
        )
        transitions = serializers.ListField(
            child=serializers.DictField(child=serializers.JSONField()),
            help_text="Immutable SHA-256 chained audit trail of state transitions.",
        )
        domain_event = serializers.DictField(
            child=serializers.JSONField(),
            help_text="Versioned domain event emitted for this evaluation.",
        )

    class StreamingEvalListResponseSerializer(serializers.Serializer):
        """Serializer for tenant-scoped evaluation record listings."""

        items = serializers.ListField(
            child=StreamingEvalResponseSerializer(),
            help_text="Ordered list of verified evaluation records belonging to the tenant.",
        )
        count = serializers.IntegerField(help_text="Number of evaluation records returned.")

    class HealthzResponseSerializer(serializers.Serializer):
        """Serializer for adapter health probe diagnostics."""

        status = serializers.ChoiceField(
            choices=[("ok", "ok"), ("degraded", "degraded"), ("unhealthy", "unhealthy")],
            help_text="Overall persistence health status.",
        )
        mode = serializers.ChoiceField(
            choices=[
                ("primary", "primary"),
                ("sqlite_standalone", "sqlite_standalone"),
                ("degraded_fallback", "degraded_fallback"),
                ("unavailable", "unavailable"),
            ],
            help_text="Active persistence operating mode.",
        )
        primary_configured = serializers.BooleanField(
            help_text="Whether an upstream PostHog persistence pool is configured.",
        )
        primary_healthy = serializers.BooleanField(
            allow_null=True,
            help_text="Latest upstream pool health probe result, or null when unconfigured.",
        )
        fallback_healthy = serializers.BooleanField(
            help_text="Latest L1 SQLite fallback store health probe result.",
        )
        circuit_breaker = serializers.DictField(
            child=serializers.JSONField(),
            help_text="Current circuit breaker state snapshot.",
        )
        last_switchover_ms = serializers.FloatField(
            allow_null=True,
            help_text="Latency in milliseconds of the most recent fallback switchover.",
        )
        timeouts_ms = serializers.DictField(
            child=serializers.FloatField(),
            help_text="Configured timeout budgets in milliseconds.",
        )

    class StreamingLLMQualityEvaluatorsViewSet(viewsets.ViewSet):
        """DRF ViewSet exposing R07-F02 Streaming LLM Quality Evaluators endpoints."""

        authentication_classes: list[Any] = []
        permission_classes: list[Any] = []
        renderer_classes = [JSONRenderer, ServerSentEventRenderer]
        pagination_class = None

        service: StreamingLLMQualityEvaluatorsService | None = None
        rbac_policy: LocalRBACPolicy | None = None

        def _service(self) -> StreamingLLMQualityEvaluatorsService:
            return self.service or _get_default_drf_service()

        def _rbac(self) -> LocalRBACPolicy:
            return self.rbac_policy or _get_default_drf_rbac()

        @staticmethod
        def _error_response(exc: Exception, correlation_id: str) -> DRFResponse:
            if isinstance(exc, EvaluatorError):
                return DRFResponse(
                    exc.to_envelope().model_dump(mode="json"),
                    status=exc.http_status,
                    headers={"X-Correlation-Id": exc.correlation_id or correlation_id},
                )
            if isinstance(exc, PydanticValidationError):
                return DRFResponse(
                    _validation_error_envelope(exc, correlation_id).model_dump(mode="json"),
                    status=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    headers={"X-Correlation-Id": correlation_id},
                )
            if isinstance(exc, ValueError):
                return DRFResponse(
                    _bad_request_envelope(exc, correlation_id).model_dump(mode="json"),
                    status=status.HTTP_400_BAD_REQUEST,
                    headers={"X-Correlation-Id": correlation_id},
                )
            raise exc

        @extend_schema(
            summary="Execute a batch or streaming LLM quality evaluation",
            request=StreamingEvalRequestSerializer,
            parameters=[
                OpenApiParameter(
                    name="Idempotency-Key",
                    type=str,
                    location=OpenApiParameter.HEADER,
                    required=True,
                    description="Client-supplied idempotency key scoping deduplication per tenant.",
                ),
                OpenApiParameter(
                    name="X-Tenant-Id",
                    type=str,
                    location=OpenApiParameter.HEADER,
                    required=False,
                    description="Optional target tenant identifier; defaults to the authenticated principal tenant.",
                ),
                OpenApiParameter(
                    name="X-Correlation-Id",
                    type=str,
                    location=OpenApiParameter.HEADER,
                    required=False,
                    description="Optional correlation identifier propagated across logs, traces, and events.",
                ),
                OpenApiParameter(
                    name="stream",
                    type=bool,
                    location=OpenApiParameter.QUERY,
                    required=False,
                    description="When true, stream Server-Sent Events progress frames.",
                ),
            ],
            responses={
                201: StreamingEvalResponseSerializer,
                200: StreamingEvalResponseSerializer,
                400: OpenApiResponse(response=StructuredErrorEnvelopeSerializer, description="Bad request"),
                401: OpenApiResponse(response=StructuredErrorEnvelopeSerializer, description="Unauthenticated"),
                403: OpenApiResponse(response=StructuredErrorEnvelopeSerializer, description="Forbidden"),
                409: OpenApiResponse(response=StructuredErrorEnvelopeSerializer, description="Idempotency conflict"),
                422: OpenApiResponse(response=StructuredErrorEnvelopeSerializer, description="Validation error"),
                503: OpenApiResponse(response=StructuredErrorEnvelopeSerializer, description="Provider unavailable"),
            },
        )
        def create(self, request: DRFRequest) -> DRFResponse | StreamingHttpResponse:
            headers = _normalize_headers(request.headers)
            correlation_id = _resolve_correlation_id(headers)
            try:
                _, tenant_id = _authenticate_and_authorize(
                    self._rbac(),
                    headers,
                    Permission.EVAL_WRITE,
                    correlation_id,
                )
                if not isinstance(request.data, Mapping):
                    raise ValueError("Request body must be a JSON object.")
                eval_request = StreamingEvalRequest.model_validate(dict(request.data))
                idempotency_key = _resolve_idempotency_key(headers)
                stream_mode = _wants_sse(headers, request.query_params.get("stream"), eval_request.stream)
                if stream_mode:
                    events = self._service().stream_batch_evaluation(
                        tenant_id=tenant_id,
                        idempotency_key=idempotency_key,
                        request=eval_request,
                        correlation_id=correlation_id,
                    )
                    response = StreamingHttpResponse(
                        _iter_sse_frames(events),
                        content_type="text/event-stream",
                    )
                    response["Cache-Control"] = "no-cache"
                    response["X-Correlation-Id"] = correlation_id
                    return response

                result = self._service().execute_batch_evaluation(
                    tenant_id=tenant_id,
                    idempotency_key=idempotency_key,
                    request=eval_request,
                    correlation_id=correlation_id,
                )
                http_status = status.HTTP_200_OK if result.idempotent_replay else status.HTTP_201_CREATED
                return DRFResponse(
                    result.model_dump(mode="json"),
                    status=http_status,
                    headers={"X-Correlation-Id": result.correlation_id or correlation_id},
                )
            except (EvaluatorError, PydanticValidationError, ValueError) as exc:
                return self._error_response(exc, correlation_id)

        @extend_schema(
            summary="List tenant-scoped LLM quality evaluation records",
            parameters=[
                OpenApiParameter(
                    name="X-Tenant-Id",
                    type=str,
                    location=OpenApiParameter.HEADER,
                    required=False,
                    description="Optional target tenant identifier; defaults to the authenticated principal tenant.",
                ),
                OpenApiParameter(
                    name="limit",
                    type=int,
                    location=OpenApiParameter.QUERY,
                    required=False,
                    description="Maximum number of records to return (1-500, default 50).",
                ),
                OpenApiParameter(
                    name="offset",
                    type=int,
                    location=OpenApiParameter.QUERY,
                    required=False,
                    description="Zero-based pagination offset (default 0).",
                ),
            ],
            responses={
                200: StreamingEvalListResponseSerializer,
                400: OpenApiResponse(response=StructuredErrorEnvelopeSerializer, description="Bad request"),
                401: OpenApiResponse(response=StructuredErrorEnvelopeSerializer, description="Unauthenticated"),
                403: OpenApiResponse(response=StructuredErrorEnvelopeSerializer, description="Forbidden"),
            },
        )
        def list(self, request: DRFRequest) -> DRFResponse:
            headers = _normalize_headers(request.headers)
            correlation_id = _resolve_correlation_id(headers)
            try:
                _, tenant_id = _authenticate_and_authorize(
                    self._rbac(),
                    headers,
                    Permission.EVAL_READ,
                    correlation_id,
                )
                limit = _parse_bounded_int(
                    request.query_params.get("limit"),
                    default=50,
                    minimum=1,
                    maximum=500,
                    field_name="limit",
                )
                offset = _parse_bounded_int(
                    request.query_params.get("offset"),
                    default=0,
                    minimum=0,
                    maximum=100_000,
                    field_name="offset",
                )
                items = self._service().list_records(
                    tenant_id=tenant_id,
                    limit=limit,
                    offset=offset,
                    correlation_id=correlation_id,
                )
                return DRFResponse(
                    {
                        "items": [item.model_dump(mode="json") for item in items],
                        "count": len(items),
                    },
                    status=status.HTTP_200_OK,
                    headers={"X-Correlation-Id": correlation_id},
                )
            except (EvaluatorError, PydanticValidationError, ValueError) as exc:
                return self._error_response(exc, correlation_id)

        @extend_schema(
            summary="Retrieve a single verified LLM quality evaluation record",
            parameters=[
                OpenApiParameter(
                    name="record_id",
                    type=str,
                    location=OpenApiParameter.PATH,
                    required=True,
                    description="Unique identifier of the evaluation record.",
                ),
                OpenApiParameter(
                    name="X-Tenant-Id",
                    type=str,
                    location=OpenApiParameter.HEADER,
                    required=False,
                    description="Optional target tenant identifier; defaults to the authenticated principal tenant.",
                ),
            ],
            responses={
                200: StreamingEvalResponseSerializer,
                401: OpenApiResponse(response=StructuredErrorEnvelopeSerializer, description="Unauthenticated"),
                403: OpenApiResponse(response=StructuredErrorEnvelopeSerializer, description="Forbidden"),
                404: OpenApiResponse(response=StructuredErrorEnvelopeSerializer, description="Not found"),
                409: OpenApiResponse(response=StructuredErrorEnvelopeSerializer, description="Checksum mismatch"),
            },
        )
        def retrieve(self, request: DRFRequest, record_id: str) -> DRFResponse:
            headers = _normalize_headers(request.headers)
            correlation_id = _resolve_correlation_id(headers)
            try:
                _, tenant_id = _authenticate_and_authorize(
                    self._rbac(),
                    headers,
                    Permission.EVAL_READ,
                    correlation_id,
                )
                result = self._service().get_record(
                    tenant_id=tenant_id,
                    record_id=record_id,
                    correlation_id=correlation_id,
                )
                return DRFResponse(
                    result.model_dump(mode="json"),
                    status=status.HTTP_200_OK,
                    headers={"X-Correlation-Id": result.correlation_id or correlation_id},
                )
            except (EvaluatorError, PydanticValidationError, ValueError) as exc:
                return self._error_response(exc, correlation_id)

        @extend_schema(
            summary="Transition an evaluation record to a new lifecycle state",
            request=StateTransitionRequestSerializer,
            parameters=[
                OpenApiParameter(
                    name="record_id",
                    type=str,
                    location=OpenApiParameter.PATH,
                    required=True,
                    description="Unique identifier of the evaluation record.",
                ),
                OpenApiParameter(
                    name="X-Tenant-Id",
                    type=str,
                    location=OpenApiParameter.HEADER,
                    required=False,
                    description="Optional target tenant identifier; defaults to the authenticated principal tenant.",
                ),
            ],
            responses={
                200: StreamingEvalResponseSerializer,
                400: OpenApiResponse(response=StructuredErrorEnvelopeSerializer, description="Bad request"),
                401: OpenApiResponse(response=StructuredErrorEnvelopeSerializer, description="Unauthenticated"),
                403: OpenApiResponse(response=StructuredErrorEnvelopeSerializer, description="Forbidden"),
                404: OpenApiResponse(response=StructuredErrorEnvelopeSerializer, description="Not found"),
                409: OpenApiResponse(
                    response=StructuredErrorEnvelopeSerializer,
                    description="Invalid state transition or checksum mismatch",
                ),
                422: OpenApiResponse(response=StructuredErrorEnvelopeSerializer, description="Validation error"),
            },
        )
        def transition(self, request: DRFRequest, record_id: str) -> DRFResponse:
            headers = _normalize_headers(request.headers)
            correlation_id = _resolve_correlation_id(headers)
            try:
                _, tenant_id = _authenticate_and_authorize(
                    self._rbac(),
                    headers,
                    Permission.EVAL_WRITE,
                    correlation_id,
                )
                if not isinstance(request.data, Mapping):
                    raise ValueError("Request body must be a JSON object.")
                transition_request = StateTransitionRequest.model_validate(dict(request.data))
                result = self._service().transition_record(
                    tenant_id=tenant_id,
                    record_id=record_id,
                    target_status=transition_request.target_status,
                    reason=transition_request.reason,
                    correlation_id=correlation_id,
                )
                return DRFResponse(
                    result.model_dump(mode="json"),
                    status=status.HTTP_200_OK,
                    headers={"X-Correlation-Id": result.correlation_id or correlation_id},
                )
            except (EvaluatorError, PydanticValidationError, ValueError) as exc:
                return self._error_response(exc, correlation_id)

        @extend_schema(
            summary="Stream Server-Sent Events for an existing evaluation record",
            parameters=[
                OpenApiParameter(
                    name="record_id",
                    type=str,
                    location=OpenApiParameter.PATH,
                    required=True,
                    description="Unique identifier of the evaluation record to stream.",
                ),
                OpenApiParameter(
                    name="X-Tenant-Id",
                    type=str,
                    location=OpenApiParameter.HEADER,
                    required=False,
                    description="Optional target tenant identifier; defaults to the authenticated principal tenant.",
                ),
            ],
            responses={
                200: OpenApiResponse(description="Server-Sent Events stream (text/event-stream)"),
                401: OpenApiResponse(response=StructuredErrorEnvelopeSerializer, description="Unauthenticated"),
                403: OpenApiResponse(response=StructuredErrorEnvelopeSerializer, description="Forbidden"),
                404: OpenApiResponse(response=StructuredErrorEnvelopeSerializer, description="Not found"),
            },
        )
        def stream(self, request: DRFRequest, record_id: str) -> StreamingHttpResponse | DRFResponse:
            headers = _normalize_headers(request.headers)
            correlation_id = _resolve_correlation_id(headers)
            try:
                _, tenant_id = _authenticate_and_authorize(
                    self._rbac(),
                    headers,
                    Permission.EVAL_READ,
                    correlation_id,
                )
                events = self._service().stream_record_events(
                    tenant_id=tenant_id,
                    record_id=record_id,
                    correlation_id=correlation_id,
                )
                response = StreamingHttpResponse(
                    _iter_sse_frames(events),
                    content_type="text/event-stream",
                )
                response["Cache-Control"] = "no-cache"
                response["X-Correlation-Id"] = correlation_id
                return response
            except (EvaluatorError, PydanticValidationError, ValueError) as exc:
                return self._error_response(exc, correlation_id)

        @extend_schema(
            summary="Check persistence adapter and circuit breaker health",
            responses={
                200: HealthzResponseSerializer,
                503: HealthzResponseSerializer,
            },
        )
        def healthz(self, request: DRFRequest) -> DRFResponse:
            headers = _normalize_headers(request.headers)
            correlation_id = _resolve_correlation_id(headers)
            probe = self._service().persistence.healthz_probe()
            http_status = (
                status.HTTP_200_OK if probe.get("status") in {"ok", "degraded"} else status.HTTP_503_SERVICE_UNAVAILABLE
            )
            return DRFResponse(
                probe,
                status=http_status,
                headers={"X-Correlation-Id": correlation_id},
            )


def _parse_bidi_chunks_payload(raw_bytes: bytes, content_type: str) -> tuple[list[StreamEvalChunkRequest], bool]:
    """Parse either an NDJSON body or a JSON array/object body into StreamEvalChunkRequest objects."""
    text = raw_bytes.decode("utf-8").strip()
    if not text:
        raise ValueError("Bidirectional stream payload must not be empty.")

    is_ndjson = "ndjson" in content_type.lower() or "jsonl" in content_type.lower()
    if is_ndjson:
        chunks: list[StreamEvalChunkRequest] = []
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            item = json.loads(stripped)
            chunks.append(StreamEvalChunkRequest.model_validate(item))
        if not chunks:
            raise ValueError("NDJSON stream payload must contain at least one chunk.")
        return chunks, True

    parsed = json.loads(text)
    if isinstance(parsed, list):
        items = parsed
    elif isinstance(parsed, dict) and isinstance(parsed.get("chunks"), list):
        items = parsed["chunks"]
    elif isinstance(parsed, dict):
        items = [parsed]
    else:
        raise ValueError("Bidirectional stream payload must be a JSON array, NDJSON lines, or {'chunks': [...]}.")

    if not items:
        raise ValueError("Bidirectional stream payload must contain at least one chunk.")
    return [StreamEvalChunkRequest.model_validate(item) for item in items], False


def create_standalone_asgi_app(
    service: StreamingLLMQualityEvaluatorsService | None = None,
    rbac_policy: LocalRBACPolicy | None = None,
) -> Any:
    """Create a standalone FastAPI ASGI app exposing R07-F02 REST, SSE, and bidi-stream routes."""

    resolved_service = service or StreamingLLMQualityEvaluatorsService(
        persistence=StreamingLLMQualityEvaluatorsAdapter(db_path=":memory:"),
    )
    resolved_rbac = rbac_policy or LocalRBACPolicy()
    servicer = BidirectionalEvaluatorServicer(resolved_service, resolved_rbac)

    app = FastAPI(
        title="R07-F02 Streaming LLM Quality Evaluators",
        version="2.0.0",
    )
    app.state.service = resolved_service
    app.state.rbac_policy = resolved_rbac
    app.state.servicer = servicer

    def _json_error(exc: Exception, correlation_id: str) -> JSONResponse:
        if isinstance(exc, EvaluatorError):
            return JSONResponse(
                content=exc.to_envelope().model_dump(mode="json"),
                status_code=exc.http_status,
                headers={"X-Correlation-Id": exc.correlation_id or correlation_id},
            )
        if isinstance(exc, PydanticValidationError):
            return JSONResponse(
                content=_validation_error_envelope(exc, correlation_id).model_dump(mode="json"),
                status_code=422,
                headers={"X-Correlation-Id": correlation_id},
            )
        if isinstance(exc, ValueError):
            return JSONResponse(
                content=_bad_request_envelope(exc, correlation_id).model_dump(mode="json"),
                status_code=400,
                headers={"X-Correlation-Id": correlation_id},
            )
        raise exc

    @app.get(f"{BASE_ROUTE_PATH}/healthz")
    async def healthz_endpoint(request: Request) -> JSONResponse:
        headers = _normalize_headers(request.headers)
        correlation_id = _resolve_correlation_id(headers)
        probe = resolved_service.persistence.healthz_probe()
        http_status = 200 if probe.get("status") in {"ok", "degraded"} else 503
        return JSONResponse(
            content=probe,
            status_code=http_status,
            headers={"X-Correlation-Id": correlation_id},
        )

    @app.post(f"{BASE_ROUTE_PATH}/bidi-stream")
    async def bidi_stream_endpoint(request: Request) -> Any:
        headers = _normalize_headers(request.headers)
        correlation_id = _resolve_correlation_id(headers)
        try:
            _authenticate_and_authorize(
                resolved_rbac,
                headers,
                Permission.EVAL_WRITE,
                correlation_id,
            )
            raw_body = await request.body()
            if len(raw_body) > MAX_PAYLOAD_BYTES:
                raise EvaluatorError(
                    f"Request payload exceeds maximum size of {MAX_PAYLOAD_BYTES} bytes.",
                    code="OWN14_PAYLOAD_TOO_LARGE",
                    http_status=413,
                    correlation_id=correlation_id,
                    details={"payload_bytes": len(raw_body), "max_payload_bytes": MAX_PAYLOAD_BYTES},
                )
            content_type = headers.get("content-type", "")
            chunks, is_ndjson = _parse_bidi_chunks_payload(raw_body, content_type)

            async def _chunk_async_iter() -> AsyncIterator[StreamEvalChunkRequest]:
                for chunk in chunks:
                    yield chunk

            responses: list[StreamEvalChunkResponse] = []
            async for item in servicer.AEvaluateStream(_chunk_async_iter(), metadata=headers):
                responses.append(item)

            wants_ndjson = is_ndjson or "ndjson" in headers.get("accept", "").lower()
            if wants_ndjson:

                async def _ndjson_iter() -> AsyncIterator[bytes]:
                    for item in responses:
                        line = json.dumps(item.model_dump(mode="json"), separators=(",", ":"), sort_keys=True)
                        yield f"{line}\n".encode()

                return StreamingResponse(
                    _ndjson_iter(),
                    media_type="application/x-ndjson",
                    headers={"X-Correlation-Id": correlation_id},
                )

            return JSONResponse(
                content={
                    "chunks": [item.model_dump(mode="json") for item in responses],
                    "count": len(responses),
                },
                status_code=200,
                headers={"X-Correlation-Id": correlation_id},
            )
        except (EvaluatorError, PydanticValidationError, ValueError) as exc:
            return _json_error(exc, correlation_id)

    @app.post(BASE_ROUTE_PATH)
    async def create_evaluation_endpoint(request: Request) -> Any:
        headers = _normalize_headers(request.headers)
        correlation_id = _resolve_correlation_id(headers)
        try:
            _, tenant_id = _authenticate_and_authorize(
                resolved_rbac,
                headers,
                Permission.EVAL_WRITE,
                correlation_id,
            )
            raw_bytes = await request.body()
            try:
                parsed = json.loads(raw_bytes.decode("utf-8")) if raw_bytes else None
            except (ValueError, UnicodeDecodeError) as exc:
                raise ValueError("Request body must be valid JSON.") from exc
            if not isinstance(parsed, Mapping):
                raise ValueError("Request body must be a JSON object.")

            eval_request = StreamingEvalRequest.model_validate(dict(parsed))
            idempotency_key = _resolve_idempotency_key(headers)
            stream_mode = _wants_sse(headers, request.query_params.get("stream"), eval_request.stream)
            if stream_mode:
                async_events = resolved_service.astream_batch_evaluation(
                    tenant_id=tenant_id,
                    idempotency_key=idempotency_key,
                    request=eval_request,
                    correlation_id=correlation_id,
                )
                first_event: SSEProgressEvent | None = None
                try:
                    first_event = await anext(async_events)
                except StopAsyncIteration:
                    first_event = None

                async def _sse_async_iter() -> AsyncIterator[bytes]:
                    if first_event is not None:
                        yield first_event.format_sse().encode("utf-8")
                    async for event in async_events:
                        yield event.format_sse().encode("utf-8")

                return StreamingResponse(
                    _sse_async_iter(),
                    media_type="text/event-stream",
                    headers={
                        "Cache-Control": "no-cache",
                        "X-Correlation-Id": correlation_id,
                    },
                )

            result = resolved_service.execute_batch_evaluation(
                tenant_id=tenant_id,
                idempotency_key=idempotency_key,
                request=eval_request,
                correlation_id=correlation_id,
            )
            return JSONResponse(
                content=result.model_dump(mode="json"),
                status_code=200 if result.idempotent_replay else 201,
                headers={"X-Correlation-Id": result.correlation_id or correlation_id},
            )
        except (EvaluatorError, PydanticValidationError, ValueError) as exc:
            return _json_error(exc, correlation_id)

    @app.get(BASE_ROUTE_PATH)
    async def list_evaluations_endpoint(request: Request) -> JSONResponse:
        headers = _normalize_headers(request.headers)
        correlation_id = _resolve_correlation_id(headers)
        try:
            _, tenant_id = _authenticate_and_authorize(
                resolved_rbac,
                headers,
                Permission.EVAL_READ,
                correlation_id,
            )
            limit = _parse_bounded_int(
                request.query_params.get("limit"),
                default=50,
                minimum=1,
                maximum=500,
                field_name="limit",
            )
            offset = _parse_bounded_int(
                request.query_params.get("offset"),
                default=0,
                minimum=0,
                maximum=100_000,
                field_name="offset",
            )
            items = resolved_service.list_records(
                tenant_id=tenant_id,
                limit=limit,
                offset=offset,
                correlation_id=correlation_id,
            )
            return JSONResponse(
                content={
                    "items": [item.model_dump(mode="json") for item in items],
                    "count": len(items),
                },
                status_code=200,
                headers={"X-Correlation-Id": correlation_id},
            )
        except (EvaluatorError, PydanticValidationError, ValueError) as exc:
            return _json_error(exc, correlation_id)

    @app.get(f"{BASE_ROUTE_PATH}/{{record_id}}")
    async def get_evaluation_endpoint(record_id: str, request: Request) -> JSONResponse:
        headers = _normalize_headers(request.headers)
        correlation_id = _resolve_correlation_id(headers)
        try:
            _, tenant_id = _authenticate_and_authorize(
                resolved_rbac,
                headers,
                Permission.EVAL_READ,
                correlation_id,
            )
            result = resolved_service.get_record(
                tenant_id=tenant_id,
                record_id=record_id,
                correlation_id=correlation_id,
            )
            return JSONResponse(
                content=result.model_dump(mode="json"),
                status_code=200,
                headers={"X-Correlation-Id": result.correlation_id or correlation_id},
            )
        except (EvaluatorError, PydanticValidationError, ValueError) as exc:
            return _json_error(exc, correlation_id)

    @app.post(f"{BASE_ROUTE_PATH}/{{record_id}}/transition")
    async def transition_evaluation_endpoint(record_id: str, request: Request) -> JSONResponse:
        headers = _normalize_headers(request.headers)
        correlation_id = _resolve_correlation_id(headers)
        try:
            _, tenant_id = _authenticate_and_authorize(
                resolved_rbac,
                headers,
                Permission.EVAL_WRITE,
                correlation_id,
            )
            raw_bytes = await request.body()
            try:
                parsed = json.loads(raw_bytes.decode("utf-8")) if raw_bytes else None
            except (ValueError, UnicodeDecodeError) as exc:
                raise ValueError("Request body must be valid JSON.") from exc
            if not isinstance(parsed, Mapping):
                raise ValueError("Request body must be a JSON object.")

            transition_request = StateTransitionRequest.model_validate(dict(parsed))
            result = resolved_service.transition_record(
                tenant_id=tenant_id,
                record_id=record_id,
                target_status=transition_request.target_status,
                reason=transition_request.reason,
                correlation_id=correlation_id,
            )
            return JSONResponse(
                content=result.model_dump(mode="json"),
                status_code=200,
                headers={"X-Correlation-Id": result.correlation_id or correlation_id},
            )
        except (EvaluatorError, PydanticValidationError, ValueError) as exc:
            return _json_error(exc, correlation_id)

    @app.get(f"{BASE_ROUTE_PATH}/{{record_id}}/stream")
    async def stream_evaluation_endpoint(record_id: str, request: Request) -> Any:
        headers = _normalize_headers(request.headers)
        correlation_id = _resolve_correlation_id(headers)
        try:
            _, tenant_id = _authenticate_and_authorize(
                resolved_rbac,
                headers,
                Permission.EVAL_READ,
                correlation_id,
            )
            events = resolved_service.stream_record_events(
                tenant_id=tenant_id,
                record_id=record_id,
                correlation_id=correlation_id,
            )

            async def _sse_async_iter() -> AsyncIterator[bytes]:
                for event in events:
                    yield event.format_sse().encode("utf-8")

            return StreamingResponse(
                _sse_async_iter(),
                media_type="text/event-stream",
                headers={
                    "Cache-Control": "no-cache",
                    "X-Correlation-Id": correlation_id,
                },
            )
        except (EvaluatorError, PydanticValidationError, ValueError) as exc:
            return _json_error(exc, correlation_id)

    return app
