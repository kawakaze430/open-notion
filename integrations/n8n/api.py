"""DRF ViewSet, ServerSentEventRenderer, and standalone ASGI app for R07-F13."""

from __future__ import annotations

import os
import json
from collections.abc import Awaitable, Callable, Iterator
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qs

from pydantic import ValidationError

from .auth import AuthenticationError, AuthError, HMACBearerTokenCodec, LocalRBACPolicy, Principal
from .contracts import CONTRACT_ID, ENDPOINT_PATH, FEATURE_ID
from .r03_cloudevents_durable_workflow_bridge_adapter import N8nCloudEventsThinAdapter, SQLiteFallbackStateStore
from .r03_cloudevents_durable_workflow_bridge_schema import (
    BridgeError,
    DispatchBatchRequest,
    EnqueueWorkflowEventRequest,
    OutboxStatus,
    ValidationBridgeError,
)
from .r03_cloudevents_durable_workflow_bridge_service import CloudEventsWorkflowBridgeService

try:
    from django.core.exceptions import ImproperlyConfigured as _ImproperlyConfigured

    _DRF_IMPORT_ERRORS: tuple[type[BaseException], ...] = (ImportError, _ImproperlyConfigured)
except ImportError:
    _DRF_IMPORT_ERRORS = (ImportError,)

_BaseRendererBase: Any
_JSONRenderer: Any
_ViewSetBase: Any
_SerializerBase: Any
_DRFResponse: Any
_StreamingHttpResponse: Any
_drf_action: Any
_drf_serializers: Any

try:
    from django.conf import settings as _django_settings
    from django.core.exceptions import ImproperlyConfigured

    if not _django_settings.configured:
        raise ImproperlyConfigured("Django settings are not configured")
    from django.http import StreamingHttpResponse as _RealStreamingHttpResponse

    from rest_framework import (
        serializers as _real_serializers,
        viewsets as _real_viewsets,
    )
    from rest_framework.decorators import action as _real_action
    from rest_framework.renderers import (
        BaseRenderer as _RealBaseRenderer,
        JSONRenderer as _RealJSONRenderer,
    )
    from rest_framework.response import Response as _RealDRFResponse

    _BaseRendererBase = _RealBaseRenderer
    _JSONRenderer = _RealJSONRenderer
    _ViewSetBase = _real_viewsets.ViewSet
    _SerializerBase = _real_serializers.Serializer
    _DRFResponse = _RealDRFResponse
    _StreamingHttpResponse = _RealStreamingHttpResponse
    _drf_action = _real_action
    _drf_serializers = _real_serializers
    DRF_AVAILABLE = True
except _DRF_IMPORT_ERRORS:
    DRF_AVAILABLE = False

    class _FallbackBaseRenderer:
        media_type = "text/plain"
        format = "txt"
        charset = "utf-8"

        def render(
            self,
            data: Any,
            accepted_media_type: str | None = None,
            renderer_context: dict[str, Any] | None = None,
        ) -> bytes:
            return str(data).encode("utf-8")

    class _FallbackJSONRenderer(_FallbackBaseRenderer):
        media_type = "application/json"
        format = "json"

        def render(
            self,
            data: Any,
            accepted_media_type: str | None = None,
            renderer_context: dict[str, Any] | None = None,
        ) -> bytes:
            return json.dumps(data, sort_keys=True).encode("utf-8")

    class _FallbackViewSet:
        pass

    class _FallbackSerializer:
        pass

    class _FallbackResponse:
        def __init__(self, data: Any = None, status: int = 200, headers: dict[str, str] | None = None) -> None:
            self.data = data
            self.status_code = status
            self.headers = headers or {}

    class _FallbackStreamingHttpResponse:
        def __init__(
            self,
            streaming_content: Iterator[str],
            content_type: str = "text/event-stream",
            status: int = 200,
        ) -> None:
            self.streaming_content = streaming_content
            self.content_type = content_type
            self.status_code = status
            self.headers: dict[str, str] = {"Content-Type": content_type}

        def __setitem__(self, key: str, value: str) -> None:
            self.headers[key] = value

    def _fallback_action(**_kwargs: Any) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        def _decorator(func: Callable[..., Any]) -> Callable[..., Any]:
            return func

        return _decorator

    _BaseRendererBase = _FallbackBaseRenderer
    _JSONRenderer = _FallbackJSONRenderer
    _ViewSetBase = _FallbackViewSet
    _SerializerBase = _FallbackSerializer
    _DRFResponse = _FallbackResponse
    _StreamingHttpResponse = _FallbackStreamingHttpResponse
    _drf_action = _fallback_action
    _drf_serializers = None

_extend_schema: Any
try:
    from django.conf import settings as _django_settings
    from django.core.exceptions import ImproperlyConfigured

    if not _django_settings.configured:
        raise ImproperlyConfigured("Django settings are not configured")
    from drf_spectacular.utils import extend_schema as _real_extend_schema

    _extend_schema = _real_extend_schema
    SPECTACULAR_AVAILABLE = True
except _DRF_IMPORT_ERRORS:
    SPECTACULAR_AVAILABLE = False

    def _fallback_extend_schema(**_kwargs: Any) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        def _decorator(func: Callable[..., Any]) -> Callable[..., Any]:
            return func

        return _decorator

    _extend_schema = _fallback_extend_schema

ASGIReceive = Callable[[], Awaitable[dict[str, Any]]]
ASGISend = Callable[[dict[str, Any]], Awaitable[None]]
ASGIApp = Callable[[dict[str, Any], ASGIReceive, ASGISend], Awaitable[None]]


class ServerSentEventRenderer(_BaseRendererBase):
    """DRF renderer for text/event-stream CloudEvents 1.0 streaming."""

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
        """Render SSE string frames or JSON fallback payload into UTF-8 bytes."""
        if data is None:
            return b""
        if isinstance(data, bytes):
            return data
        if isinstance(data, str):
            return data.encode("utf-8")
        encoded = json.dumps(data, sort_keys=True, separators=(",", ":"))
        return f"event: message\ndata: {encoded}\n\n".encode()


def map_exception_to_http(exc: Exception) -> tuple[int, dict[str, Any]]:
    """Map domain, auth, and validation exceptions to deterministic HTTP JSON responses."""
    if isinstance(exc, AuthError):
        return exc.status_code, {
            "error": exc.error_code,
            "detail": exc.detail,
            "feature_id": FEATURE_ID,
            "contract_id": CONTRACT_ID,
        }
    if isinstance(exc, BridgeError):
        return exc.status_code, {
            "error": exc.error_code,
            "detail": exc.detail,
            "feature_id": FEATURE_ID,
            "contract_id": CONTRACT_ID,
        }
    if isinstance(exc, ValidationError):
        return 400, {
            "error": "validation_error",
            "detail": "Request payload failed schema validation",
            "errors": exc.errors(include_url=False),
            "feature_id": FEATURE_ID,
            "contract_id": CONTRACT_ID,
        }
    return 500, {
        "error": "internal_server_error",
        "detail": str(exc),
        "feature_id": FEATURE_ID,
        "contract_id": CONTRACT_ID,
    }


@dataclass
class BridgeAPIRuntime:
    """Dependency bundle shared by DRF ViewSet and standalone ASGI app."""

    store: SQLiteFallbackStateStore
    adapter: N8nCloudEventsThinAdapter
    rbac_policy: LocalRBACPolicy
    token_codec: HMACBearerTokenCodec
    service: CloudEventsWorkflowBridgeService


_DEFAULT_RUNTIME: BridgeAPIRuntime | None = None


def build_runtime(
    *,
    db_path: str = ":memory:",
    token_secret: str | None = None,
    webhook_secret: str | None = None,
    adapter: N8nCloudEventsThinAdapter | None = None,
) -> BridgeAPIRuntime:
    """Create an isolated BridgeAPIRuntime instance."""
    resolved_token_secret = token_secret or os.environ.get(
        "R07_F13_TOKEN_SECRET",
        "r07-f13-local-hmac-token-signing-secret",
    )
    resolved_webhook_secret = webhook_secret or os.environ.get(
        "R07_F13_WEBHOOK_SECRET",
        "r07-f13-local-webhook-hmac-signing-secret",
    )
    store = SQLiteFallbackStateStore(db_path=db_path)
    thin_adapter = adapter or N8nCloudEventsThinAdapter()
    rbac = LocalRBACPolicy()
    codec = HMACBearerTokenCodec(secret=resolved_token_secret)
    service = CloudEventsWorkflowBridgeService(
        store=store,
        adapter=thin_adapter,
        rbac_policy=rbac,
        webhook_secret=resolved_webhook_secret,
    )
    return BridgeAPIRuntime(
        store=store,
        adapter=thin_adapter,
        rbac_policy=rbac,
        token_codec=codec,
        service=service,
    )


def get_default_runtime() -> BridgeAPIRuntime:
    """Return or lazily initialize the process-default BridgeAPIRuntime."""
    global _DEFAULT_RUNTIME
    if _DEFAULT_RUNTIME is None:
        _DEFAULT_RUNTIME = build_runtime()
    return _DEFAULT_RUNTIME


def set_default_runtime(runtime: BridgeAPIRuntime | None) -> None:
    """Override or reset the process-default BridgeAPIRuntime."""
    global _DEFAULT_RUNTIME
    _DEFAULT_RUNTIME = runtime


def _parse_status_param(raw_status: str | None) -> OutboxStatus | None:
    if not raw_status:
        return None
    try:
        return OutboxStatus(raw_status.strip().upper())
    except ValueError as exc:
        raise ValidationBridgeError(f"Unsupported status filter: {raw_status!r}") from exc


def _parse_int_param(raw_value: str | None, default: int, *, minimum: int, maximum: int) -> int:
    if raw_value is None or raw_value == "":
        return default
    try:
        parsed = int(raw_value)
    except ValueError as exc:
        raise ValidationBridgeError(f"Expected integer query parameter, got {raw_value!r}") from exc
    return max(minimum, min(maximum, parsed))


OutboxEnqueueDRFSerializer: Any
OutboxRecordDRFSerializer: Any
AuditVerificationDRFSerializer: Any
HealthStatusDRFSerializer: Any

if DRF_AVAILABLE:

    class _RealOutboxEnqueueDRFSerializer(_SerializerBase):
        """OpenAPI serializer for enqueueing a CloudEvent."""

        workflow_key = _drf_serializers.CharField(max_length=128)
        target_url = _drf_serializers.URLField(max_length=2048)
        source = _drf_serializers.CharField(max_length=256, required=False, default="/open-notion/workflows")
        subject = _drf_serializers.CharField(max_length=256, required=False, allow_null=True)
        event_type = _drf_serializers.CharField(max_length=256, required=False)
        idempotency_key = _drf_serializers.CharField(max_length=256, required=False)
        payload = _drf_serializers.DictField(required=False, default=dict)
        max_retries = _drf_serializers.IntegerField(required=False, default=3, min_value=0, max_value=20)
        metadata = _drf_serializers.DictField(required=False, default=dict)

    class _RealOutboxRecordDRFSerializer(_SerializerBase):
        """OpenAPI serializer representing a persisted CloudEvents outbox record."""

        record_id = _drf_serializers.CharField()
        tenant_id = _drf_serializers.CharField()
        workflow_key = _drf_serializers.CharField()
        target_url = _drf_serializers.URLField()
        idempotency_key = _drf_serializers.CharField()
        payload_hash = _drf_serializers.CharField()
        status = _drf_serializers.CharField()
        attempt_count = _drf_serializers.IntegerField()
        max_retries = _drf_serializers.IntegerField()
        signature_header = _drf_serializers.CharField()
        degraded_mode = _drf_serializers.CharField()
        created_at = _drf_serializers.CharField()
        updated_at = _drf_serializers.CharField()

    class _RealAuditVerificationDRFSerializer(_SerializerBase):
        """OpenAPI serializer for SHA-256 audit chain verification results."""

        record_id = _drf_serializers.CharField()
        tenant_id = _drf_serializers.CharField()
        valid = _drf_serializers.BooleanField()
        checked_entries = _drf_serializers.IntegerField()
        head_hash = _drf_serializers.CharField(allow_null=True)
        broken_at_entry_id = _drf_serializers.IntegerField(allow_null=True)
        reason = _drf_serializers.CharField(allow_null=True)

    class _RealHealthStatusDRFSerializer(_SerializerBase):
        """OpenAPI serializer for healthz responses."""

        status = _drf_serializers.CharField()
        feature_id = _drf_serializers.CharField()
        contract_id = _drf_serializers.CharField()
        contract_version = _drf_serializers.CharField()
        table_name = _drf_serializers.CharField()
        store_ok = _drf_serializers.BooleanField()
        degraded_mode = _drf_serializers.CharField()
        pending_outbox_count = _drf_serializers.IntegerField()
        dead_letter_count = _drf_serializers.IntegerField()

    OutboxEnqueueDRFSerializer = _RealOutboxEnqueueDRFSerializer
    OutboxRecordDRFSerializer = _RealOutboxRecordDRFSerializer
    AuditVerificationDRFSerializer = _RealAuditVerificationDRFSerializer
    HealthStatusDRFSerializer = _RealHealthStatusDRFSerializer
else:
    OutboxEnqueueDRFSerializer = _SerializerBase
    OutboxRecordDRFSerializer = _SerializerBase
    AuditVerificationDRFSerializer = _SerializerBase
    HealthStatusDRFSerializer = _SerializerBase


class CloudEventsWorkflowBridgeViewSet(_ViewSetBase):
    """DRF ViewSet exposing the R07-F13 CloudEvents & Durable Workflow Bridge."""

    lookup_field = "record_id"
    lookup_url_kwarg = "record_id"
    authentication_classes: list[Any] = []
    permission_classes: list[Any] = []
    renderer_classes: list[Any] = [_JSONRenderer, ServerSentEventRenderer]
    serializer_class: Any = OutboxRecordDRFSerializer
    runtime: BridgeAPIRuntime | None = None

    def _get_runtime(self) -> BridgeAPIRuntime:
        return self.runtime if self.runtime is not None else get_default_runtime()

    def _authenticate(self, request: Any) -> Principal:
        auth_header = ""
        if hasattr(request, "headers"):
            auth_header = str(request.headers.get("Authorization", ""))
        if not auth_header and hasattr(request, "META"):
            auth_header = str(request.META.get("HTTP_AUTHORIZATION", ""))
        if not auth_header:
            raise AuthenticationError("Missing Authorization bearer header")
        return self._get_runtime().token_codec.verify_token(auth_header)

    def _wants_sse(self, request: Any) -> bool:
        accept = ""
        if hasattr(request, "headers"):
            accept = str(request.headers.get("Accept", ""))
        elif hasattr(request, "META"):
            accept = str(request.META.get("HTTP_ACCEPT", ""))
        query_params = getattr(request, "query_params", None) or getattr(request, "GET", {})
        stream_flag = str(query_params.get("stream", "")).lower() in {"1", "true", "yes"}
        return "text/event-stream" in accept.lower() or stream_flag

    @_extend_schema(
        summary="List CloudEvents outbox records or stream SSE",
        responses={200: OutboxRecordDRFSerializer(many=True) if DRF_AVAILABLE else None},
        tags=["R07-F13 CloudEvents Workflow Bridge"],
    )
    def list(self, request: Any) -> Any:
        """List tenant-scoped outbox records or stream CloudEvents via SSE."""
        try:
            principal = self._authenticate(request)
            query_params = getattr(request, "query_params", None) or getattr(request, "GET", {})
            status_filter = _parse_status_param(query_params.get("status"))
            limit = _parse_int_param(query_params.get("limit"), 50, minimum=1, maximum=200)
            offset = _parse_int_param(query_params.get("offset"), 0, minimum=0, maximum=10000)

            service = self._get_runtime().service
            if self._wants_sse(request):
                resp = _StreamingHttpResponse(
                    service.stream_events(principal, status=status_filter, limit=limit),
                    content_type="text/event-stream",
                )
                resp["Cache-Control"] = "no-cache"
                return resp

            records = service.list_records(principal, status=status_filter, limit=limit, offset=offset)
            return _DRFResponse(
                {
                    "feature_id": FEATURE_ID,
                    "contract_id": CONTRACT_ID,
                    "count": len(records),
                    "items": [rec.model_dump(mode="json") for rec in records],
                },
                status=200,
            )
        except Exception as exc:
            code, body = map_exception_to_http(exc)
            return _DRFResponse(body, status=code)

    @_extend_schema(
        summary="Enqueue a CloudEvent into the transactional outbox",
        request=OutboxEnqueueDRFSerializer if DRF_AVAILABLE else None,
        responses={201: OutboxRecordDRFSerializer if DRF_AVAILABLE else None},
        tags=["R07-F13 CloudEvents Workflow Bridge"],
    )
    def create(self, request: Any) -> Any:
        """Enqueue a CloudEvent or replay an idempotent duplicate."""
        try:
            principal = self._authenticate(request)
            raw_data = dict(getattr(request, "data", {}) or {})
            if "idempotency_key" not in raw_data and hasattr(request, "headers"):
                header_key = request.headers.get("Idempotency-Key")
                if header_key:
                    raw_data["idempotency_key"] = str(header_key)
            enqueue_req = EnqueueWorkflowEventRequest.model_validate(raw_data)
            result = self._get_runtime().service.enqueue_event(principal, enqueue_req)
            http_status = 200 if result.replayed else 201
            return _DRFResponse(result.model_dump(mode="json"), status=http_status)
        except Exception as exc:
            code, body = map_exception_to_http(exc)
            return _DRFResponse(body, status=code)

    @_extend_schema(
        summary="Retrieve a single CloudEvents outbox record",
        responses={200: OutboxRecordDRFSerializer if DRF_AVAILABLE else None},
        tags=["R07-F13 CloudEvents Workflow Bridge"],
    )
    def retrieve(self, request: Any, record_id: str | None = None) -> Any:
        """Fetch an outbox record with strict tenant isolation."""
        try:
            principal = self._authenticate(request)
            if not record_id:
                raise ValidationBridgeError("record_id is required")
            record = self._get_runtime().service.get_record(principal, record_id)
            return _DRFResponse(record.model_dump(mode="json"), status=200)
        except Exception as exc:
            code, body = map_exception_to_http(exc)
            return _DRFResponse(body, status=code)

    @_extend_schema(
        summary="Verify SHA-256 hash-chained audit trail for an outbox record",
        responses={200: AuditVerificationDRFSerializer if DRF_AVAILABLE else None},
        tags=["R07-F13 CloudEvents Workflow Bridge"],
    )
    @_drf_action(detail=True, methods=["get"], url_path="verify")
    def verify(self, request: Any, record_id: str | None = None) -> Any:
        """Verify cryptographic integrity of a record's audit chain."""
        try:
            principal = self._authenticate(request)
            if not record_id:
                raise ValidationBridgeError("record_id is required")
            result = self._get_runtime().service.verify_audit_chain(principal, record_id)
            return _DRFResponse(result.model_dump(mode="json"), status=200)
        except Exception as exc:
            code, body = map_exception_to_http(exc)
            return _DRFResponse(body, status=code)

    @_extend_schema(
        summary="Replay a dead-lettered CloudEvents outbox record",
        responses={200: OutboxRecordDRFSerializer if DRF_AVAILABLE else None},
        tags=["R07-F13 CloudEvents Workflow Bridge"],
    )
    @_drf_action(detail=True, methods=["post"], url_path="replay")
    def replay(self, request: Any, record_id: str | None = None) -> Any:
        """Requeue a dead-lettered outbox record."""
        try:
            principal = self._authenticate(request)
            if not record_id:
                raise ValidationBridgeError("record_id is required")
            record = self._get_runtime().service.replay_dead_letter(principal, record_id)
            return _DRFResponse(record.model_dump(mode="json"), status=200)
        except Exception as exc:
            code, body = map_exception_to_http(exc)
            return _DRFResponse(body, status=code)

    @_extend_schema(
        summary="Poll due outbox records and dispatch to n8n targets",
        responses={200: OutboxRecordDRFSerializer if DRF_AVAILABLE else None},
        tags=["R07-F13 CloudEvents Workflow Bridge"],
    )
    @_drf_action(detail=False, methods=["post"], url_path="dispatch")
    def dispatch_batch(self, request: Any) -> Any:
        """Execute a deterministic lease-and-dispatch polling cycle."""
        try:
            principal = self._authenticate(request)
            raw_data = dict(getattr(request, "data", {}) or {})
            dispatch_req = DispatchBatchRequest.model_validate(raw_data) if raw_data else DispatchBatchRequest()
            result = self._get_runtime().service.poll_and_dispatch(principal, dispatch_req)
            return _DRFResponse(result.model_dump(mode="json"), status=200)
        except Exception as exc:
            code, body = map_exception_to_http(exc)
            return _DRFResponse(body, status=code)

    @_extend_schema(
        summary="Fetch OTel-compatible workflow bridge metrics",
        responses={200: OutboxRecordDRFSerializer if DRF_AVAILABLE else None},
        tags=["R07-F13 CloudEvents Workflow Bridge"],
    )
    @_drf_action(detail=False, methods=["get"], url_path="metrics")
    def metrics(self, request: Any) -> Any:
        """Return OpenTelemetry-compatible metrics snapshot."""
        try:
            principal = self._authenticate(request)
            snapshot = self._get_runtime().service.get_metrics_snapshot(principal)
            return _DRFResponse(snapshot.model_dump(mode="json"), status=200)
        except Exception as exc:
            code, body = map_exception_to_http(exc)
            return _DRFResponse(body, status=code)

    @_extend_schema(
        summary="Stream CloudEvents 1.0 records over SSE",
        responses={200: OutboxRecordDRFSerializer if DRF_AVAILABLE else None},
        tags=["R07-F13 CloudEvents Workflow Bridge"],
    )
    @_drf_action(detail=False, methods=["get"], url_path="stream")
    def stream(self, request: Any) -> Any:
        """Stream tenant-scoped CloudEvents as text/event-stream."""
        try:
            principal = self._authenticate(request)
            query_params = getattr(request, "query_params", None) or getattr(request, "GET", {})
            status_filter = _parse_status_param(query_params.get("status"))
            limit = _parse_int_param(query_params.get("limit"), 50, minimum=1, maximum=200)
            resp = _StreamingHttpResponse(
                self._get_runtime().service.stream_events(principal, status=status_filter, limit=limit),
                content_type="text/event-stream",
            )
            resp["Cache-Control"] = "no-cache"
            return resp
        except Exception as exc:
            code, body = map_exception_to_http(exc)
            return _DRFResponse(body, status=code)

    @_extend_schema(
        summary="Health probe for R07-F13 durable workflow bridge",
        responses={200: HealthStatusDRFSerializer if DRF_AVAILABLE else None},
        tags=["R07-F13 CloudEvents Workflow Bridge"],
    )
    @_drf_action(detail=False, methods=["get"], url_path="healthz")
    def healthz(self, request: Any) -> Any:
        """Return unauthenticated bridge and SQLite outbox health."""
        _ = request
        health = self._get_runtime().service.health_check()
        return _DRFResponse(health.model_dump(mode="json"), status=200)


async def _read_asgi_body(receive: ASGIReceive) -> bytes:
    chunks: list[bytes] = []
    while True:
        message = await receive()
        body = message.get("body", b"")
        if body:
            chunks.append(bytes(body))
        if not message.get("more_body", False):
            break
    return b"".join(chunks)


async def _send_asgi_json(send: ASGISend, status_code: int, payload: dict[str, Any]) -> None:
    body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": status_code,
            "headers": [
                (b"content-type", b"application/json; charset=utf-8"),
                (b"content-length", str(len(body)).encode("ascii")),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body, "more_body": False})


async def _send_asgi_sse(send: ASGISend, frames: Iterator[str]) -> None:
    await send(
        {
            "type": "http.response.start",
            "status": 200,
            "headers": [
                (b"content-type", b"text/event-stream; charset=utf-8"),
                (b"cache-control", b"no-cache"),
            ],
        }
    )
    for frame in frames:
        await send({"type": "http.response.body", "body": frame.encode("utf-8"), "more_body": True})
    await send({"type": "http.response.body", "body": b"", "more_body": False})


def create_standalone_asgi_app(
    *,
    service: CloudEventsWorkflowBridgeService,
    token_codec: HMACBearerTokenCodec,
    base_path: str = ENDPOINT_PATH,
) -> ASGIApp:
    """Create a standalone ASGI 3.0 application for R07-F13 without Django."""
    normalized_base = base_path.rstrip("/")

    async def app(scope: dict[str, Any], receive: ASGIReceive, send: ASGISend) -> None:
        if scope.get("type") != "http":
            return

        method = str(scope.get("method", "GET")).upper()
        raw_path = str(scope.get("path", "/"))
        query_string = bytes(scope.get("query_string", b"")).decode("utf-8", errors="replace")
        query = {k: v[-1] for k, v in parse_qs(query_string).items() if v}
        headers = {bytes(k).decode("latin-1").lower(): bytes(v).decode("latin-1") for k, v in scope.get("headers", [])}

        if raw_path.rstrip("/") == "/healthz":
            health = service.health_check()
            await _send_asgi_json(send, 200, health.model_dump(mode="json"))
            return

        if not raw_path.startswith(normalized_base):
            await _send_asgi_json(send, 404, {"error": "not_found", "detail": f"Unknown path: {raw_path}"})
            return

        suffix = raw_path[len(normalized_base) :].strip("/")
        segments = [seg for seg in suffix.split("/") if seg] if suffix else []

        if segments == ["healthz"] and method == "GET":
            health = service.health_check()
            await _send_asgi_json(send, 200, health.model_dump(mode="json"))
            return

        try:
            auth_header = headers.get("authorization", "")
            if not auth_header:
                raise AuthenticationError("Missing Authorization bearer header")
            principal = token_codec.verify_token(auth_header)

            if not segments:
                if method == "GET":
                    status_filter = _parse_status_param(query.get("status"))
                    limit = _parse_int_param(query.get("limit"), 50, minimum=1, maximum=200)
                    offset = _parse_int_param(query.get("offset"), 0, minimum=0, maximum=10000)
                    wants_sse = "text/event-stream" in headers.get("accept", "").lower() or query.get("stream") in {
                        "1",
                        "true",
                    }
                    if wants_sse:
                        await _send_asgi_sse(send, service.stream_events(principal, status=status_filter, limit=limit))
                        return
                    records = service.list_records(principal, status=status_filter, limit=limit, offset=offset)
                    await _send_asgi_json(
                        send,
                        200,
                        {
                            "feature_id": FEATURE_ID,
                            "contract_id": CONTRACT_ID,
                            "count": len(records),
                            "items": [rec.model_dump(mode="json") for rec in records],
                        },
                    )
                    return

                if method == "POST":
                    body_bytes = await _read_asgi_body(receive)
                    try:
                        payload_obj = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
                    except json.JSONDecodeError as exc:
                        raise ValidationBridgeError("Request body must be valid JSON") from exc
                    if not isinstance(payload_obj, dict):
                        raise ValidationBridgeError("Request body must be a JSON object")
                    if "idempotency_key" not in payload_obj and "idempotency-key" in headers:
                        payload_obj["idempotency_key"] = headers["idempotency-key"]
                    enqueue_req = EnqueueWorkflowEventRequest.model_validate(payload_obj)
                    result = service.enqueue_event(principal, enqueue_req)
                    await _send_asgi_json(send, 200 if result.replayed else 201, result.model_dump(mode="json"))
                    return

                await _send_asgi_json(send, 405, {"error": "method_not_allowed", "detail": f"Method {method} denied"})
                return

            if segments == ["dispatch"]:
                if method != "POST":
                    await _send_asgi_json(send, 405, {"error": "method_not_allowed", "detail": "Use POST"})
                    return
                body_bytes = await _read_asgi_body(receive)
                raw_obj = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
                dispatch_req = DispatchBatchRequest.model_validate(raw_obj) if raw_obj else DispatchBatchRequest()
                dispatch_result = service.poll_and_dispatch(principal, dispatch_req)
                await _send_asgi_json(send, 200, dispatch_result.model_dump(mode="json"))
                return

            if segments == ["metrics"]:
                if method != "GET":
                    await _send_asgi_json(send, 405, {"error": "method_not_allowed", "detail": "Use GET"})
                    return
                snapshot = service.get_metrics_snapshot(principal)
                await _send_asgi_json(send, 200, snapshot.model_dump(mode="json"))
                return

            if segments == ["stream"]:
                if method != "GET":
                    await _send_asgi_json(send, 405, {"error": "method_not_allowed", "detail": "Use GET"})
                    return
                status_filter = _parse_status_param(query.get("status"))
                limit = _parse_int_param(query.get("limit"), 50, minimum=1, maximum=200)
                await _send_asgi_sse(send, service.stream_events(principal, status=status_filter, limit=limit))
                return

            if len(segments) == 1:
                if method != "GET":
                    await _send_asgi_json(send, 405, {"error": "method_not_allowed", "detail": "Use GET"})
                    return
                record = service.get_record(principal, segments[0])
                await _send_asgi_json(send, 200, record.model_dump(mode="json"))
                return

            if len(segments) == 2 and segments[1] == "verify":
                if method != "GET":
                    await _send_asgi_json(send, 405, {"error": "method_not_allowed", "detail": "Use GET"})
                    return
                verification = service.verify_audit_chain(principal, segments[0])
                await _send_asgi_json(send, 200, verification.model_dump(mode="json"))
                return

            if len(segments) == 2 and segments[1] == "replay":
                if method != "POST":
                    await _send_asgi_json(send, 405, {"error": "method_not_allowed", "detail": "Use POST"})
                    return
                replayed_record = service.replay_dead_letter(principal, segments[0])
                await _send_asgi_json(send, 200, replayed_record.model_dump(mode="json"))
                return

            await _send_asgi_json(send, 404, {"error": "not_found", "detail": f"Unknown route: {raw_path}"})
        except Exception as exc:
            status_code, error_payload = map_exception_to_http(exc)
            await _send_asgi_json(send, status_code, error_payload)

    return app
