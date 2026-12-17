from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from typing import Any, TypeVar
from urllib.parse import parse_qs

from pydantic import ValidationError as PydanticValidationError

from .auth import AuthError, ForbiddenError, Principal, extract_bearer_token
from .contracts import CONTRACT_METADATA, ENDPOINT_PATH
from .typed_mcp_server_tool_schema_contract_schema import (
    ApprovalTransitionRequest,
    InvocationStatus,
    MCPContractError,
    ToolInvocationRequest,
)
from .typed_mcp_server_tool_schema_contract_service import TypedMCPServerToolSchemaContractService

try:
    from django.core.exceptions import ImproperlyConfigured as _DjangoImproperlyConfigured

    _DRF_IMPORT_ERRORS: tuple[type[BaseException], ...] = (ImportError, _DjangoImproperlyConfigured)
except ImportError:
    _DRF_IMPORT_ERRORS = (ImportError,)

_F = TypeVar("_F", bound=Callable[..., Any])


def _noop_decorator(*args: Any, **kwargs: Any) -> Callable[[_F], _F]:
    def _decorator(func: _F) -> _F:
        return func

    return _decorator


_StreamingHttpResponse: Any = None
_serializers: Any = None
_drf_status: Any = None
_BaseRenderer: Any = object
_JSONRenderer: Any = object
_ViewSetBase: Any = object
_Response: Any = None
_action: Any = _noop_decorator
_extend_schema: Any = _noop_decorator

try:
    from django.conf import settings as _django_settings
    from django.core.exceptions import ImproperlyConfigured

    if not _django_settings.configured:
        raise ImproperlyConfigured("Django settings are not configured")

    from django.http import StreamingHttpResponse as _DjangoStreamingHttpResponse

    from rest_framework import (
        serializers as _drf_serializers,
        status as _drf_status_mod,
        viewsets as _drf_viewsets,
    )
    from rest_framework.decorators import action as _drf_action
    from rest_framework.renderers import (
        BaseRenderer as _DRFBaseRenderer,
        JSONRenderer as _DRFJSONRenderer,
    )
    from rest_framework.response import Response as _DRFResponse

    DRF_AVAILABLE = True
    _StreamingHttpResponse = _DjangoStreamingHttpResponse
    _serializers = _drf_serializers
    _drf_status = _drf_status_mod
    _BaseRenderer = _DRFBaseRenderer
    _JSONRenderer = _DRFJSONRenderer
    _ViewSetBase = _drf_viewsets.ViewSet
    _Response = _DRFResponse
    _action = _drf_action
except _DRF_IMPORT_ERRORS:
    DRF_AVAILABLE = False

try:
    from django.conf import settings as _spectacular_django_settings
    from django.core.exceptions import ImproperlyConfigured as _SpectacularImproperlyConfigured

    if not _spectacular_django_settings.configured:
        raise _SpectacularImproperlyConfigured("Django settings are not configured")

    from drf_spectacular.utils import extend_schema as _spectacular_extend_schema

    SPECTACULAR_AVAILABLE = True
    _extend_schema = _spectacular_extend_schema
except _DRF_IMPORT_ERRORS:
    SPECTACULAR_AVAILABLE = False


_DEFAULT_SERVICE: TypedMCPServerToolSchemaContractService | None = None


def get_default_service() -> TypedMCPServerToolSchemaContractService:
    """Return the process-wide default R07-F12 service singleton."""
    global _DEFAULT_SERVICE
    if _DEFAULT_SERVICE is None:
        _DEFAULT_SERVICE = TypedMCPServerToolSchemaContractService()
    return _DEFAULT_SERVICE


def set_default_service(service: TypedMCPServerToolSchemaContractService | None) -> None:
    """Override or reset the default R07-F12 service (useful for tests)."""
    global _DEFAULT_SERVICE
    _DEFAULT_SERVICE = service


def map_exception_to_http(exc: Exception) -> tuple[int, dict[str, Any]]:
    """Map domain, auth, and validation exceptions to deterministic HTTP status and JSON body."""
    if isinstance(exc, AuthError):
        return exc.status_code, {"error_code": exc.error_code, "detail": str(exc)}
    if isinstance(exc, ForbiddenError):
        return exc.status_code, {"error_code": exc.error_code, "detail": str(exc)}
    if isinstance(exc, MCPContractError):
        body: dict[str, Any] = {"error_code": exc.error_code, "detail": exc.message}
        if exc.details:
            body["details"] = exc.details
        return exc.status_code, body
    if isinstance(exc, PydanticValidationError):
        return 400, {
            "error_code": "SCHEMA_VALIDATION_ERROR",
            "detail": "Request payload failed schema validation",
            "details": {"errors": exc.errors()},
        }
    return 500, {"error_code": "INTERNAL_SERVER_ERROR", "detail": "Unexpected internal error"}


class ServerSentEventRenderer(_BaseRenderer):
    """DRF-compatible Server-Sent Events (text/event-stream) renderer."""

    media_type = "text/event-stream"
    format = "sse"
    charset = "utf-8"

    def render(
        self,
        data: Any,
        accepted_media_type: str | None = None,
        renderer_context: dict[str, Any] | None = None,
    ) -> bytes:
        """Render SSE chunks or JSON fallback payload as UTF-8 bytes."""
        if data is None:
            return b""
        if isinstance(data, bytes):
            return data
        if isinstance(data, str):
            return data.encode(self.charset)
        if isinstance(data, list) and all(isinstance(item, str) for item in data):
            return "".join(data).encode(self.charset)
        return f"data: {json.dumps(data, sort_keys=True, default=str)}\n\n".encode(self.charset)


_INVOCATION_REQ_SER: Any = None
_APPROVAL_REQ_SER: Any = None
_RECORD_RESP_SER: Any = None
_VERIFY_RESP_SER: Any = None
_HEALTH_RESP_SER: Any = None

if DRF_AVAILABLE:
    _SerializerBase: Any = _serializers.Serializer

    class InvocationRequestSerializer(_SerializerBase):
        """OpenAPI serializer for POST / tool invocation requests."""

        tool_name = _serializers.CharField(max_length=128)
        arguments = _serializers.DictField(required=False, default=dict)
        r22_capability_token = _serializers.CharField()
        idempotency_key = _serializers.CharField(required=False, allow_null=True, max_length=128)
        contract_version = _serializers.CharField(required=False, default=CONTRACT_METADATA.contract_version)
        dry_run = _serializers.BooleanField(required=False, default=False)

    class ApprovalTransitionSerializer(_SerializerBase):
        """OpenAPI serializer for PATCH /<record_id>/ HITL approval transitions."""

        action = _serializers.ChoiceField(choices=["APPROVE", "REJECT"])
        reason = _serializers.CharField(required=False, allow_blank=True, max_length=512)
        execute_on_approve = _serializers.BooleanField(required=False, default=True)

    class InvocationRecordSerializer(_SerializerBase):
        """OpenAPI serializer for persisted MCP tool invocation records."""

        record_id = _serializers.CharField()
        tenant_id = _serializers.CharField()
        tool_name = _serializers.CharField()
        arguments = _serializers.DictField()
        status = _serializers.CharField()
        requires_hitl = _serializers.BooleanField()
        created_by = _serializers.CharField()
        approved_by = _serializers.CharField(allow_null=True)
        rejection_reason = _serializers.CharField(allow_null=True)
        idempotency_key = _serializers.CharField(allow_null=True)
        request_hash = _serializers.CharField()
        result = _serializers.DictField(allow_null=True)
        degraded = _serializers.BooleanField()
        degraded_reason = _serializers.CharField()
        proxy_overhead_ms = _serializers.FloatField()
        sla_met = _serializers.BooleanField()
        created_at = _serializers.CharField()
        updated_at = _serializers.CharField()
        audit_chain = _serializers.ListField(child=_serializers.DictField())

    class AuditVerificationSerializer(_SerializerBase):
        """OpenAPI serializer for GET /<record_id>/verify/ responses."""

        record_id = _serializers.CharField()
        tenant_id = _serializers.CharField()
        valid = _serializers.BooleanField()
        entries_checked = _serializers.IntegerField()
        broken_at_seq = _serializers.IntegerField(allow_null=True)
        reason = _serializers.CharField(allow_null=True)
        head_hash = _serializers.CharField()

    class HealthCheckSerializer(_SerializerBase):
        """OpenAPI serializer for GET /healthz/ responses."""

        status = _serializers.CharField()
        feature_id = _serializers.CharField()
        contract_id = _serializers.CharField()
        contract_version = _serializers.CharField()
        downstream_healthy = _serializers.BooleanField()
        degraded_mode = _serializers.BooleanField()
        sqlite_table = _serializers.CharField()
        registered_tools = _serializers.ListField(child=_serializers.CharField())
        metrics = _serializers.DictField()

    _INVOCATION_REQ_SER = InvocationRequestSerializer
    _APPROVAL_REQ_SER = ApprovalTransitionSerializer
    _RECORD_RESP_SER = InvocationRecordSerializer
    _VERIFY_RESP_SER = AuditVerificationSerializer
    _HEALTH_RESP_SER = HealthCheckSerializer


class TypedMCPServerViewSet(_ViewSetBase):
    """DRF ViewSet exposing the R07-F12 Typed MCP Server & Tool-Schema Contract API."""

    renderer_classes = [_JSONRenderer, ServerSentEventRenderer] if DRF_AVAILABLE else []
    authentication_classes: list[Any] = []
    permission_classes: list[Any] = []
    service: TypedMCPServerToolSchemaContractService | None = None

    def _get_service(self) -> TypedMCPServerToolSchemaContractService:
        return self.service if self.service is not None else get_default_service()

    def _authenticate(self, request: Any) -> Principal:
        auth_header = request.META.get("HTTP_AUTHORIZATION")
        token = extract_bearer_token(auth_header if isinstance(auth_header, str) else None)
        return self._get_service().token_codec.verify_token(token)

    @_extend_schema(
        summary="List tenant MCP tool invocations or stream SSE CloudEvents",
        responses={200: _RECORD_RESP_SER},
        tags=["R07-F12 MCP Gateway"],
    )
    def list(self, request: Any) -> Any:
        """GET / - List tenant invocations or stream CloudEvents over SSE."""
        try:
            principal = self._authenticate(request)
            accept = str(request.META.get("HTTP_ACCEPT", ""))
            stream_flag = str(request.query_params.get("stream", "")).lower() in ("1", "true", "yes")
            if "text/event-stream" in accept or stream_flag:
                events = self._get_service().stream_sse_events(principal)
                return _StreamingHttpResponse(events, content_type="text/event-stream")

            raw_status = request.query_params.get("status")
            status_filter = InvocationStatus(raw_status) if raw_status else None
            raw_limit = request.query_params.get("limit", "50")
            limit = int(raw_limit) if str(raw_limit).isdigit() else 50
            records = self._get_service().list_records(principal, limit=limit, status=status_filter)
            return _Response(
                {
                    "count": len(records),
                    "results": [rec.model_dump(mode="json") for rec in records],
                },
                status=_drf_status.HTTP_200_OK,
            )
        except Exception as exc:
            code, body = map_exception_to_http(exc)
            return _Response(body, status=code)

    @_extend_schema(
        summary="Invoke a typed MCP tool with strict JSON-Schema and R22 capability verification",
        request=_INVOCATION_REQ_SER,
        responses={200: _RECORD_RESP_SER, 201: _RECORD_RESP_SER, 202: _RECORD_RESP_SER},
        tags=["R07-F12 MCP Gateway"],
    )
    def create(self, request: Any) -> Any:
        """POST / - Invoke a typed MCP tool."""
        try:
            principal = self._authenticate(request)
            payload = dict(request.data) if isinstance(request.data, dict) else {}
            if not payload.get("idempotency_key"):
                header_idem = request.META.get("HTTP_IDEMPOTENCY_KEY")
                if isinstance(header_idem, str) and header_idem.strip():
                    payload["idempotency_key"] = header_idem.strip()
            inv_req = ToolInvocationRequest.model_validate(payload)
            record, is_replay = self._get_service().invoke_tool(principal, inv_req)
            if is_replay:
                http_status = _drf_status.HTTP_200_OK
            elif record.status == InvocationStatus.PENDING_APPROVAL:
                http_status = _drf_status.HTTP_202_ACCEPTED
            else:
                http_status = _drf_status.HTTP_201_CREATED
            return _Response(record.model_dump(mode="json"), status=http_status)
        except Exception as exc:
            code, body = map_exception_to_http(exc)
            return _Response(body, status=code)

    @_extend_schema(
        summary="Retrieve a single MCP tool invocation record",
        responses={200: _RECORD_RESP_SER},
        tags=["R07-F12 MCP Gateway"],
    )
    def retrieve(self, request: Any, pk: str | None = None) -> Any:
        """GET /<record_id>/ - Fetch an invocation record scoped to caller's tenant."""
        try:
            principal = self._authenticate(request)
            record = self._get_service().get_record(principal, str(pk or ""))
            return _Response(record.model_dump(mode="json"), status=_drf_status.HTTP_200_OK)
        except Exception as exc:
            code, body = map_exception_to_http(exc)
            return _Response(body, status=code)

    @_extend_schema(
        summary="Approve or reject a pending HITL MCP tool invocation",
        request=_APPROVAL_REQ_SER,
        responses={200: _RECORD_RESP_SER},
        tags=["R07-F12 MCP Gateway"],
    )
    def partial_update(self, request: Any, pk: str | None = None) -> Any:
        """PATCH /<record_id>/ - Transition HITL approval state machine."""
        try:
            principal = self._authenticate(request)
            payload = dict(request.data) if isinstance(request.data, dict) else {}
            transition_req = ApprovalTransitionRequest.model_validate(payload)
            record = self._get_service().transition_approval(principal, str(pk or ""), transition_req)
            return _Response(record.model_dump(mode="json"), status=_drf_status.HTTP_200_OK)
        except Exception as exc:
            code, body = map_exception_to_http(exc)
            return _Response(body, status=code)

    @_extend_schema(
        summary="Verify SHA-256 hash-chained audit trail integrity",
        responses={200: _VERIFY_RESP_SER},
        tags=["R07-F12 MCP Gateway"],
    )
    @_action(detail=True, methods=["get"], url_path="verify")
    def verify(self, request: Any, pk: str | None = None) -> Any:
        """GET /<record_id>/verify/ - Verify tamper-evident SHA-256 audit chain."""
        try:
            principal = self._authenticate(request)
            result = self._get_service().verify_audit_chain(principal, str(pk or ""))
            return _Response(result.model_dump(mode="json"), status=_drf_status.HTTP_200_OK)
        except Exception as exc:
            code, body = map_exception_to_http(exc)
            return _Response(body, status=code)

    @_extend_schema(
        summary="Health check, degraded fallback status, and OTel metrics snapshot",
        responses={200: _HEALTH_RESP_SER},
        tags=["R07-F12 MCP Gateway"],
    )
    @_action(detail=False, methods=["get"], url_path="healthz")
    def healthz(self, request: Any) -> Any:
        """GET /healthz/ - Return health status, degraded mode flag, and OTel metrics."""
        health = self._get_service().get_health()
        return _Response(health.model_dump(mode="json"), status=_drf_status.HTTP_200_OK)


ASGIReceive = Callable[[], Awaitable[dict[str, Any]]]
ASGISend = Callable[[dict[str, Any]], Awaitable[None]]
ASGIApp = Callable[[dict[str, Any], ASGIReceive, ASGISend], Awaitable[None]]


def _normalize_asgi_path(raw_path: str) -> str:
    path = raw_path or "/"
    if path.startswith(ENDPOINT_PATH):
        path = path[len(ENDPOINT_PATH) :] or "/"
    if not path.startswith("/"):
        path = "/" + path
    return path


async def _read_asgi_body(receive: ASGIReceive) -> bytes:
    chunks: list[bytes] = []
    while True:
        message = await receive()
        body = message.get("body", b"")
        if isinstance(body, bytes):
            chunks.append(body)
        if not message.get("more_body", False):
            break
    return b"".join(chunks)


async def _send_json(send: ASGISend, status_code: int, payload: dict[str, Any]) -> None:
    encoded = json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": status_code,
            "headers": [
                (b"content-type", b"application/json; charset=utf-8"),
                (b"content-length", str(len(encoded)).encode("ascii")),
            ],
        }
    )
    await send({"type": "http.response.body", "body": encoded, "more_body": False})


def create_standalone_asgi_app(
    service: TypedMCPServerToolSchemaContractService | None = None,
) -> ASGIApp:
    """Create a standalone ASGI 3.0 application for R07-F12 requiring zero Django setup."""
    svc = service or TypedMCPServerToolSchemaContractService()

    async def app(scope: dict[str, Any], receive: ASGIReceive, send: ASGISend) -> None:
        if scope.get("type") != "http":
            return

        method = str(scope.get("method", "GET")).upper()
        path = _normalize_asgi_path(str(scope.get("path", "/")))
        stripped = path.strip("/")
        segments = [seg for seg in stripped.split("/") if seg]

        raw_headers = scope.get("headers", [])
        headers: dict[str, str] = {}
        for key, value in raw_headers:
            k_str = key.decode("latin-1").lower() if isinstance(key, bytes) else str(key).lower()
            v_str = value.decode("latin-1") if isinstance(value, bytes) else str(value)
            headers[k_str] = v_str

        raw_qs = scope.get("query_string", b"")
        qs_str = raw_qs.decode("latin-1") if isinstance(raw_qs, bytes) else str(raw_qs)
        query_params = parse_qs(qs_str)

        if segments == ["healthz"] and method == "GET":
            health = svc.get_health()
            await _send_json(send, 200, health.model_dump(mode="json"))
            return

        try:
            token = extract_bearer_token(headers.get("authorization"))
            principal = svc.token_codec.verify_token(token)

            if not segments and method == "GET":
                accept = headers.get("accept", "")
                stream_vals = query_params.get("stream", [])
                stream_flag = any(v.lower() in ("1", "true", "yes") for v in stream_vals)
                if "text/event-stream" in accept or stream_flag:
                    events = list(svc.stream_sse_events(principal))
                    body_bytes = "".join(events).encode("utf-8")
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
                    await send({"type": "http.response.body", "body": body_bytes, "more_body": False})
                    return

                status_param = query_params.get("status", [None])[0]
                status_filter = InvocationStatus(status_param) if status_param else None
                limit_param = query_params.get("limit", ["50"])[0]
                limit = int(limit_param) if limit_param.isdigit() else 50
                records = svc.list_records(principal, limit=limit, status=status_filter)
                await _send_json(
                    send,
                    200,
                    {"count": len(records), "results": [rec.model_dump(mode="json") for rec in records]},
                )
                return

            if not segments and method == "POST":
                raw_body = await _read_asgi_body(receive)
                try:
                    payload = json.loads(raw_body.decode("utf-8")) if raw_body else {}
                except json.JSONDecodeError:
                    await _send_json(
                        send,
                        400,
                        {"error_code": "INVALID_JSON", "detail": "Request body must be valid JSON"},
                    )
                    return
                if not isinstance(payload, dict):
                    await _send_json(
                        send,
                        400,
                        {"error_code": "INVALID_JSON", "detail": "Request body must be a JSON object"},
                    )
                    return
                if not payload.get("idempotency_key") and headers.get("idempotency-key"):
                    payload["idempotency_key"] = headers["idempotency-key"].strip()
                inv_req = ToolInvocationRequest.model_validate(payload)
                record, is_replay = svc.invoke_tool(principal, inv_req)
                if is_replay:
                    status_code = 200
                elif record.status == InvocationStatus.PENDING_APPROVAL:
                    status_code = 202
                else:
                    status_code = 201
                await _send_json(send, status_code, record.model_dump(mode="json"))
                return

            if len(segments) == 1 and method == "GET":
                record = svc.get_record(principal, segments[0])
                await _send_json(send, 200, record.model_dump(mode="json"))
                return

            if len(segments) == 1 and method == "PATCH":
                raw_body = await _read_asgi_body(receive)
                try:
                    payload = json.loads(raw_body.decode("utf-8")) if raw_body else {}
                except json.JSONDecodeError:
                    await _send_json(
                        send,
                        400,
                        {"error_code": "INVALID_JSON", "detail": "Request body must be valid JSON"},
                    )
                    return
                transition_req = ApprovalTransitionRequest.model_validate(payload)
                updated = svc.transition_approval(principal, segments[0], transition_req)
                await _send_json(send, 200, updated.model_dump(mode="json"))
                return

            if len(segments) == 2 and segments[1] == "verify" and method == "GET":
                verification = svc.verify_audit_chain(principal, segments[0])
                await _send_json(send, 200, verification.model_dump(mode="json"))
                return

            await _send_json(send, 404, {"error_code": "NOT_FOUND", "detail": f"Route not found: {path}"})
        except Exception as exc:
            code, body = map_exception_to_http(exc)
            await _send_json(send, code, body)

    return app
