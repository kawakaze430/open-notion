"""DRF ViewSet, ServerSentEventRenderer, HTTP error mapping, and standalone ASGI app for R07-F09."""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import parse_qs

from pydantic import ValidationError as PydanticValidationError

from .auth import DEFAULT_SIGNING_SECRET, AuthError, Principal, authenticate_bearer_header
from .contracts import ENDPOINT_PATH
from .r22_authzed_rebac_tenant_isolation_schema import (
    CheckPermissionRequest,
    CreateIncidentRequest,
    DeleteRelationshipsRequest,
    DomainError,
    LookupResourcesRequest,
    RateLimitExceededError,
    RebacActionType,
    ValidationDomainError,
    WriteRelationshipsRequest,
)
from .r22_authzed_rebac_tenant_isolation_service import R22AuthzedRebacService

try:
    from django.core.exceptions import ImproperlyConfigured

    _DRF_IMPORT_ERRORS: tuple[type[BaseException], ...] = (ImportError, ImproperlyConfigured)
except ImportError:
    _DRF_IMPORT_ERRORS = (ImportError,)


class _FallbackBaseRenderer:
    """Standalone fallback base renderer when DRF is not installed."""

    media_type: str = "text/event-stream"
    format: str = "sse"
    charset: str = "utf-8"

    def render(
        self,
        data: Any,
        accepted_media_type: str | None = None,
        renderer_context: dict[str, Any] | None = None,
    ) -> bytes:
        if isinstance(data, bytes):
            return data
        return str(data).encode(self.charset)


class _FallbackViewSet:
    """Standalone fallback ViewSet when DRF is not installed."""


class _FallbackSerializer:
    """Standalone fallback Serializer when DRF is not installed."""


def _noop_decorator(*_args: Any, **_kwargs: Any) -> Callable[[Any], Any]:
    def _wrapper(obj: Any) -> Any:
        return obj

    return _wrapper


DRF_AVAILABLE: bool = False
SPECTACULAR_AVAILABLE: bool = False

_BaseRenderer: Any = _FallbackBaseRenderer
_ViewSet: Any = _FallbackViewSet
_Serializer: Any = _FallbackSerializer
_JSONRenderer: Any = None
_DRFResponse: Any = None
_StreamingHttpResponse: Any = None
_drf_serializers: Any = None
_drf_action: Any = _noop_decorator
_extend_schema: Any = _noop_decorator

try:
    from django.http import StreamingHttpResponse as _DjangoStreamingHttpResponse

    from rest_framework import (
        renderers as _drf_renderers,
        serializers as _drf_serializers_mod,
        viewsets as _drf_viewsets,
    )
    from rest_framework.decorators import action as _drf_action_dec
    from rest_framework.response import Response as _DRFResponseCls

    DRF_AVAILABLE = True
    _BaseRenderer = _drf_renderers.BaseRenderer
    _JSONRenderer = _drf_renderers.JSONRenderer
    _ViewSet = _drf_viewsets.ViewSet
    _Serializer = _drf_serializers_mod.Serializer
    _DRFResponse = _DRFResponseCls
    _StreamingHttpResponse = _DjangoStreamingHttpResponse
    _drf_serializers = _drf_serializers_mod
    _drf_action = _drf_action_dec

    try:
        from drf_spectacular.utils import extend_schema as _spectacular_extend_schema

        SPECTACULAR_AVAILABLE = True
        _extend_schema = _spectacular_extend_schema
    except _DRF_IMPORT_ERRORS:
        SPECTACULAR_AVAILABLE = False
except _DRF_IMPORT_ERRORS:
    DRF_AVAILABLE = False


_DEFAULT_SERVICE: R22AuthzedRebacService | None = None


def get_default_service() -> R22AuthzedRebacService:
    """Return a lazily initialized singleton R22AuthzedRebacService."""
    global _DEFAULT_SERVICE
    if _DEFAULT_SERVICE is None:
        _DEFAULT_SERVICE = R22AuthzedRebacService()
    return _DEFAULT_SERVICE


def reset_default_service(service: R22AuthzedRebacService | None = None) -> R22AuthzedRebacService:
    """Replace or reset the module-level default service (useful in tests)."""
    global _DEFAULT_SERVICE
    _DEFAULT_SERVICE = service or R22AuthzedRebacService()
    return _DEFAULT_SERVICE


def map_exception_to_http(exc: BaseException) -> tuple[int, dict[str, Any]]:
    """Map domain, auth, and validation exceptions to structured HTTP status + body."""
    if isinstance(exc, AuthError):
        return exc.status_code, {
            "error": exc.error_code,
            "message": exc.message,
        }
    if isinstance(exc, RateLimitExceededError):
        return exc.status_code, {
            "error": exc.error_code,
            "message": exc.message,
            "retry_after_seconds": round(exc.retry_after_seconds, 3),
        }
    if isinstance(exc, DomainError):
        body: dict[str, Any] = {
            "error": exc.error_code,
            "message": exc.message,
        }
        if exc.details:
            body["details"] = exc.details
        return exc.status_code, body
    if isinstance(exc, PydanticValidationError):
        return 400, {
            "error": "VALIDATION_ERROR",
            "message": "Request payload validation failed",
            "details": exc.errors(),
        }
    return 500, {
        "error": "INTERNAL_SERVER_ERROR",
        "message": str(exc) or "Unexpected internal server error",
    }


def dispatch_post_action(
    service: R22AuthzedRebacService,
    principal: Principal,
    payload: dict[str, Any],
    idempotency_key: str | None = None,
) -> tuple[int, dict[str, Any]]:
    """Dispatch POST payloads for create_incident, ReBAC ops, and outbox replay."""
    if not isinstance(payload, dict):
        raise ValidationDomainError("Request body must be a JSON object")

    raw_action = payload.get("action")
    if raw_action is None:
        raw_action = RebacActionType.CREATE_INCIDENT.value
    try:
        action_type = RebacActionType(str(raw_action))
    except ValueError as exc:
        raise ValidationDomainError(f"Unsupported action '{raw_action}'") from exc

    body = {k: v for k, v in payload.items() if k != "action"}

    if action_type == RebacActionType.CREATE_INCIDENT:
        req = CreateIncidentRequest.model_validate(body)
        return 201, service.create_incident(principal, req, idempotency_key=idempotency_key)
    if action_type == RebacActionType.WRITE_RELATIONSHIPS:
        req_w = WriteRelationshipsRequest.model_validate(body)
        return 200, service.write_relationships(principal, req_w, idempotency_key=idempotency_key)
    if action_type == RebacActionType.DELETE_RELATIONSHIPS:
        req_d = DeleteRelationshipsRequest.model_validate(body)
        return 200, service.delete_relationships(principal, req_d, idempotency_key=idempotency_key)
    if action_type == RebacActionType.CHECK_PERMISSION:
        req_c = CheckPermissionRequest.model_validate(body)
        return 200, service.check_permission(principal, req_c).model_dump(mode="json")
    if action_type == RebacActionType.LOOKUP_RESOURCES:
        req_l = LookupResourcesRequest.model_validate(body)
        return 200, service.lookup_resources(principal, req_l).model_dump(mode="json")
    if action_type == RebacActionType.REPLAY_OUTBOX:
        limit = int(body.get("limit", 100))
        return 200, service.replay_outbox(principal, limit=limit).model_dump(mode="json")

    raise ValidationDomainError(f"Unsupported action '{action_type.value}'")


class ServerSentEventRenderer(_BaseRenderer):
    """DRF renderer for text/event-stream CloudEvents 1.0 SSE responses."""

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
        return json.dumps(data, separators=(",", ":")).encode(self.charset)


if DRF_AVAILABLE:

    class R22AuthzedRebacRequestSerializer(_Serializer):
        """OpenAPI request schema for R07-F09 POST operations."""

        action = _drf_serializers.ChoiceField(
            choices=[member.value for member in RebacActionType],
            default=RebacActionType.CREATE_INCIDENT.value,
            required=False,
        )
        tenant_id = _drf_serializers.CharField(required=False, allow_null=True)
        title = _drf_serializers.CharField(required=False)
        category = _drf_serializers.CharField(required=False)
        severity = _drf_serializers.CharField(required=False)
        status = _drf_serializers.CharField(required=False)
        zed_token = _drf_serializers.CharField(required=False, allow_null=True)
        details = _drf_serializers.DictField(required=False)
        tuples = _drf_serializers.ListField(child=_drf_serializers.DictField(), required=False)
        resource_type = _drf_serializers.CharField(required=False)
        resource_id = _drf_serializers.CharField(required=False)
        permission = _drf_serializers.CharField(required=False)
        subject_type = _drf_serializers.CharField(required=False)
        subject_id = _drf_serializers.CharField(required=False)
        min_zed_token = _drf_serializers.CharField(required=False, allow_null=True)
        limit = _drf_serializers.IntegerField(required=False)

    class R22AuthzedRebacResponseSerializer(_Serializer):
        """OpenAPI response schema for R07-F09 records and ReBAC operations."""

        record_id = _drf_serializers.CharField(required=False)
        tenant_id = _drf_serializers.CharField(required=False)
        status = _drf_serializers.CharField(required=False)
        allowed = _drf_serializers.BooleanField(required=False)
        decision = _drf_serializers.CharField(required=False)
        zed_token = _drf_serializers.CharField(required=False, allow_null=True)

    class R22VerifyResponseSerializer(_Serializer):
        """OpenAPI response schema for hash-chain audit verification."""

        record_id = _drf_serializers.CharField()
        tenant_id = _drf_serializers.CharField()
        valid = _drf_serializers.BooleanField()
        record_hash_valid = _drf_serializers.BooleanField()
        audit_chain_valid = _drf_serializers.BooleanField()
        checked_audit_entries = _drf_serializers.IntegerField()
        reason = _drf_serializers.CharField()

    class R22HealthzResponseSerializer(_Serializer):
        """OpenAPI response schema for /healthz/."""

        status = _drf_serializers.CharField()
        contract = _drf_serializers.DictField()
        metrics = _drf_serializers.DictField()
        timestamp = _drf_serializers.CharField()

else:

    class R22AuthzedRebacRequestSerializer(_Serializer):  # type: ignore[no-redef]
        """Fallback request serializer for standalone L1 mode."""

    class R22AuthzedRebacResponseSerializer(_Serializer):  # type: ignore[no-redef]
        """Fallback response serializer for standalone L1 mode."""

    class R22VerifyResponseSerializer(_Serializer):  # type: ignore[no-redef]
        """Fallback verify serializer for standalone L1 mode."""

    class R22HealthzResponseSerializer(_Serializer):  # type: ignore[no-redef]
        """Fallback healthz serializer for standalone L1 mode."""


class R22AuthzedRebacViewSet(_ViewSet):
    """DRF ViewSet for R07-F09 (R22 Authzed ReBAC & Tenant Isolation)."""

    authentication_classes: list[Any] = []
    permission_classes: list[Any] = []
    lookup_field: str = "record_id"
    lookup_url_kwarg: str = "record_id"
    serializer_class: Any = R22AuthzedRebacResponseSerializer
    renderer_classes: list[Any] = (
        [_JSONRenderer, ServerSentEventRenderer] if DRF_AVAILABLE else [ServerSentEventRenderer]
    )
    service: R22AuthzedRebacService | None = None
    signing_secret: str = DEFAULT_SIGNING_SECRET

    def _get_service(self) -> R22AuthzedRebacService:
        return self.service if self.service is not None else get_default_service()

    def _authenticate(self, request: Any) -> Principal:
        auth_header = request.META.get("HTTP_AUTHORIZATION") or request.headers.get("Authorization")
        return authenticate_bearer_header(auth_header, secret=self.signing_secret)

    def _error_response(self, exc: BaseException) -> Any:
        code, body = map_exception_to_http(exc)
        headers: dict[str, str] = {}
        if isinstance(exc, RateLimitExceededError):
            headers["Retry-After"] = str(max(1, int(exc.retry_after_seconds + 0.999)))
        return _DRFResponse(body, status=code, headers=headers)

    @_extend_schema(
        operation_id="r07_f09_list_incidents",
        responses={200: R22AuthzedRebacResponseSerializer(many=True) if DRF_AVAILABLE else None},
        tags=["R07-F09 Authzed ReBAC"],
    )
    def list(self, request: Any) -> Any:
        """List reliability incidents for the authenticated tenant or stream SSE CloudEvents."""
        try:
            principal = self._authenticate(request)
            svc = self._get_service()
            accept = str(request.META.get("HTTP_ACCEPT", ""))
            stream_flag = str(request.query_params.get("stream", "")).lower() in ("1", "true", "yes")
            if "text/event-stream" in accept or stream_flag:
                response = _StreamingHttpResponse(
                    svc.stream_sse_events(principal),
                    content_type="text/event-stream",
                )
                response["Cache-Control"] = "no-cache"
                return response
            limit = int(request.query_params.get("limit", 100))
            items = svc.list_incidents(principal, limit=limit)
            return _DRFResponse({"items": items, "count": len(items)}, status=200)
        except Exception as exc:
            return self._error_response(exc)

    @_extend_schema(
        operation_id="r07_f09_create_or_dispatch",
        request=R22AuthzedRebacRequestSerializer,
        responses={200: R22AuthzedRebacResponseSerializer, 201: R22AuthzedRebacResponseSerializer},
        tags=["R07-F09 Authzed ReBAC"],
    )
    def create(self, request: Any) -> Any:
        """Create a reliability incident or invoke a ReBAC / outbox replay action."""
        try:
            principal = self._authenticate(request)
            idem_key = request.META.get("HTTP_IDEMPOTENCY_KEY") or request.headers.get("Idempotency-Key")
            payload = dict(request.data) if isinstance(request.data, dict) else request.data
            status_code, body = dispatch_post_action(
                service=self._get_service(),
                principal=principal,
                payload=payload,
                idempotency_key=idem_key,
            )
            return _DRFResponse(body, status=status_code)
        except Exception as exc:
            return self._error_response(exc)

    @_extend_schema(
        operation_id="r07_f09_retrieve_incident",
        responses={200: R22AuthzedRebacResponseSerializer},
        tags=["R07-F09 Authzed ReBAC"],
    )
    def retrieve(self, request: Any, record_id: str | None = None, pk: str | None = None) -> Any:
        """Retrieve a single reliability incident enforcing strict tenant isolation."""
        try:
            principal = self._authenticate(request)
            target_id = record_id or pk or ""
            record = self._get_service().get_incident(principal, target_id)
            return _DRFResponse(record, status=200)
        except Exception as exc:
            return self._error_response(exc)

    @_extend_schema(
        operation_id="r07_f09_delete_incident",
        responses={200: R22AuthzedRebacResponseSerializer},
        tags=["R07-F09 Authzed ReBAC"],
    )
    def destroy(self, request: Any, record_id: str | None = None, pk: str | None = None) -> Any:
        """Delete a reliability incident enforcing strict tenant isolation."""
        try:
            principal = self._authenticate(request)
            target_id = record_id or pk or ""
            result = self._get_service().delete_incident(principal, target_id)
            return _DRFResponse(result, status=200)
        except Exception as exc:
            return self._error_response(exc)

    @_extend_schema(
        operation_id="r07_f09_verify_incident",
        responses={200: R22VerifyResponseSerializer},
        tags=["R07-F09 Authzed ReBAC"],
    )
    @_drf_action(detail=True, methods=["get", "post"], url_path="verify")
    def verify(self, request: Any, record_id: str | None = None, pk: str | None = None) -> Any:
        """Verify tamper-evident SHA-256 hash chain for an incident and tenant audit log."""
        try:
            principal = self._authenticate(request)
            target_id = record_id or pk or ""
            verification = self._get_service().verify_record(principal, target_id)
            return _DRFResponse(verification.model_dump(mode="json"), status=200)
        except Exception as exc:
            return self._error_response(exc)

    @_extend_schema(
        operation_id="r07_f09_healthz",
        responses={200: R22HealthzResponseSerializer},
        tags=["R07-F09 Authzed ReBAC"],
    )
    @_drf_action(detail=False, methods=["get"], url_path="healthz")
    def healthz(self, request: Any) -> Any:
        """Return health status, circuit breaker state, and OTel metrics snapshot."""
        return _DRFResponse(self._get_service().healthz(), status=200)


ASGIReceive = Callable[[], Awaitable[dict[str, Any]]]
ASGISend = Callable[[dict[str, Any]], Awaitable[None]]
ASGIApp = Callable[[dict[str, Any], ASGIReceive, ASGISend], Awaitable[None]]


def _normalize_asgi_path(raw_path: str) -> str:
    path = raw_path or "/"
    if path.startswith(ENDPOINT_PATH):
        path = path[len(ENDPOINT_PATH) :]
    if not path.startswith("/"):
        path = "/" + path
    return path


async def _read_asgi_body(receive: ASGIReceive) -> bytes:
    chunks: list[bytes] = []
    while True:
        message = await receive()
        chunks.append(bytes(message.get("body", b"")))
        if not message.get("more_body", False):
            break
    return b"".join(chunks)


async def _send_json(
    send: ASGISend,
    status_code: int,
    payload: dict[str, Any],
    extra_headers: list[tuple[bytes, bytes]] | None = None,
) -> None:
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    headers: list[tuple[bytes, bytes]] = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode("ascii")),
    ]
    if extra_headers:
        headers.extend(extra_headers)
    await send({"type": "http.response.start", "status": status_code, "headers": headers})
    await send({"type": "http.response.body", "body": body, "more_body": False})


def create_standalone_asgi_app(
    service: R22AuthzedRebacService | None = None,
    signing_secret: str = DEFAULT_SIGNING_SECRET,
) -> ASGIApp:
    """Create a zero-dependency ASGI 3.0 application for standalone L1 execution."""
    svc = service or R22AuthzedRebacService()

    async def app(scope: dict[str, Any], receive: ASGIReceive, send: ASGISend) -> None:
        scope_type = scope.get("type")
        if scope_type == "lifespan":
            while True:
                event = await receive()
                if event["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                elif event["type"] == "lifespan.shutdown":
                    await send({"type": "lifespan.shutdown.complete"})
                    return

        if scope_type != "http":
            return

        method = str(scope.get("method", "GET")).upper()
        rel_path = _normalize_asgi_path(str(scope.get("path", "/")))
        segments = [seg for seg in rel_path.strip("/").split("/") if seg]
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        query_params = parse_qs(bytes(scope.get("query_string", b"")).decode("latin-1"))

        if segments == ["healthz"]:
            if method != "GET":
                await _send_json(send, 405, {"error": "METHOD_NOT_ALLOWED", "message": "Only GET allowed"})
                return
            await _send_json(send, 200, svc.healthz())
            return

        try:
            principal = authenticate_bearer_header(headers.get("authorization"), secret=signing_secret)

            if not segments:
                if method == "GET":
                    accept = headers.get("accept", "")
                    stream_vals = query_params.get("stream", [])
                    want_stream = "text/event-stream" in accept or (
                        bool(stream_vals) and stream_vals[0].lower() in ("1", "true", "yes")
                    )
                    if want_stream:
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
                        for frame in svc.stream_sse_events(principal):
                            await send(
                                {
                                    "type": "http.response.body",
                                    "body": frame.encode("utf-8"),
                                    "more_body": True,
                                }
                            )
                        await send({"type": "http.response.body", "body": b"", "more_body": False})
                        return
                    limit = int(query_params.get("limit", ["100"])[0])
                    items = svc.list_incidents(principal, limit=limit)
                    await _send_json(send, 200, {"items": items, "count": len(items)})
                    return

                if method == "POST":
                    raw_body = await _read_asgi_body(receive)
                    try:
                        payload = json.loads(raw_body.decode("utf-8")) if raw_body else {}
                    except json.JSONDecodeError as exc:
                        raise ValidationDomainError("Invalid JSON request body") from exc
                    idem_key = headers.get("idempotency-key")
                    status_code, body = dispatch_post_action(
                        service=svc,
                        principal=principal,
                        payload=payload,
                        idempotency_key=idem_key,
                    )
                    await _send_json(send, status_code, body)
                    return

                await _send_json(send, 405, {"error": "METHOD_NOT_ALLOWED", "message": "Method not allowed"})
                return

            if len(segments) == 1:
                record_id = segments[0]
                if method == "GET":
                    await _send_json(send, 200, svc.get_incident(principal, record_id))
                    return
                if method == "DELETE":
                    await _send_json(send, 200, svc.delete_incident(principal, record_id))
                    return
                await _send_json(send, 405, {"error": "METHOD_NOT_ALLOWED", "message": "Method not allowed"})
                return

            if len(segments) == 2 and segments[1] == "verify":
                record_id = segments[0]
                if method in ("GET", "POST"):
                    result = svc.verify_record(principal, record_id)
                    await _send_json(send, 200, result.model_dump(mode="json"))
                    return
                await _send_json(send, 405, {"error": "METHOD_NOT_ALLOWED", "message": "Method not allowed"})
                return

            await _send_json(send, 404, {"error": "NOT_FOUND", "message": f"Unknown route '{rel_path}'"})
        except Exception as exc:
            status_code, err_body = map_exception_to_http(exc)
            extra: list[tuple[bytes, bytes]] = []
            if isinstance(exc, RateLimitExceededError):
                retry_sec = max(1, int(exc.retry_after_seconds + 0.999))
                extra.append((b"retry-after", str(retry_sec).encode("ascii")))
            await _send_json(send, status_code, err_body, extra_headers=extra)

    return app
