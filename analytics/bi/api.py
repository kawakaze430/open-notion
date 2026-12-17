from __future__ import annotations

import json
from collections.abc import Awaitable, Callable, Mapping
from typing import Any

from pydantic import ValidationError as PydanticValidationError

from .auth import Principal
from .contracts import (
    API_BASE_PATH,
    BIError,
    EmbedTokenMintRequest,
    EmbedTokenVerifyRequest,
    ReportScheduleCreateRequest,
    ReportScheduleUpdateRequest,
    WidgetRenderRequest,
)
from .r37_embedded_analytics_executive_dashboards_schema import DRF_SERIALIZERS_AVAILABLE, SERIALIZER_REGISTRY
from .r37_embedded_analytics_executive_dashboards_service import R37EmbeddedAnalyticsService

ASGIScope = dict[str, Any]
ASGIReceive = Callable[[], Awaitable[dict[str, Any]]]
ASGISend = Callable[[dict[str, Any]], Awaitable[None]]
ASGIApp = Callable[[ASGIScope, ASGIReceive, ASGISend], Awaitable[None]]

_DEFAULT_SERVICE: R37EmbeddedAnalyticsService | None = None


def get_default_service() -> R37EmbeddedAnalyticsService:
    global _DEFAULT_SERVICE
    if _DEFAULT_SERVICE is None:
        _DEFAULT_SERVICE = R37EmbeddedAnalyticsService()
    return _DEFAULT_SERVICE


def set_default_service(service: R37EmbeddedAnalyticsService | None) -> None:
    global _DEFAULT_SERVICE
    _DEFAULT_SERVICE = service


def _format_sse_bytes(data: Any) -> bytes:
    if isinstance(data, bytes):
        return data
    if isinstance(data, str):
        return data.encode("utf-8")
    if isinstance(data, list):
        chunks = [item if isinstance(item, str) else f"data: {json.dumps(item)}\n\n" for item in data]
        return "".join(chunks).encode("utf-8")
    if isinstance(data, dict):
        return f"data: {json.dumps(data, default=str)}\n\n".encode()
    return b""


try:
    from django.core.exceptions import ImproperlyConfigured as _DjangoImproperlyConfigured

    _DRF_IMPORT_ERRORS: tuple[type[BaseException], ...] = (
        ImportError,
        _DjangoImproperlyConfigured,
        RuntimeError,
    )
except ImportError:
    _DRF_IMPORT_ERRORS = (ImportError, RuntimeError)

DRF_AVAILABLE = False
SPECTACULAR_AVAILABLE = False

try:
    from django.conf import settings as _django_settings
    from django.core.exceptions import ImproperlyConfigured as _ImproperlyConfigured

    if not _django_settings.configured:
        raise _ImproperlyConfigured("Django settings are not configured")

    from rest_framework import (
        renderers as _drf_renderers,
        status as _drf_status,
        viewsets as _drf_viewsets,
    )
    from rest_framework.decorators import action as _drf_action
    from rest_framework.request import Request as _DRFRequest
    from rest_framework.response import Response as _DRFResponse

    DRF_AVAILABLE = True
except _DRF_IMPORT_ERRORS:
    DRF_AVAILABLE = False

try:
    from django.conf import settings as _django_settings_spec
    from django.core.exceptions import ImproperlyConfigured as _ImproperlyConfiguredSpec

    if not _django_settings_spec.configured:
        raise _ImproperlyConfiguredSpec("Django settings are not configured")

    from drf_spectacular.utils import (
        OpenApiParameter as _OpenApiParameter,
        extend_schema as _extend_schema,
    )

    SPECTACULAR_AVAILABLE = True
except _DRF_IMPORT_ERRORS:
    SPECTACULAR_AVAILABLE = False


def _schema_decorator(**kwargs: Any) -> Callable[[Any], Any]:
    if SPECTACULAR_AVAILABLE:
        return _extend_schema(**kwargs)

    def _passthrough(func: Any) -> Any:
        return func

    return _passthrough


if DRF_AVAILABLE:

    class ServerSentEventRenderer(_drf_renderers.BaseRenderer):
        media_type = "text/event-stream"
        format = "sse"
        charset = "utf-8"
        render_style = "text"

        def render(
            self,
            data: Any,
            accepted_media_type: str | None = None,
            renderer_context: Mapping[str, Any] | None = None,
        ) -> bytes:
            del accepted_media_type, renderer_context
            return _format_sse_bytes(data)

else:

    class ServerSentEventRenderer:  # type: ignore[no-redef]
        media_type = "text/event-stream"
        format = "sse"
        charset = "utf-8"
        render_style = "text"

        def render(
            self,
            data: Any,
            accepted_media_type: str | None = None,
            renderer_context: Mapping[str, Any] | None = None,
        ) -> bytes:
            del accepted_media_type, renderer_context
            return _format_sse_bytes(data)


if DRF_AVAILABLE:
    _IDEMPOTENCY_PARAM: list[Any] = (
        [
            _OpenApiParameter(
                name="Idempotency-Key",
                type=str,
                location=_OpenApiParameter.HEADER,
                required=False,
                description="Idempotency key for safe retries",
            )
        ]
        if SPECTACULAR_AVAILABLE
        else []
    )
    _SCHED_CREATE_SER = SERIALIZER_REGISTRY.get("ReportScheduleCreateSerializer")
    _SCHED_RESP_SER = SERIALIZER_REGISTRY.get("ReportScheduleResponseSerializer")
    _EMBED_MINT_SER = SERIALIZER_REGISTRY.get("EmbedTokenMintSerializer")
    _EMBED_VERIFY_SER = SERIALIZER_REGISTRY.get("EmbedTokenVerifySerializer")
    _WIDGET_RENDER_SER = SERIALIZER_REGISTRY.get("WidgetRenderSerializer")
    _AUDIT_VERIFY_SER = SERIALIZER_REGISTRY.get("AuditVerificationSerializer")
    _METRICS_SER = SERIALIZER_REGISTRY.get("MetricsSnapshotSerializer")

    class R37EmbeddedAnalyticsViewSet(_drf_viewsets.ViewSet):
        """DRF ViewSet for R07-F23 R37 Embedded Analytics & Executive Dashboards."""

        authentication_classes: list[Any] = []
        permission_classes: list[Any] = []
        service: R37EmbeddedAnalyticsService | None = None

        def _get_service(self) -> R37EmbeddedAnalyticsService:
            return self.service if self.service is not None else get_default_service()

        def _authenticate(self, request: _DRFRequest) -> Principal:
            auth_header = request.headers.get("Authorization") or request.META.get("HTTP_AUTHORIZATION")
            return self._get_service().auth_manager.authenticate_header(auth_header)

        def _error_response(self, exc: Exception) -> _DRFResponse:
            if isinstance(exc, BIError):
                return _DRFResponse(
                    {"error": exc.code, "detail": exc.detail},
                    status=exc.status_code,
                )
            if isinstance(exc, PydanticValidationError):
                return _DRFResponse(
                    {"error": "validation_error", "detail": exc.errors()},
                    status=_drf_status.HTTP_422_UNPROCESSABLE_ENTITY,
                )
            return _DRFResponse(
                {"error": "internal_error", "detail": str(exc)},
                status=_drf_status.HTTP_500_INTERNAL_SERVER_ERROR,
            )

        @_schema_decorator(
            responses={200: _SCHED_RESP_SER(many=True)} if DRF_SERIALIZERS_AVAILABLE and _SCHED_RESP_SER else None,
            tags=["R07-F23 Embedded Analytics"],
        )
        def list(self, request: _DRFRequest) -> _DRFResponse:
            try:
                principal = self._authenticate(request)
                items = self._get_service().list_report_schedules(principal)
                return _DRFResponse({"results": [item.model_dump(mode="json") for item in items]})
            except Exception as exc:
                return self._error_response(exc)

        @_schema_decorator(
            request=_SCHED_CREATE_SER if DRF_SERIALIZERS_AVAILABLE else None,
            responses={201: _SCHED_RESP_SER} if DRF_SERIALIZERS_AVAILABLE else None,
            parameters=_IDEMPOTENCY_PARAM,
            tags=["R07-F23 Embedded Analytics"],
        )
        def create(self, request: _DRFRequest) -> _DRFResponse:
            try:
                principal = self._authenticate(request)
                payload = ReportScheduleCreateRequest.model_validate(request.data)
                idem_key = request.headers.get("Idempotency-Key") or request.META.get("HTTP_IDEMPOTENCY_KEY")
                record = self._get_service().create_report_schedule(principal, payload, idempotency_key=idem_key)
                return _DRFResponse(record.model_dump(mode="json"), status=_drf_status.HTTP_201_CREATED)
            except Exception as exc:
                return self._error_response(exc)

        @_schema_decorator(
            responses={200: _SCHED_RESP_SER} if DRF_SERIALIZERS_AVAILABLE else None,
            tags=["R07-F23 Embedded Analytics"],
        )
        def retrieve(self, request: _DRFRequest, pk: str | None = None) -> _DRFResponse:
            try:
                principal = self._authenticate(request)
                record = self._get_service().get_report_schedule(principal, str(pk or ""))
                return _DRFResponse(record.model_dump(mode="json"))
            except Exception as exc:
                return self._error_response(exc)

        @_schema_decorator(
            responses={200: _SCHED_RESP_SER} if DRF_SERIALIZERS_AVAILABLE else None,
            tags=["R07-F23 Embedded Analytics"],
        )
        def partial_update(self, request: _DRFRequest, pk: str | None = None) -> _DRFResponse:
            try:
                principal = self._authenticate(request)
                payload = ReportScheduleUpdateRequest.model_validate(request.data)
                record = self._get_service().update_report_schedule(principal, str(pk or ""), payload)
                return _DRFResponse(record.model_dump(mode="json"))
            except Exception as exc:
                return self._error_response(exc)

        @_schema_decorator(tags=["R07-F23 Embedded Analytics"])
        def destroy(self, request: _DRFRequest, pk: str | None = None) -> _DRFResponse:
            try:
                principal = self._authenticate(request)
                result = self._get_service().delete_report_schedule(principal, str(pk or ""))
                return _DRFResponse(result, status=_drf_status.HTTP_200_OK)
            except Exception as exc:
                return self._error_response(exc)

        @_schema_decorator(
            request=_EMBED_MINT_SER if DRF_SERIALIZERS_AVAILABLE else None,
            parameters=_IDEMPOTENCY_PARAM,
            tags=["R07-F23 Embedded Analytics"],
        )
        @_drf_action(detail=False, methods=["post"], url_path="embed-tokens")
        def embed_tokens(self, request: _DRFRequest) -> _DRFResponse:
            try:
                principal = self._authenticate(request)
                payload = EmbedTokenMintRequest.model_validate(request.data)
                idem_key = request.headers.get("Idempotency-Key") or request.META.get("HTTP_IDEMPOTENCY_KEY")
                result = self._get_service().mint_embed_token(principal, payload, idempotency_key=idem_key)
                return _DRFResponse(result.model_dump(mode="json"), status=_drf_status.HTTP_201_CREATED)
            except Exception as exc:
                return self._error_response(exc)

        @_schema_decorator(
            request=_EMBED_VERIFY_SER if DRF_SERIALIZERS_AVAILABLE else None,
            tags=["R07-F23 Embedded Analytics"],
        )
        @_drf_action(detail=False, methods=["post"], url_path="embed-tokens/verify")
        def verify_embed_token(self, request: _DRFRequest) -> _DRFResponse:
            try:
                principal = self._authenticate(request)
                payload = EmbedTokenVerifyRequest.model_validate(request.data)
                result = self._get_service().verify_embed_token(principal, payload)
                return _DRFResponse(result.model_dump(mode="json"))
            except Exception as exc:
                return self._error_response(exc)

        @_schema_decorator(
            request=_WIDGET_RENDER_SER if DRF_SERIALIZERS_AVAILABLE else None,
            tags=["R07-F23 Embedded Analytics"],
        )
        @_drf_action(detail=False, methods=["post"], url_path="widgets/render")
        def render_widget(self, request: _DRFRequest) -> _DRFResponse:
            try:
                principal = self._authenticate(request)
                payload = WidgetRenderRequest.model_validate(request.data)
                result = self._get_service().render_widget(principal, payload)
                return _DRFResponse(result.model_dump(mode="json"))
            except Exception as exc:
                return self._error_response(exc)

        @_schema_decorator(
            responses={200: _AUDIT_VERIFY_SER} if DRF_SERIALIZERS_AVAILABLE else None,
            tags=["R07-F23 Embedded Analytics"],
        )
        @_drf_action(detail=False, methods=["get"], url_path="audit/verify")
        def audit_verify(self, request: _DRFRequest) -> _DRFResponse:
            try:
                principal = self._authenticate(request)
                result = self._get_service().verify_audit_chain(principal)
                return _DRFResponse(result.model_dump(mode="json"))
            except Exception as exc:
                return self._error_response(exc)

        @_schema_decorator(
            responses={200: _METRICS_SER} if DRF_SERIALIZERS_AVAILABLE else None,
            tags=["R07-F23 Embedded Analytics"],
        )
        @_drf_action(detail=False, methods=["get"], url_path="metrics")
        def metrics(self, request: _DRFRequest) -> _DRFResponse:
            try:
                principal = self._authenticate(request)
                result = self._get_service().get_metrics_snapshot(principal)
                return _DRFResponse(result.model_dump(mode="json"))
            except Exception as exc:
                return self._error_response(exc)

        @_schema_decorator(tags=["R07-F23 Embedded Analytics"])
        @_drf_action(
            detail=False,
            methods=["get"],
            url_path="events/stream",
            renderer_classes=[ServerSentEventRenderer],
        )
        def events_stream(self, request: _DRFRequest) -> _DRFResponse:
            try:
                principal = self._authenticate(request)
                frames = self._get_service().stream_sse_events(principal)
                return _DRFResponse(frames, content_type="text/event-stream")
            except Exception as exc:
                return self._error_response(exc)


async def _read_asgi_body(receive: ASGIReceive) -> bytes:
    chunks: list[bytes] = []
    while True:
        event = await receive()
        body = event.get("body", b"")
        if isinstance(body, bytes):
            chunks.append(body)
        if not event.get("more_body", False):
            break
    return b"".join(chunks)


async def _send_json(send: ASGISend, status_code: int, payload: Any) -> None:
    body = json.dumps(payload, default=str).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": status_code,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body, "more_body": False})


async def _send_sse(send: ASGISend, frames: list[str]) -> None:
    renderer = ServerSentEventRenderer()
    body = renderer.render(frames)
    await send(
        {
            "type": "http.response.start",
            "status": 200,
            "headers": [
                (b"content-type", b"text/event-stream; charset=utf-8"),
                (b"cache-control", b"no-cache"),
                (b"content-length", str(len(body)).encode("ascii")),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body, "more_body": False})


def _extract_headers(scope: ASGIScope) -> dict[str, str]:
    headers: dict[str, str] = {}
    for raw_key, raw_val in scope.get("headers", []):
        key = raw_key.decode("latin-1").lower()
        val = raw_val.decode("latin-1")
        headers[key] = val
    return headers


def create_standalone_asgi_app(service: R37EmbeddedAnalyticsService | None = None) -> ASGIApp:
    """Create a standalone ASGI 3.0 application for R07-F23."""
    svc = service if service is not None else get_default_service()
    base = API_BASE_PATH.rstrip("/")

    async def app(scope: ASGIScope, receive: ASGIReceive, send: ASGISend) -> None:
        if scope.get("type") != "http":
            return

        method = str(scope.get("method", "GET")).upper()
        raw_path = str(scope.get("path", "/")).rstrip("/")
        if raw_path != base and not raw_path.startswith(f"{base}/"):
            await _send_json(send, 404, {"error": "not_found", "detail": f"Unknown route '{raw_path}'"})
            return

        subpath = raw_path[len(base) :].strip("/")
        headers = _extract_headers(scope)
        idem_key = headers.get("idempotency-key")

        if method == "GET" and subpath == "health":
            await _send_json(send, 200, svc.health_summary())
            return

        try:
            principal = svc.auth_manager.authenticate_header(headers.get("authorization"))

            if method == "GET" and subpath in ("", "schedules"):
                items = svc.list_report_schedules(principal)
                await _send_json(send, 200, {"results": [item.model_dump(mode="json") for item in items]})
                return

            if method == "POST" and subpath in ("", "schedules"):
                raw_body = await _read_asgi_body(receive)
                parsed = json.loads(raw_body.decode("utf-8") or "{}")
                req = ReportScheduleCreateRequest.model_validate(parsed)
                record = svc.create_report_schedule(principal, req, idempotency_key=idem_key)
                await _send_json(send, 201, record.model_dump(mode="json"))
                return

            if method == "POST" and subpath == "embed-tokens":
                raw_body = await _read_asgi_body(receive)
                parsed = json.loads(raw_body.decode("utf-8") or "{}")
                mint_req = EmbedTokenMintRequest.model_validate(parsed)
                mint_resp = svc.mint_embed_token(principal, mint_req, idempotency_key=idem_key)
                await _send_json(send, 201, mint_resp.model_dump(mode="json"))
                return

            if method == "POST" and subpath == "embed-tokens/verify":
                raw_body = await _read_asgi_body(receive)
                parsed = json.loads(raw_body.decode("utf-8") or "{}")
                verify_req = EmbedTokenVerifyRequest.model_validate(parsed)
                verify_resp = svc.verify_embed_token(principal, verify_req)
                await _send_json(send, 200, verify_resp.model_dump(mode="json"))
                return

            if method == "POST" and subpath == "widgets/render":
                raw_body = await _read_asgi_body(receive)
                parsed = json.loads(raw_body.decode("utf-8") or "{}")
                render_req = WidgetRenderRequest.model_validate(parsed)
                render_resp = svc.render_widget(principal, render_req)
                await _send_json(send, 200, render_resp.model_dump(mode="json"))
                return

            if method == "GET" and subpath == "audit/verify":
                report = svc.verify_audit_chain(principal)
                await _send_json(send, 200, report.model_dump(mode="json"))
                return

            if method == "GET" and subpath == "metrics":
                snapshot = svc.get_metrics_snapshot(principal)
                await _send_json(send, 200, snapshot.model_dump(mode="json"))
                return

            if method == "GET" and subpath == "events/stream":
                frames = svc.stream_sse_events(principal)
                await _send_sse(send, frames)
                return

            parts = subpath.split("/") if subpath else []
            schedule_id: str | None = None
            if len(parts) == 1 and parts[0] not in ("health", "metrics", "embed-tokens", "widgets", "audit", "events"):
                schedule_id = parts[0]
            elif len(parts) == 2 and parts[0] == "schedules":
                schedule_id = parts[1]

            if schedule_id is not None:
                if method == "GET":
                    record = svc.get_report_schedule(principal, schedule_id)
                    await _send_json(send, 200, record.model_dump(mode="json"))
                    return
                if method == "PATCH":
                    raw_body = await _read_asgi_body(receive)
                    parsed = json.loads(raw_body.decode("utf-8") or "{}")
                    upd_req = ReportScheduleUpdateRequest.model_validate(parsed)
                    updated = svc.update_report_schedule(principal, schedule_id, upd_req)
                    await _send_json(send, 200, updated.model_dump(mode="json"))
                    return
                if method == "DELETE":
                    deleted = svc.delete_report_schedule(principal, schedule_id)
                    await _send_json(send, 200, deleted)
                    return

            await _send_json(send, 404, {"error": "not_found", "detail": f"No route for {method} {raw_path}"})
        except BIError as exc:
            await _send_json(send, exc.status_code, {"error": exc.code, "detail": exc.detail})
        except PydanticValidationError as exc:
            await _send_json(send, 422, {"error": "validation_error", "detail": exc.errors()})
        except json.JSONDecodeError as exc:
            await _send_json(send, 400, {"error": "invalid_json", "detail": str(exc)})

    return app
