"""DRF ViewSet, ServerSentEventRenderer, and standalone ASGI app for R07-F11."""

from __future__ import annotations

import os
import json
from collections.abc import Awaitable, Callable
from typing import Any, TypeVar
from urllib.parse import parse_qs

from pydantic import ValidationError as PydanticValidationError

from .auth import AuthError, HMACTokenSigner, Principal
from .contracts import ENDPOINT_PATH
from .r07_telemetry_error_usage_metering_hook_schema import TelemetryHookError, TelemetryIngestRequest
from .r07_telemetry_error_usage_metering_hook_service import TelemetryMeteringService

ASGIReceive = Callable[[], Awaitable[dict[str, Any]]]
ASGISend = Callable[[dict[str, Any]], Awaitable[None]]
ASGIApp = Callable[[dict[str, Any], ASGIReceive, ASGISend], Awaitable[None]]

try:
    from django.core.exceptions import ImproperlyConfigured as _DjangoImproperlyConfigured

    _DRF_IMPORT_ERRORS: tuple[type[BaseException], ...] = (ImportError, _DjangoImproperlyConfigured)
except ImportError:
    _DRF_IMPORT_ERRORS = (ImportError,)

_DRF_AVAILABLE: bool = False
_SPECTACULAR_AVAILABLE: bool = False
_DRFBaseRenderer: Any = object
_DRFViewSetBase: Any = object
_DRFResponse: Any = None
_DjangoStreamingHttpResponse: Any = None
_drf_action: Any = None
_extend_schema: Any = None
_OpenApiParameter: Any = None
_OpenApiTypes: Any = None

try:
    from django.conf import settings as _django_settings
    from django.core.exceptions import ImproperlyConfigured as _ImproperlyConfigured

    if not _django_settings.configured:
        raise _ImproperlyConfigured("Django settings are not configured")
    from django.http import StreamingHttpResponse as _StreamingHttpResponse

    from rest_framework import viewsets as _drf_viewsets
    from rest_framework.decorators import action as _imported_action
    from rest_framework.renderers import BaseRenderer as _ImportedBaseRenderer
    from rest_framework.response import Response as _ImportedDRFResponse

    _DRFBaseRenderer = _ImportedBaseRenderer
    _DRFViewSetBase = _drf_viewsets.ViewSet
    _DRFResponse = _ImportedDRFResponse
    _DjangoStreamingHttpResponse = _StreamingHttpResponse
    _drf_action = _imported_action
    _DRF_AVAILABLE = True
except _DRF_IMPORT_ERRORS:
    _DRF_AVAILABLE = False

try:
    from django.conf import settings as _django_settings_spec
    from django.core.exceptions import ImproperlyConfigured as _ImproperlyConfiguredSpec

    if not _django_settings_spec.configured:
        raise _ImproperlyConfiguredSpec("Django settings are not configured")
    from drf_spectacular.types import OpenApiTypes as _ImportedOpenApiTypes
    from drf_spectacular.utils import (
        OpenApiParameter as _ImportedOpenApiParameter,
        extend_schema as _imported_extend_schema,
    )

    _extend_schema = _imported_extend_schema
    _OpenApiParameter = _ImportedOpenApiParameter
    _OpenApiTypes = _ImportedOpenApiTypes
    _SPECTACULAR_AVAILABLE = True
except _DRF_IMPORT_ERRORS:
    _SPECTACULAR_AVAILABLE = False

DRF_AVAILABLE: bool = _DRF_AVAILABLE
SPECTACULAR_AVAILABLE: bool = _SPECTACULAR_AVAILABLE

_F = TypeVar("_F", bound=Callable[..., Any])
_DEFAULT_SERVICE: TelemetryMeteringService | None = None
_DEFAULT_SIGNER: HMACTokenSigner | None = None


def configure_runtime(
    service: TelemetryMeteringService | None = None,
    signer: HMACTokenSigner | None = None,
) -> tuple[TelemetryMeteringService, HMACTokenSigner]:
    """Configure or retrieve the module-level runtime service and token signer."""
    global _DEFAULT_SERVICE, _DEFAULT_SIGNER
    if service is not None:
        _DEFAULT_SERVICE = service
    elif _DEFAULT_SERVICE is None:
        _DEFAULT_SERVICE = TelemetryMeteringService()

    if signer is not None:
        _DEFAULT_SIGNER = signer
    elif _DEFAULT_SIGNER is None:
        secret = os.environ.get("R07_F11_HMAC_SECRET", "r07-f11-local-dev-secret")
        _DEFAULT_SIGNER = HMACTokenSigner(secret=secret)

    return (_DEFAULT_SERVICE, _DEFAULT_SIGNER)


def map_exception_to_http(exc: BaseException) -> tuple[int, dict[str, Any]]:
    """Convert domain, auth, or Pydantic validation errors into HTTP status + JSON body."""
    if isinstance(exc, AuthError):
        return (exc.status_code, {"error": {"code": exc.code, "message": exc.message}})
    if isinstance(exc, TelemetryHookError):
        payload: dict[str, Any] = {"code": exc.code, "message": exc.message}
        if exc.details:
            payload["details"] = exc.details
        return (exc.status_code, {"error": payload})
    if isinstance(exc, PydanticValidationError):
        return (
            400,
            {
                "error": {
                    "code": "VALIDATION_ERROR",
                    "message": "Invalid request payload",
                    "details": exc.errors(),
                }
            },
        )
    if isinstance(exc, json.JSONDecodeError):
        return (400, {"error": {"code": "INVALID_JSON", "message": f"Malformed JSON body: {exc.msg}"}})
    return (500, {"error": {"code": "INTERNAL_ERROR", "message": "Unexpected internal error"}})


def _schema_decorator(**kwargs: Any) -> Callable[[_F], _F]:
    if _SPECTACULAR_AVAILABLE and _extend_schema is not None:
        return _extend_schema(**kwargs)  # type: ignore[no-any-return]

    def _identity(fn: _F) -> _F:
        return fn

    return _identity


def _action_decorator(**kwargs: Any) -> Callable[[_F], _F]:
    if _DRF_AVAILABLE and _drf_action is not None:
        return _drf_action(**kwargs)  # type: ignore[no-any-return]

    def _identity(fn: _F) -> _F:
        return fn

    return _identity


class ServerSentEventRenderer(_DRFBaseRenderer):  # type: ignore[misc]
    """DRF-compatible renderer for Server-Sent Events (text/event-stream)."""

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
        """Render an SSE frame string, bytes, or JSON-serializable payload to UTF-8 bytes."""
        if data is None:
            return b""
        if isinstance(data, bytes):
            return data
        if isinstance(data, str):
            return data.encode("utf-8")
        return f"data: {json.dumps(data)}\n\n".encode()


def _build_schema_kwargs(summary: str, method: str = "GET") -> dict[str, Any]:
    if not _SPECTACULAR_AVAILABLE or _OpenApiTypes is None:
        return {}
    kwargs: dict[str, Any] = {
        "summary": summary,
        "tags": ["R07-F11 Telemetry Metering"],
        "responses": {200: _OpenApiTypes.OBJECT},
    }
    if method == "POST":
        kwargs["request"] = _OpenApiTypes.OBJECT
        kwargs["responses"] = {201: _OpenApiTypes.OBJECT, 200: _OpenApiTypes.OBJECT, 409: _OpenApiTypes.OBJECT}
    return kwargs


class R07TelemetryErrorUsageMeteringHookViewSet(_DRFViewSetBase):  # type: ignore[misc]
    """DRF ViewSet exposing R07-F11 telemetry ingestion, SLO windows, verification, and SSE."""

    authentication_classes: tuple[Any, ...] = ()
    permission_classes: tuple[Any, ...] = ()
    service: TelemetryMeteringService | None = None
    signer: HMACTokenSigner | None = None

    def _runtime(self) -> tuple[TelemetryMeteringService, HMACTokenSigner]:
        if self.service is not None and self.signer is not None:
            return (self.service, self.signer)
        return configure_runtime(service=self.service, signer=self.signer)

    def _authenticate(self, request: Any) -> Principal:
        _, signer = self._runtime()
        auth_header = request.META.get("HTTP_AUTHORIZATION") if hasattr(request, "META") else None
        if not auth_header and hasattr(request, "headers"):
            auth_header = request.headers.get("Authorization")
        return signer.verify(auth_header)

    def _respond(self, payload: dict[str, Any], status_code: int = 200) -> Any:
        if _DRF_AVAILABLE and _DRFResponse is not None:
            return _DRFResponse(payload, status=status_code)
        return (status_code, payload)

    @_schema_decorator(**_build_schema_kwargs("List tenant SLO windows or stream SSE", "GET"))
    def list(self, request: Any) -> Any:
        """List recent SLO windows or stream CloudEvents over SSE."""
        service, _ = self._runtime()
        try:
            principal = self._authenticate(request)
            accept = ""
            if hasattr(request, "META"):
                accept = str(request.META.get("HTTP_ACCEPT", ""))
            stream_flag = False
            if hasattr(request, "query_params"):
                stream_flag = str(request.query_params.get("stream", "")).lower() in {"1", "true", "yes"}
            if ("text/event-stream" in accept or stream_flag) and _DjangoStreamingHttpResponse is not None:
                return _DjangoStreamingHttpResponse(
                    service.stream_events(principal),
                    content_type="text/event-stream; charset=utf-8",
                )
            windows = service.list_windows(principal)
            return self._respond({"items": [w.model_dump(mode="json") for w in windows], "count": len(windows)}, 200)
        except Exception as exc:
            code, body = map_exception_to_http(exc)
            return self._respond(body, code)

    @_schema_decorator(**_build_schema_kwargs("Ingest telemetry batch and meter SLO usage", "POST"))
    def create(self, request: Any) -> Any:
        """Ingest telemetry spans with head+tail adaptive sampling and idempotency support."""
        service, _ = self._runtime()
        try:
            principal = self._authenticate(request)
            idem_key = request.META.get("HTTP_IDEMPOTENCY_KEY") if hasattr(request, "META") else None
            if not idem_key and hasattr(request, "headers"):
                idem_key = request.headers.get("Idempotency-Key")
            raw_data = request.data if hasattr(request, "data") else {}
            ingest_req = TelemetryIngestRequest.model_validate(raw_data)
            result = service.ingest_telemetry(principal, ingest_req, idempotency_key=idem_key)
            status_code = 200 if result.idempotent_replay else 201
            return self._respond(result.model_dump(mode="json"), status_code)
        except Exception as exc:
            code, body = map_exception_to_http(exc)
            return self._respond(body, code)

    @_schema_decorator(**_build_schema_kwargs("Retrieve a single SLO window record", "GET"))
    def retrieve(self, request: Any, record_id: str | None = None, pk: str | None = None) -> Any:
        """Retrieve a single SLO window record by ID."""
        service, _ = self._runtime()
        try:
            principal = self._authenticate(request)
            target_id = record_id or pk or ""
            record = service.get_window(principal, target_id)
            return self._respond(record.model_dump(mode="json"), 200)
        except Exception as exc:
            code, body = map_exception_to_http(exc)
            return self._respond(body, code)

    @_action_decorator(detail=True, methods=["get", "post"], url_path="verify")
    @_schema_decorator(**_build_schema_kwargs("Verify SHA-256 hash-chained audit trail", "GET"))
    def verify(self, request: Any, record_id: str | None = None, pk: str | None = None) -> Any:
        """Verify tamper-evident SHA-256 audit hash chain for a record."""
        service, _ = self._runtime()
        try:
            principal = self._authenticate(request)
            target_id = record_id or pk or ""
            result = service.verify_window_audit(principal, target_id)
            return self._respond(result.model_dump(mode="json"), 200)
        except Exception as exc:
            code, body = map_exception_to_http(exc)
            return self._respond(body, code)

    @_action_decorator(detail=False, methods=["get"], url_path="healthz")
    @_schema_decorator(**_build_schema_kwargs("R07-F11 health and CPU overhead probe", "GET"))
    def healthz(self, request: Any) -> Any:
        """Return health, storage, exporter mode, and CPU overhead status."""
        service, _ = self._runtime()
        return self._respond(service.healthz().model_dump(mode="json"), 200)

    @_action_decorator(detail=False, methods=["get"], url_path="metrics")
    @_schema_decorator(**_build_schema_kwargs("OTel-compatible metering metrics snapshot", "GET"))
    def metrics(self, request: Any) -> Any:
        """Return OTel-compatible metering metrics for the caller's tenant."""
        service, _ = self._runtime()
        try:
            principal = self._authenticate(request)
            return self._respond(service.metrics_snapshot(principal), 200)
        except Exception as exc:
            code, body = map_exception_to_http(exc)
            return self._respond(body, code)


def _normalize_subpath(raw_path: str) -> str:
    cleaned = raw_path.strip()
    if cleaned.startswith(ENDPOINT_PATH):
        cleaned = cleaned[len(ENDPOINT_PATH) :]
    if not cleaned.startswith("/"):
        cleaned = "/" + cleaned
    if len(cleaned) > 1 and cleaned.endswith("/"):
        cleaned = cleaned[:-1]
    return cleaned


def create_standalone_asgi_app(
    service: TelemetryMeteringService,
    signer: HMACTokenSigner,
) -> ASGIApp:
    """Build a zero-framework standalone ASGI 3.0 application for R07-F11."""

    async def _send_json(send: ASGISend, status_code: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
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
        body = "".join(frames).encode("utf-8")
        await send({"type": "http.response.body", "body": body, "more_body": False})

    async def _read_body(receive: ASGIReceive) -> bytes:
        chunks: list[bytes] = []
        while True:
            message = await receive()
            chunks.append(bytes(message.get("body", b"")))
            if not message.get("more_body", False):
                break
        return b"".join(chunks)

    async def app(scope: dict[str, Any], receive: ASGIReceive, send: ASGISend) -> None:
        if scope.get("type") != "http":
            return

        method = str(scope.get("method", "GET")).upper()
        subpath = _normalize_subpath(str(scope.get("path", "/")))
        raw_headers = scope.get("headers", [])
        headers: dict[str, str] = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in raw_headers}
        query_string = bytes(scope.get("query_string", b"")).decode("utf-8", errors="ignore")
        query_params = parse_qs(query_string)

        if subpath == "/healthz" and method == "GET":
            await _send_json(send, 200, service.healthz().model_dump(mode="json"))
            return

        try:
            principal = signer.verify(headers.get("authorization"))

            if subpath == "/metrics" and method == "GET":
                await _send_json(send, 200, service.metrics_snapshot(principal))
                return

            if subpath == "/" and method == "GET":
                accept = headers.get("accept", "")
                stream_values = query_params.get("stream", [])
                wants_sse = "text/event-stream" in accept or any(
                    val.lower() in {"1", "true", "yes"} for val in stream_values
                )
                if wants_sse:
                    frames = list(service.stream_events(principal))
                    await _send_sse(send, frames)
                    return
                windows = service.list_windows(principal)
                await _send_json(
                    send,
                    200,
                    {"items": [w.model_dump(mode="json") for w in windows], "count": len(windows)},
                )
                return

            if subpath == "/" and method == "POST":
                raw_body = await _read_body(receive)
                parsed = json.loads(raw_body.decode("utf-8") if raw_body else "{}")
                ingest_req = TelemetryIngestRequest.model_validate(parsed)
                idem_key = headers.get("idempotency-key")
                result = service.ingest_telemetry(principal, ingest_req, idempotency_key=idem_key)
                status_code = 200 if result.idempotent_replay else 201
                await _send_json(send, status_code, result.model_dump(mode="json"))
                return

            parts = [p for p in subpath.strip("/").split("/") if p]
            if len(parts) == 1 and method == "GET":
                record = service.get_window(principal, parts[0])
                await _send_json(send, 200, record.model_dump(mode="json"))
                return

            if len(parts) == 2 and parts[1] == "verify" and method in {"GET", "POST"}:
                verification = service.verify_window_audit(principal, parts[0])
                await _send_json(send, 200, verification.model_dump(mode="json"))
                return

            await _send_json(
                send,
                404,
                {"error": {"code": "ROUTE_NOT_FOUND", "message": f"No route for {method} {subpath}"}},
            )
        except Exception as exc:
            status_code, error_body = map_exception_to_http(exc)
            await _send_json(send, status_code, error_body)

    return app
