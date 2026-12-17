from __future__ import annotations

import json
from collections.abc import Awaitable, Callable, Iterable
from typing import Any
from urllib.parse import parse_qs

from .auth import DEFAULT_SIGNING_SECRET, AuthError, Principal, verify_bearer_token
from .contracts import CONTRACT_METADATA, ENDPOINT_PATH
from .usage_metering_billing_pipeline_schema import UsagePipelineError
from .usage_metering_billing_pipeline_service import UsageMeteringBillingPipelineService

try:
    from django.core.exceptions import ImproperlyConfigured

    _DRF_IMPORT_ERRORS: tuple[type[BaseException], ...] = (ImportError, ImproperlyConfigured)
except ImportError:
    _DRF_IMPORT_ERRORS = (ImportError,)

_BaseRenderer: Any = object
_JSONRenderer: Any = object
_ViewSet: Any = object
_Response: Any = None
_drf_action: Any = None
HAS_DRF: bool = False

try:
    from rest_framework.decorators import action as _imported_action
    from rest_framework.renderers import (
        BaseRenderer as _imported_base_renderer,
        JSONRenderer as _imported_json_renderer,
    )
    from rest_framework.response import Response as _imported_response
    from rest_framework.viewsets import ViewSet as _imported_viewset

    _BaseRenderer = _imported_base_renderer
    _JSONRenderer = _imported_json_renderer
    _ViewSet = _imported_viewset
    _Response = _imported_response
    _drf_action = _imported_action
    HAS_DRF = True
except _DRF_IMPORT_ERRORS:
    HAS_DRF = False

_extend_schema: Any = None
_OpenApiParameter: Any = None
_OpenApiTypes: Any = None
HAS_SPECTACULAR: bool = False

try:
    from django.conf import settings as _spec_django_settings

    from drf_spectacular.types import OpenApiTypes as _imported_openapi_types

    if not _spec_django_settings.configured:
        raise ImportError("Django settings are not configured")
    from drf_spectacular.utils import (
        OpenApiParameter as _imported_openapi_parameter,
        extend_schema as _imported_extend_schema,
    )

    _OpenApiTypes = _imported_openapi_types
    _OpenApiParameter = _imported_openapi_parameter
    _extend_schema = _imported_extend_schema
    HAS_SPECTACULAR = True
except _DRF_IMPORT_ERRORS:
    HAS_SPECTACULAR = False


_DEFAULT_SERVICE: UsageMeteringBillingPipelineService | None = None


def get_default_service() -> UsageMeteringBillingPipelineService:
    global _DEFAULT_SERVICE
    if _DEFAULT_SERVICE is None:
        _DEFAULT_SERVICE = UsageMeteringBillingPipelineService()
    return _DEFAULT_SERVICE


def _schema_decorator(**kwargs: Any) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    if HAS_SPECTACULAR and _extend_schema is not None:
        return _extend_schema(**kwargs)

    def _identity(fn: Callable[..., Any]) -> Callable[..., Any]:
        return fn

    return _identity


def _openapi_object_type() -> Any:
    return _OpenApiTypes.OBJECT if HAS_SPECTACULAR and _OpenApiTypes is not None else dict


def _openapi_str_param(name: str, location: str = "query", description: str = "") -> list[Any]:
    if not HAS_SPECTACULAR or _OpenApiParameter is None or _OpenApiTypes is None:
        return []
    return [_OpenApiParameter(name=name, type=_OpenApiTypes.STR, location=location, description=description)]


def map_exception_to_http(exc: Exception) -> tuple[int, dict[str, Any]]:
    """Map domain and authentication exceptions to structured HTTP status + JSON body."""
    if isinstance(exc, AuthError):
        return exc.status_code, {"error": exc.code, "detail": str(exc)}
    if isinstance(exc, UsagePipelineError):
        body: dict[str, Any] = {"error": exc.code, "detail": str(exc)}
        if exc.details:
            body["details"] = exc.details
        return exc.status_code, body
    if isinstance(exc, ValueError):
        return 400, {"error": "BAD_REQUEST", "detail": str(exc)}
    return 500, {"error": "INTERNAL_SERVER_ERROR", "detail": str(exc)}


class ServerSentEventRenderer(_BaseRenderer):
    """DRF-compatible Server-Sent Events (text/event-stream) renderer."""

    media_type: str = "text/event-stream"
    format: str = "sse"
    charset: str = "utf-8"
    render_style: str = "text"

    def render(
        self,
        data: Any,
        accepted_media_type: str | None = None,
        renderer_context: dict[str, Any] | None = None,
    ) -> bytes:
        del accepted_media_type, renderer_context
        if data is None:
            return b""
        if isinstance(data, bytes):
            return data
        if isinstance(data, str):
            return data.encode(self.charset)
        if isinstance(data, Iterable) and not isinstance(data, dict):
            chunks = [item.decode(self.charset) if isinstance(item, bytes) else str(item) for item in data]
            return "".join(chunks).encode(self.charset)
        return f"data: {json.dumps(data, sort_keys=True)}\n\n".encode(self.charset)


class UsageMeteringBillingPipelineViewSet(_ViewSet):
    """DRF ViewSet for R07-F08 Usage Metering & Billing Pipeline."""

    lookup_field: str = "record_id"
    lookup_url_kwarg: str = "record_id"
    authentication_classes: tuple[Any, ...] = ()
    permission_classes: tuple[Any, ...] = ()
    renderer_classes: tuple[Any, ...] = (
        (_JSONRenderer, ServerSentEventRenderer) if HAS_DRF else (ServerSentEventRenderer,)
    )
    service: UsageMeteringBillingPipelineService | None = None
    signing_secret: str | None = None

    def _get_service(self) -> UsageMeteringBillingPipelineService:
        return self.service if self.service is not None else get_default_service()

    def _get_secret(self) -> str:
        if self.signing_secret is not None:
            return self.signing_secret
        return self._get_service().signing_secret

    def _get_header(self, request: Any, header_name: str) -> str:
        headers = getattr(request, "headers", None)
        if headers is not None:
            val = headers.get(header_name)
            if val:
                return str(val)
        meta = getattr(request, "META", {}) or {}
        meta_key = f"HTTP_{header_name.upper().replace('-', '_')}"
        return str(meta.get(meta_key, ""))

    def _authenticate(self, request: Any) -> Principal:
        auth_header = self._get_header(request, "Authorization")
        return verify_bearer_token(auth_header, secret=self._get_secret())

    def _respond(
        self,
        data: Any,
        *,
        status_code: int = 200,
        headers: dict[str, str] | None = None,
        content_type: str | None = None,
    ) -> Any:
        if HAS_DRF and _Response is not None:
            return _Response(data, status=status_code, headers=headers, content_type=content_type)
        return {"status": status_code, "data": data, "headers": headers or {}}

    @_schema_decorator(
        summary="List usage metering records or stream CloudEvents via SSE",
        parameters=_openapi_str_param("stream", "query", "Set to '1' to stream CloudEvents as SSE"),
        responses={200: _openapi_object_type()},
    )
    def list(self, request: Any) -> Any:
        try:
            principal = self._authenticate(request)
            svc = self._get_service()
            query_params = getattr(request, "query_params", getattr(request, "GET", {})) or {}
            accept = self._get_header(request, "Accept")
            wants_sse = "text/event-stream" in accept or str(query_params.get("stream", "")).lower() in ("1", "true")
            limit = int(query_params.get("limit", 50))
            offset = int(query_params.get("offset", 0))
            if wants_sse:
                payload = "".join(svc.stream_cloudevents_sse(principal, limit=limit))
                return self._respond(payload, status_code=200, content_type="text/event-stream")
            records = svc.list_records(principal, limit=limit, offset=offset)
            return self._respond(
                {
                    "count": len(records),
                    "results": [rec.model_dump(mode="json") for rec in records],
                    "contract": CONTRACT_METADATA.to_dict(),
                },
                status_code=200,
            )
        except Exception as exc:
            status_code, body = map_exception_to_http(exc)
            return self._respond(body, status_code=status_code)

    @_schema_decorator(
        summary="Ingest tenant usage metrics and execute quota/billing pipeline",
        request=_openapi_object_type(),
        parameters=_openapi_str_param("Idempotency-Key", "header", "Optional idempotency key"),
        responses={200: _openapi_object_type(), 201: _openapi_object_type()},
    )
    def create(self, request: Any) -> Any:
        try:
            principal = self._authenticate(request)
            svc = self._get_service()
            raw_data = getattr(request, "data", None)
            if not isinstance(raw_data, dict):
                raise UsagePipelineError("Request body must be a JSON object", status_code=400, code="INVALID_BODY")
            idem_key = self._get_header(request, "Idempotency-Key").strip() or None
            record, is_replay = svc.ingest_usage(principal, dict(raw_data), idempotency_key=idem_key)
            headers = {"X-Idempotent-Replay": "true"} if is_replay else {}
            return self._respond(
                record.model_dump(mode="json"),
                status_code=200 if is_replay else 201,
                headers=headers,
            )
        except Exception as exc:
            status_code, body = map_exception_to_http(exc)
            return self._respond(body, status_code=status_code)

    @_schema_decorator(
        summary="Retrieve a tenant usage metering record by ID",
        parameters=_openapi_str_param("abi_version", "query", "Optional ABI version projection (1.0.0 or 2.0.0)"),
        responses={200: _openapi_object_type()},
    )
    def retrieve(self, request: Any, record_id: str | None = None) -> Any:
        try:
            principal = self._authenticate(request)
            svc = self._get_service()
            if not record_id:
                raise UsagePipelineError("Missing record_id", status_code=400, code="MISSING_RECORD_ID")
            query_params = getattr(request, "query_params", getattr(request, "GET", {})) or {}
            abi_version = query_params.get("abi_version")
            if abi_version:
                projected = svc.project_record_abi(principal, record_id, str(abi_version))
                return self._respond(projected, status_code=200)
            record = svc.get_record(principal, record_id)
            return self._respond(record.model_dump(mode="json"), status_code=200)
        except Exception as exc:
            status_code, body = map_exception_to_http(exc)
            return self._respond(body, status_code=status_code)

    @_schema_decorator(
        summary="Verify SHA-256 hash-chained audit trail integrity for a record",
        responses={200: _openapi_object_type()},
    )
    def verify(self, request: Any, record_id: str | None = None) -> Any:
        try:
            principal = self._authenticate(request)
            svc = self._get_service()
            if not record_id:
                raise UsagePipelineError("Missing record_id", status_code=400, code="MISSING_RECORD_ID")
            result = svc.verify_audit_trail(principal, record_id)
            return self._respond(result.model_dump(mode="json"), status_code=200)
        except Exception as exc:
            status_code, body = map_exception_to_http(exc)
            return self._respond(body, status_code=status_code)

    @_schema_decorator(
        summary="Health check and OTel metrics snapshot for R07-F08",
        responses={200: _openapi_object_type()},
    )
    def healthz(self, request: Any) -> Any:
        del request
        snapshot = self._get_service().healthz()
        status_code = 200 if snapshot.status in ("ok", "degraded") else 503
        return self._respond(snapshot.model_dump(mode="json"), status_code=status_code)


ASGIApp = Callable[
    [dict[str, Any], Callable[[], Awaitable[dict[str, Any]]], Callable[[dict[str, Any]], Awaitable[None]]],
    Awaitable[None],
]


def _normalize_asgi_path(raw_path: str) -> str:
    path = raw_path or "/"
    if path.startswith(ENDPOINT_PATH):
        path = path[len(ENDPOINT_PATH) :]
    stripped = "/" + path.strip("/")
    return stripped


async def _read_asgi_body(receive: Callable[[], Awaitable[dict[str, Any]]]) -> bytes:
    chunks: list[bytes] = []
    while True:
        message = await receive()
        body = message.get("body", b"")
        if body:
            chunks.append(body)
        if not message.get("more_body", False):
            break
    return b"".join(chunks)


async def _send_asgi_response(
    send: Callable[[dict[str, Any]], Awaitable[None]],
    status_code: int,
    body: bytes,
    content_type: str = "application/json",
    extra_headers: dict[str, str] | None = None,
) -> None:
    headers: list[tuple[bytes, bytes]] = [(b"content-type", content_type.encode("ascii"))]
    if extra_headers:
        for k, v in extra_headers.items():
            headers.append((k.lower().encode("ascii"), v.encode("ascii")))
    await send({"type": "http.response.start", "status": status_code, "headers": headers})
    await send({"type": "http.response.body", "body": body, "more_body": False})


def create_standalone_asgi_app(
    service: UsageMeteringBillingPipelineService | None = None,
    signing_secret: str | None = None,
) -> ASGIApp:
    """Create a zero-dependency ASGI 3.0 application for standalone L1 execution."""
    svc = service or UsageMeteringBillingPipelineService(signing_secret=signing_secret or DEFAULT_SIGNING_SECRET)
    secret = signing_secret or svc.signing_secret

    async def app(
        scope: dict[str, Any],
        receive: Callable[[], Awaitable[dict[str, Any]]],
        send: Callable[[dict[str, Any]], Awaitable[None]],
    ) -> None:
        if scope.get("type") != "http":
            return

        method = str(scope.get("method", "GET")).upper()
        rel_path = _normalize_asgi_path(str(scope.get("path", "/")))
        raw_qs = scope.get("query_string", b"")
        qs_str = raw_qs.decode("utf-8") if isinstance(raw_qs, bytes) else str(raw_qs)
        query_params = {k: v[0] for k, v in parse_qs(qs_str).items() if v}

        raw_headers = scope.get("headers", [])
        headers_map: dict[str, str] = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in raw_headers}

        try:
            # Public health endpoint
            if method == "GET" and rel_path == "/healthz":
                snap = svc.healthz()
                code = 200 if snap.status in ("ok", "degraded") else 503
                await _send_asgi_response(send, code, snap.model_dump_json().encode("utf-8"))
                return

            principal = verify_bearer_token(headers_map.get("authorization", ""), secret=secret)

            if rel_path == "/":
                if method == "GET":
                    accept = headers_map.get("accept", "")
                    wants_sse = "text/event-stream" in accept or query_params.get("stream", "").lower() in ("1", "true")
                    limit = int(query_params.get("limit", "50"))
                    offset = int(query_params.get("offset", "0"))
                    if wants_sse:
                        sse_bytes = "".join(svc.stream_cloudevents_sse(principal, limit=limit)).encode("utf-8")
                        await _send_asgi_response(send, 200, sse_bytes, content_type="text/event-stream")
                        return
                    records = svc.list_records(principal, limit=limit, offset=offset)
                    body_dict = {
                        "count": len(records),
                        "results": [r.model_dump(mode="json") for r in records],
                        "contract": CONTRACT_METADATA.to_dict(),
                    }
                    await _send_asgi_response(send, 200, json.dumps(body_dict).encode("utf-8"))
                    return

                if method == "POST":
                    raw_body = await _read_asgi_body(receive)
                    try:
                        parsed_body = json.loads(raw_body.decode("utf-8")) if raw_body else {}
                    except json.JSONDecodeError as exc:
                        raise UsagePipelineError("Malformed JSON body", status_code=400, code="INVALID_JSON") from exc
                    if not isinstance(parsed_body, dict):
                        raise UsagePipelineError("JSON body must be an object", status_code=400, code="INVALID_BODY")
                    idem_key = headers_map.get("idempotency-key", "").strip() or None
                    record, is_replay = svc.ingest_usage(principal, parsed_body, idempotency_key=idem_key)
                    extra = {"X-Idempotent-Replay": "true"} if is_replay else None
                    await _send_asgi_response(
                        send,
                        200 if is_replay else 201,
                        record.model_dump_json().encode("utf-8"),
                        extra_headers=extra,
                    )
                    return

            segments = [seg for seg in rel_path.strip("/").split("/") if seg]
            if len(segments) == 1 and method == "GET":
                record_id = segments[0]
                abi_version = query_params.get("abi_version")
                if abi_version:
                    projected = svc.project_record_abi(principal, record_id, abi_version)
                    await _send_asgi_response(send, 200, json.dumps(projected).encode("utf-8"))
                    return
                record = svc.get_record(principal, record_id)
                await _send_asgi_response(send, 200, record.model_dump_json().encode("utf-8"))
                return

            if len(segments) == 2 and segments[1] == "verify" and method == "GET":
                record_id = segments[0]
                verification = svc.verify_audit_trail(principal, record_id)
                await _send_asgi_response(send, 200, verification.model_dump_json().encode("utf-8"))
                return

            await _send_asgi_response(
                send,
                404,
                json.dumps({"error": "NOT_FOUND", "detail": f"No route for {method} {rel_path}"}).encode("utf-8"),
            )
        except Exception as exc:
            status_code, err_body = map_exception_to_http(exc)
            await _send_asgi_response(send, status_code, json.dumps(err_body).encode("utf-8"))

    return app
