from __future__ import annotations

import json
from collections.abc import Awaitable, Callable, Iterable, Mapping
from typing import Any, TypeVar
from urllib.parse import parse_qs

from pydantic import ValidationError

from .auth import AuthenticationError, AuthorizationError, Principal, TokenManager
from .contracts import CONTRACT_ID, CONTRACT_VERSION, ENDPOINT_PATH, FEATURE_ID
from .r38_unified_ai_router_dlp_guardrails_schema import DLPBlockedError, RouterDomainError, RouterRequest
from .r38_unified_ai_router_dlp_guardrails_service import R38UnifiedAIRouterService

try:
    from django.core.exceptions import ImproperlyConfigured

    _DRF_IMPORT_ERRORS: tuple[type[BaseException], ...] = (ImportError, ImproperlyConfigured)
except ImportError:
    _DRF_IMPORT_ERRORS = (ImportError,)

_F = TypeVar("_F", bound=Callable[..., Any])


def _noop_decorator(*_args: Any, **_kwargs: Any) -> Callable[[_F], _F]:
    def _wrap(fn: _F) -> _F:
        return fn

    return _wrap


DRF_AVAILABLE: bool = False
SPECTACULAR_AVAILABLE: bool = False
_BaseRenderer: Any = object
_JSONRenderer: Any = None
_ViewSet: Any = object
_DRFResponse: Any = None
_StreamingHttpResponse: Any = None
_drf_action: Any = _noop_decorator
_extend_schema: Any = _noop_decorator
_OpenApiTypes: Any = None

try:
    from django.http import StreamingHttpResponse as _DjangoStreamingHttpResponse

    from rest_framework.decorators import action as _rf_action
    from rest_framework.renderers import (
        BaseRenderer as _RFBaseRenderer,
        JSONRenderer as _RFJSONRenderer,
    )
    from rest_framework.response import Response as _RFResponse
    from rest_framework.viewsets import ViewSet as _RFViewSet

    DRF_AVAILABLE = True
    _BaseRenderer = _RFBaseRenderer
    _JSONRenderer = _RFJSONRenderer
    _ViewSet = _RFViewSet
    _DRFResponse = _RFResponse
    _StreamingHttpResponse = _DjangoStreamingHttpResponse
    _drf_action = _rf_action
except _DRF_IMPORT_ERRORS:
    DRF_AVAILABLE = False

try:
    from drf_spectacular.types import OpenApiTypes as _SpecOpenApiTypes

    if not DRF_AVAILABLE:
        raise ImportError("DRF not available or Django unconfigured")
    from drf_spectacular.utils import extend_schema as _spec_extend_schema

    SPECTACULAR_AVAILABLE = True
    _extend_schema = _spec_extend_schema
    _OpenApiTypes = _SpecOpenApiTypes
except _DRF_IMPORT_ERRORS:
    SPECTACULAR_AVAILABLE = False

_DEFAULT_SERVICE: R38UnifiedAIRouterService | None = None
_DEFAULT_TOKEN_MANAGER: TokenManager | None = None


def get_default_service() -> R38UnifiedAIRouterService:
    global _DEFAULT_SERVICE
    if _DEFAULT_SERVICE is None:
        _DEFAULT_SERVICE = R38UnifiedAIRouterService()
    return _DEFAULT_SERVICE


def set_default_service(service: R38UnifiedAIRouterService | None) -> None:
    global _DEFAULT_SERVICE
    _DEFAULT_SERVICE = service


def get_default_token_manager() -> TokenManager:
    global _DEFAULT_TOKEN_MANAGER
    if _DEFAULT_TOKEN_MANAGER is None:
        _DEFAULT_TOKEN_MANAGER = TokenManager()
    return _DEFAULT_TOKEN_MANAGER


def set_default_token_manager(token_manager: TokenManager | None) -> None:
    global _DEFAULT_TOKEN_MANAGER
    _DEFAULT_TOKEN_MANAGER = token_manager


def map_exception_to_http(exc: Exception) -> tuple[int, dict[str, Any]]:
    """Map domain, auth, and validation exceptions to structured HTTP responses."""
    if isinstance(exc, AuthenticationError):
        return exc.status_code, {"error": exc.error_code, "detail": str(exc)}
    if isinstance(exc, AuthorizationError):
        return exc.status_code, {"error": exc.error_code, "detail": str(exc)}
    if isinstance(exc, DLPBlockedError):
        payload: dict[str, Any] = {
            "error": exc.error_code,
            "detail": exc.message,
            "details": exc.details,
        }
        if exc.trace is not None:
            payload["trace"] = exc.trace.model_dump(mode="json")
        return exc.status_code, payload
    if isinstance(exc, RouterDomainError):
        return exc.status_code, {
            "error": exc.error_code,
            "detail": exc.message,
            "details": exc.details,
        }
    if isinstance(exc, ValidationError):
        return 400, {
            "error": "ROUTER_VALIDATION_ERROR",
            "detail": "Invalid request payload",
            "errors": exc.errors(),
        }
    return 500, {"error": "INTERNAL_SERVER_ERROR", "detail": str(exc)}


class ServerSentEventRenderer(_BaseRenderer):
    """DRF-compatible renderer for text/event-stream Server-Sent Events."""

    media_type = "text/event-stream"
    format = "sse"
    charset = None
    render_style = "binary"

    def render(
        self,
        data: Any,
        accepted_media_type: str | None = None,
        renderer_context: dict[str, Any] | None = None,
    ) -> bytes:
        _ = (accepted_media_type, renderer_context)
        if data is None:
            return b""
        if isinstance(data, bytes):
            return data
        if isinstance(data, str):
            return data.encode("utf-8")
        if isinstance(data, Iterable) and not isinstance(data, (dict, list)):
            chunks = [chunk if isinstance(chunk, bytes) else str(chunk).encode("utf-8") for chunk in data]
            return b"".join(chunks)
        serialized = json.dumps(data, separators=(",", ":"), sort_keys=True, default=str)
        return f"event: message\ndata: {serialized}\n\n".encode()


_SCHEMA_OBJECT: Any = _OpenApiTypes.OBJECT if _OpenApiTypes is not None else dict[str, Any]


class R38UnifiedAIRouterViewSet(_ViewSet):
    """DRF ViewSet for /api/v2/open_notion/r38-unified-ai-router-dlp-guardrails."""

    authentication_classes: list[Any] = []
    permission_classes: list[Any] = []
    renderer_classes: list[Any] = (
        [_JSONRenderer, ServerSentEventRenderer] if _JSONRenderer is not None else [ServerSentEventRenderer]
    )

    def _service(self) -> R38UnifiedAIRouterService:
        return get_default_service()

    def _authenticate(self, request: Any) -> Principal:
        auth_header: str | None = None
        if hasattr(request, "headers") and request.headers is not None:
            auth_header = request.headers.get("Authorization")
        if not auth_header and hasattr(request, "META") and isinstance(request.META, Mapping):
            auth_header = request.META.get("HTTP_AUTHORIZATION")
        token = TokenManager.extract_bearer_token(auth_header)
        return get_default_token_manager().verify_token(token)

    @staticmethod
    def _json_response(payload: dict[str, Any], status_code: int, headers: dict[str, str] | None = None) -> Any:
        if _DRFResponse is None:
            return {"status_code": status_code, "headers": headers or {}, "data": payload}
        return _DRFResponse(payload, status=status_code, headers=headers or {})

    @_extend_schema(
        operation_id="r38_unified_ai_router_list",
        summary="List tenant-scoped AI routing traces",
        responses={200: _SCHEMA_OBJECT},
        tags=[FEATURE_ID],
    )
    def list(self, request: Any) -> Any:
        try:
            principal = self._authenticate(request)
            query_params = getattr(request, "query_params", {}) or {}
            limit = int(query_params.get("limit", 50))
            offset = int(query_params.get("offset", 0))
            traces = self._service().list_traces(principal=principal, limit=limit, offset=offset)
            return self._json_response(
                {
                    "feature_id": FEATURE_ID,
                    "contract_id": CONTRACT_ID,
                    "contract_version": CONTRACT_VERSION,
                    "count": len(traces),
                    "results": [t.model_dump(mode="json") for t in traces],
                },
                200,
            )
        except Exception as exc:
            status_code, err_payload = map_exception_to_http(exc)
            return self._json_response(err_payload, status_code)

    @_extend_schema(
        operation_id="r38_unified_ai_router_create",
        summary="Route an OpenAI-compatible request through Pareto selection and inline DLP guardrails",
        request=_SCHEMA_OBJECT,
        responses={200: _SCHEMA_OBJECT, 201: _SCHEMA_OBJECT, 409: _SCHEMA_OBJECT, 422: _SCHEMA_OBJECT},
        tags=[FEATURE_ID],
    )
    def create(self, request: Any) -> Any:
        try:
            principal = self._authenticate(request)
            raw_data = getattr(request, "data", {})
            router_request = RouterRequest.model_validate(raw_data)
            headers_map = getattr(request, "headers", {}) or {}
            idempotency_key = headers_map.get("Idempotency-Key") or headers_map.get("X-Idempotency-Key")
            accept_header = str(headers_map.get("Accept", ""))
            trace, is_replay = self._service().route_completion(
                principal=principal,
                request=router_request,
                idempotency_key=idempotency_key,
            )

            want_sse = router_request.stream or ("text/event-stream" in accept_header)
            if want_sse and _StreamingHttpResponse is not None:
                stream_resp = _StreamingHttpResponse(
                    self._service().stream_trace_sse(trace),
                    content_type="text/event-stream",
                    status=200 if is_replay else 201,
                )
                stream_resp["Cache-Control"] = "no-cache"
                if is_replay:
                    stream_resp["X-Idempotent-Replay"] = "true"
                return stream_resp

            resp_headers = {"X-Idempotent-Replay": "true"} if is_replay else {}
            return self._json_response(
                trace.model_dump(mode="json"),
                200 if is_replay else 201,
                headers=resp_headers,
            )
        except Exception as exc:
            status_code, err_payload = map_exception_to_http(exc)
            return self._json_response(err_payload, status_code)

    @_extend_schema(
        operation_id="r38_unified_ai_router_retrieve",
        summary="Retrieve a single tenant-scoped routing trace",
        responses={200: _SCHEMA_OBJECT, 403: _SCHEMA_OBJECT, 404: _SCHEMA_OBJECT},
        tags=[FEATURE_ID],
    )
    def retrieve(self, request: Any, pk: str | None = None, record_id: str | None = None) -> Any:
        try:
            principal = self._authenticate(request)
            target_id = record_id or pk or ""
            trace = self._service().get_trace(principal=principal, record_id=target_id)
            return self._json_response(trace.model_dump(mode="json"), 200)
        except Exception as exc:
            status_code, err_payload = map_exception_to_http(exc)
            return self._json_response(err_payload, status_code)

    @_extend_schema(
        operation_id="r38_unified_ai_router_verify",
        summary="Verify SHA-256 hash-chain audit integrity for a routing trace",
        responses={200: _SCHEMA_OBJECT, 403: _SCHEMA_OBJECT, 404: _SCHEMA_OBJECT},
        tags=[FEATURE_ID],
    )
    @_drf_action(detail=True, methods=["get"], url_path="verify")
    def verify(self, request: Any, pk: str | None = None, record_id: str | None = None) -> Any:
        try:
            principal = self._authenticate(request)
            target_id = record_id or pk or ""
            verification = self._service().verify_audit_chain(principal=principal, record_id=target_id)
            return self._json_response(verification.model_dump(mode="json"), 200)
        except Exception as exc:
            status_code, err_payload = map_exception_to_http(exc)
            return self._json_response(err_payload, status_code)

    @_extend_schema(
        operation_id="r38_unified_ai_router_healthz",
        summary="Health, circuit breaker, and OTel metrics snapshot",
        responses={200: _SCHEMA_OBJECT},
        tags=[FEATURE_ID],
    )
    @_drf_action(detail=False, methods=["get"], url_path="healthz")
    def healthz(self, request: Any) -> Any:
        _ = request
        health = self._service().health_status()
        return self._json_response(health.model_dump(mode="json"), 200)


ASGIReceive = Callable[[], Awaitable[dict[str, Any]]]
ASGISend = Callable[[dict[str, Any]], Awaitable[None]]
ASGIApp = Callable[[dict[str, Any], ASGIReceive, ASGISend], Awaitable[None]]


def _normalize_asgi_subpath(raw_path: str) -> str:
    path = raw_path or "/"
    if path.startswith(ENDPOINT_PATH):
        path = path[len(ENDPOINT_PATH) :] or "/"
    if not path.startswith("/"):
        path = "/" + path
    return path


def _parse_headers(raw_headers: Iterable[tuple[bytes, bytes]]) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for key, val in raw_headers:
        parsed[key.decode("latin-1").lower()] = val.decode("latin-1")
    return parsed


async def _read_asgi_body(receive: ASGIReceive) -> bytes:
    chunks: list[bytes] = []
    while True:
        event = await receive()
        if event.get("type") != "http.request":
            break
        chunks.append(event.get("body", b""))
        if not event.get("more_body", False):
            break
    return b"".join(chunks)


async def _send_json(
    send: ASGISend,
    status_code: int,
    payload: dict[str, Any],
    extra_headers: Mapping[str, str] | None = None,
) -> None:
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True, default=str).encode("utf-8")
    headers: list[tuple[bytes, bytes]] = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode("ascii")),
    ]
    if extra_headers:
        for k, v in extra_headers.items():
            headers.append((k.lower().encode("latin-1"), v.encode("latin-1")))
    await send({"type": "http.response.start", "status": status_code, "headers": headers})
    await send({"type": "http.response.body", "body": body, "more_body": False})


def create_standalone_asgi_app(
    service: R38UnifiedAIRouterService | None = None,
    token_manager: TokenManager | None = None,
) -> ASGIApp:
    """Create a zero-Django standalone ASGI 3.0 application for R07-F10."""
    svc = service or get_default_service()
    tm = token_manager or get_default_token_manager()

    async def app(scope: dict[str, Any], receive: ASGIReceive, send: ASGISend) -> None:
        scope_type = scope.get("type")
        if scope_type == "lifespan":
            while True:
                msg = await receive()
                if msg.get("type") == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                elif msg.get("type") == "lifespan.shutdown":
                    await send({"type": "lifespan.shutdown.complete"})
                    return
            return

        if scope_type != "http":
            return

        method = str(scope.get("method", "GET")).upper()
        subpath = _normalize_asgi_subpath(str(scope.get("path", "/")))
        trimmed = subpath.strip("/")
        segments = [seg for seg in trimmed.split("/") if seg]
        headers = _parse_headers(scope.get("headers", []))
        query_string = scope.get("query_string", b"")
        decoded_qs = query_string.decode("utf-8") if isinstance(query_string, bytes) else str(query_string)
        query_params = parse_qs(decoded_qs)

        if segments == ["healthz"] and method == "GET":
            await _send_json(send, 200, svc.health_status().model_dump(mode="json"))
            return

        try:
            token = TokenManager.extract_bearer_token(headers.get("authorization"))
            principal = tm.verify_token(token)

            if not segments and method == "GET":
                limit = int(query_params.get("limit", ["50"])[0])
                offset = int(query_params.get("offset", ["0"])[0])
                traces = svc.list_traces(principal=principal, limit=limit, offset=offset)
                await _send_json(
                    send,
                    200,
                    {
                        "feature_id": FEATURE_ID,
                        "contract_id": CONTRACT_ID,
                        "contract_version": CONTRACT_VERSION,
                        "count": len(traces),
                        "results": [t.model_dump(mode="json") for t in traces],
                    },
                )
                return

            if not segments and method == "POST":
                raw_body = await _read_asgi_body(receive)
                try:
                    body_obj = json.loads(raw_body.decode("utf-8")) if raw_body else {}
                except json.JSONDecodeError as exc:
                    await _send_json(send, 400, {"error": "INVALID_JSON", "detail": str(exc)})
                    return

                router_req = RouterRequest.model_validate(body_obj)
                idem_key = headers.get("idempotency-key") or headers.get("x-idempotency-key")
                trace, is_replay = svc.route_completion(
                    principal=principal,
                    request=router_req,
                    idempotency_key=idem_key,
                )
                want_sse = router_req.stream or ("text/event-stream" in headers.get("accept", ""))
                if want_sse:
                    sse_headers: list[tuple[bytes, bytes]] = [
                        (b"content-type", b"text/event-stream"),
                        (b"cache-control", b"no-cache"),
                    ]
                    if is_replay:
                        sse_headers.append((b"x-idempotent-replay", b"true"))
                    await send(
                        {
                            "type": "http.response.start",
                            "status": 200 if is_replay else 201,
                            "headers": sse_headers,
                        }
                    )
                    chunks = list(svc.stream_trace_sse(trace))
                    for idx, chunk in enumerate(chunks):
                        await send(
                            {
                                "type": "http.response.body",
                                "body": chunk,
                                "more_body": idx < len(chunks) - 1,
                            }
                        )
                    return

                extra = {"X-Idempotent-Replay": "true"} if is_replay else None
                await _send_json(send, 200 if is_replay else 201, trace.model_dump(mode="json"), extra_headers=extra)
                return

            if len(segments) == 1 and method == "GET":
                trace = svc.get_trace(principal=principal, record_id=segments[0])
                await _send_json(send, 200, trace.model_dump(mode="json"))
                return

            if len(segments) == 2 and segments[1] == "verify" and method == "GET":
                verification = svc.verify_audit_chain(principal=principal, record_id=segments[0])
                await _send_json(send, 200, verification.model_dump(mode="json"))
                return

            await _send_json(send, 404, {"error": "NOT_FOUND", "detail": f"No route for {method} {subpath}"})
        except Exception as exc:
            status_code, err_payload = map_exception_to_http(exc)
            await _send_json(send, status_code, err_payload)

    return app
