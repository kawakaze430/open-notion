from __future__ import annotations

import json
from collections.abc import Awaitable, Callable, Iterable, Mapping
from typing import Any, TypeVar
from urllib.parse import parse_qs

from pydantic import ValidationError

from .auth import LocalRBACPolicy, Permission
from .edge_evaluated_feature_flags_schema import (
    BASE_ROUTE_PATH,
    DOMAIN_EVENT_TYPE,
    EdgeFlagError,
    EdgeFlagQueryRequest,
    SSEEventEnvelope,
    ValidationDomainError,
)
from .edge_evaluated_feature_flags_service import EdgeEvaluatedFeatureFlagsService

ASGIScope = Mapping[str, Any]
ASGIReceive = Callable[[], Awaitable[Mapping[str, Any]]]
ASGISend = Callable[[Mapping[str, Any]], Awaitable[None]]
ASGIApp = Callable[[ASGIScope, ASGIReceive, ASGISend], Awaitable[None]]

_F = TypeVar("_F", bound=Callable[..., Any])

try:
    from django.core.exceptions import ImproperlyConfigured as _ImpCfg  # type: ignore[import-untyped]
except ImportError:
    _DRF_IMPORT_ERRORS: tuple[type[Exception], ...] = (ImportError,)
else:
    _DRF_IMPORT_ERRORS = (ImportError, _ImpCfg)

DRF_AVAILABLE = False
SPECTACULAR_AVAILABLE = False

try:
    from django.http import StreamingHttpResponse  # type: ignore[import-untyped]

    from rest_framework.renderers import BaseRenderer, JSONRenderer  # type: ignore[import-untyped]
    from rest_framework.request import Request  # type: ignore[import-untyped]
    from rest_framework.response import Response  # type: ignore[import-untyped]
    from rest_framework.viewsets import ViewSet  # type: ignore[import-untyped]

    DRF_AVAILABLE = True
except _DRF_IMPORT_ERRORS:
    DRF_AVAILABLE = False

try:
    from drf_spectacular.utils import extend_schema as _spectacular_extend_schema  # type: ignore[import-untyped]

    SPECTACULAR_AVAILABLE = True
except _DRF_IMPORT_ERRORS:
    SPECTACULAR_AVAILABLE = False
    _spectacular_extend_schema = None


def _extend_schema(**kwargs: Any) -> Callable[[_F], _F]:
    if SPECTACULAR_AVAILABLE and _spectacular_extend_schema is not None:
        return _spectacular_extend_schema(**kwargs)  # type: ignore[no-any-return]

    def _decorator(func: _F) -> _F:
        return func

    return _decorator


def _format_sse_error_bytes(
    status_code: int,
    payload: Mapping[str, Any],
) -> bytes:
    body = json.dumps(
        {
            "event_type": DOMAIN_EVENT_TYPE,
            "status_code": status_code,
            "data": dict(payload),
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    )
    return f"event: error\ndata: {body}\n\n".encode()


def _wants_sse(accept_header: str, stream_flag: bool) -> bool:
    return stream_flag or ("text/event-stream" in accept_header.lower())


def _validation_error_payload(exc: ValidationError) -> dict[str, Any]:
    return {
        "error": {
            "code": "OWN14_VALIDATION_ERROR",
            "message": "Request payload failed schema validation",
            "details": {"errors": exc.errors(include_url=False)},
        }
    }


async def _read_asgi_body(receive: ASGIReceive) -> bytes:
    chunks: list[bytes] = []
    while True:
        message = await receive()
        body = message.get("body", b"")
        if isinstance(body, (bytes, bytearray)):
            chunks.append(bytes(body))
        if not message.get("more_body", False):
            break
    return b"".join(chunks)


async def _send_asgi_json(
    send: ASGISend,
    status_code: int,
    payload: Any,
) -> None:
    body = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    ).encode("utf-8")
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


async def _send_asgi_sse_chunks(
    send: ASGISend,
    status_code: int,
    chunks: Iterable[bytes],
) -> None:
    await send(
        {
            "type": "http.response.start",
            "status": status_code,
            "headers": [
                (b"content-type", b"text/event-stream; charset=utf-8"),
                (b"cache-control", b"no-cache"),
            ],
        }
    )
    for chunk in chunks:
        await send({"type": "http.response.body", "body": chunk, "more_body": True})
    await send({"type": "http.response.body", "body": b"", "more_body": False})


def _extract_headers(scope: ASGIScope) -> dict[str, str]:
    headers: dict[str, str] = {}
    for raw_key, raw_value in scope.get("headers", []):
        key = bytes(raw_key).decode("latin-1").lower()
        value = bytes(raw_value).decode("latin-1")
        headers[key] = value
    return headers


def create_standalone_asgi_app(
    service: EdgeEvaluatedFeatureFlagsService,
    rbac_policy: LocalRBACPolicy,
) -> ASGIApp:
    """Create a standalone ASGI 3.0 application for R07-F06 endpoints."""
    base_path = BASE_ROUTE_PATH.rstrip("/")

    async def app(
        scope: ASGIScope,
        receive: ASGIReceive,
        send: ASGISend,
    ) -> None:
        if scope.get("type") != "http":
            return

        method = str(scope.get("method", "GET")).upper()
        raw_path = str(scope.get("path", "/"))
        path = raw_path.rstrip("/") or "/"
        headers = _extract_headers(scope)
        accept_header = headers.get("accept", "")

        # Health endpoint (unauthenticated liveness/readiness probe)
        if method == "GET" and path in (f"{base_path}/healthz", "/healthz"):
            health = service.healthz()
            await _send_asgi_json(send, 200, health.model_dump(mode="json"))
            return

        # Normalize relative path under BASE_ROUTE_PATH
        if path == base_path:
            subpath = ""
        elif path.startswith(f"{base_path}/"):
            subpath = path[len(base_path) + 1 :]
        else:
            await _send_asgi_json(
                send,
                404,
                {
                    "error": {
                        "code": "OWN14_ROUTE_NOT_FOUND",
                        "message": f"Route '{raw_path}' not found",
                        "details": {},
                    }
                },
            )
            return

        # Authenticate caller
        try:
            principal = rbac_policy.authenticate(headers.get("authorization"))
        except EdgeFlagError as exc:
            if _wants_sse(accept_header, False):
                await _send_asgi_sse_chunks(
                    send,
                    exc.status_code,
                    [_format_sse_error_bytes(exc.status_code, exc.to_dict())],
                )
            else:
                await _send_asgi_json(send, exc.status_code, exc.to_dict())
            return

        # POST /api/v2/open_notion/edge-evaluated-feature-flags
        if method == "POST" and subpath == "":
            stream_requested = _wants_sse(accept_header, False)
            try:
                rbac_policy.authorize(principal, Permission.FLAGS_QUERY)
                raw_body = await _read_asgi_body(receive)
                try:
                    parsed_body = json.loads(raw_body.decode("utf-8") or "{}")
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise ValidationDomainError(
                        "Request body must be valid JSON",
                        details={"reason": str(exc)},
                    ) from exc

                if isinstance(parsed_body, dict) and parsed_body.get("stream") is True:
                    stream_requested = True

                query_req = EdgeFlagQueryRequest.model_validate(parsed_body)
                stream_requested = _wants_sse(accept_header, query_req.stream)

                idempotency_key = headers.get("idempotency-key", "")
                if not idempotency_key.strip():
                    raise ValidationDomainError("Idempotency-Key header is required")

                if stream_requested:
                    envelopes: list[bytes] = []
                    async for env in service.astream_query(
                        principal,
                        query_req,
                        idempotency_key=idempotency_key,
                    ):
                        envelopes.append(env.to_sse_bytes())
                    await _send_asgi_sse_chunks(send, 200, envelopes)
                    return

                response, http_status = service.execute_query(
                    principal,
                    query_req,
                    idempotency_key=idempotency_key,
                )
                await _send_asgi_json(
                    send,
                    http_status,
                    response.model_dump(mode="json"),
                )
                return
            except ValidationError as exc:
                payload = _validation_error_payload(exc)
                if stream_requested:
                    await _send_asgi_sse_chunks(
                        send,
                        422,
                        [_format_sse_error_bytes(422, payload)],
                    )
                else:
                    await _send_asgi_json(send, 422, payload)
                return
            except EdgeFlagError as exc:
                if stream_requested:
                    await _send_asgi_sse_chunks(
                        send,
                        exc.status_code,
                        [_format_sse_error_bytes(exc.status_code, exc.to_dict())],
                    )
                else:
                    await _send_asgi_json(send, exc.status_code, exc.to_dict())
                return

        # GET /api/v2/open_notion/edge-evaluated-feature-flags
        if method == "GET" and subpath == "":
            try:
                rbac_policy.authorize(principal, Permission.FLAGS_READ)
                qs = parse_qs(bytes(scope.get("query_string", b"")).decode("latin-1"))
                limit = int(qs.get("limit", ["50"])[0])
                offset = int(qs.get("offset", ["0"])[0])
                records = service.list_records(principal, limit=limit, offset=offset)
                await _send_asgi_json(
                    send,
                    200,
                    {"items": [item.model_dump(mode="json") for item in records]},
                )
                return
            except ValueError as exc:
                err = ValidationDomainError(
                    "Invalid limit or offset query parameter",
                    details={"reason": str(exc)},
                )
                await _send_asgi_json(send, err.status_code, err.to_dict())
                return
            except EdgeFlagError as exc:
                await _send_asgi_json(send, exc.status_code, exc.to_dict())
                return

        # GET /api/v2/open_notion/edge-evaluated-feature-flags/{record_id}/verify
        if method == "GET" and subpath.endswith("/verify"):
            record_id = subpath[: -len("/verify")]
            try:
                rbac_policy.authorize(principal, Permission.FLAGS_READ)
                valid = service.verify_record_integrity(principal, record_id)
                await _send_asgi_json(
                    send,
                    200,
                    {"record_id": record_id, "valid": valid},
                )
                return
            except EdgeFlagError as exc:
                await _send_asgi_json(send, exc.status_code, exc.to_dict())
                return

        # GET /api/v2/open_notion/edge-evaluated-feature-flags/{record_id}
        if method == "GET" and "/" not in subpath:
            try:
                rbac_policy.authorize(principal, Permission.FLAGS_READ)
                record = service.get_record(principal, subpath)
                await _send_asgi_json(send, 200, record.model_dump(mode="json"))
                return
            except EdgeFlagError as exc:
                await _send_asgi_json(send, exc.status_code, exc.to_dict())
                return

        await _send_asgi_json(
            send,
            405,
            {
                "error": {
                    "code": "OWN14_METHOD_NOT_ALLOWED",
                    "message": f"Method '{method}' not allowed for '{raw_path}'",
                    "details": {},
                }
            },
        )

    return app


if DRF_AVAILABLE:

    class ServerSentEventRenderer(BaseRenderer):  # type: ignore[misc]
        """DRF renderer emitting SSE frames and `event: error` on status >= 400."""

        media_type = "text/event-stream"
        format = "sse"
        charset = "utf-8"

        def render(
            self,
            data: Any,
            accepted_media_type: str | None = None,
            renderer_context: dict[str, Any] | None = None,
        ) -> bytes:
            status_code = 200
            if renderer_context and renderer_context.get("response") is not None:
                status_code = int(renderer_context["response"].status_code)

            if status_code >= 400:
                payload = data if isinstance(data, Mapping) else {"detail": data}
                return _format_sse_error_bytes(status_code, payload)

            if isinstance(data, SSEEventEnvelope):
                return data.to_sse_bytes()
            if isinstance(data, bytes):
                return data
            if isinstance(data, str):
                return data.encode("utf-8")

            envelope = SSEEventEnvelope(
                event="message",
                id="0",
                event_type=DOMAIN_EVENT_TYPE,
                data=dict(data) if isinstance(data, Mapping) else {"value": data},
            )
            return envelope.to_sse_bytes()

    class EdgeEvaluatedFeatureFlagsViewSet(ViewSet):  # type: ignore[misc]
        """DRF ViewSet for R07-F06 Edge-Evaluated Feature Flags."""

        renderer_classes = [JSONRenderer, ServerSentEventRenderer]
        authentication_classes: list[Any] = []
        permission_classes: list[Any] = []

        service: EdgeEvaluatedFeatureFlagsService | None = None
        rbac_policy: LocalRBACPolicy | None = None

        def _get_service(self) -> EdgeEvaluatedFeatureFlagsService:
            if self.service is None:
                self.service = EdgeEvaluatedFeatureFlagsService()
            return self.service

        def _get_rbac_policy(self) -> LocalRBACPolicy:
            if self.rbac_policy is None:
                self.rbac_policy = LocalRBACPolicy()
            return self.rbac_policy

        @_extend_schema(
            summary="Execute R07-F06 Edge-Evaluated Feature Flags query",
            operation_id="r07_f06_execute_query",
            responses={201: dict[str, Any], 200: dict[str, Any]},
        )
        def create(self, request: Request) -> Any:
            policy = self._get_rbac_policy()
            svc = self._get_service()
            auth_header = request.META.get("HTTP_AUTHORIZATION")
            accept_header = str(request.META.get("HTTP_ACCEPT", ""))
            idempotency_key = str(request.META.get("HTTP_IDEMPOTENCY_KEY", ""))

            try:
                principal = policy.authenticate(auth_header)
                policy.authorize(principal, Permission.FLAGS_QUERY)
                query_req = EdgeFlagQueryRequest.model_validate(request.data)
                if not idempotency_key.strip():
                    raise ValidationDomainError("Idempotency-Key header is required")

                if _wants_sse(accept_header, query_req.stream):
                    envelopes = list(
                        svc.stream_query(
                            principal,
                            query_req,
                            idempotency_key=idempotency_key,
                        )
                    )
                    return StreamingHttpResponse(
                        (env.to_sse_bytes() for env in envelopes),
                        status=200,
                        content_type="text/event-stream",
                    )

                result, http_status = svc.execute_query(
                    principal,
                    query_req,
                    idempotency_key=idempotency_key,
                )
                return Response(result.model_dump(mode="json"), status=http_status)
            except ValidationError as exc:
                return Response(_validation_error_payload(exc), status=422)
            except EdgeFlagError as exc:
                return Response(exc.to_dict(), status=exc.status_code)

        @_extend_schema(
            summary="List tenant-scoped R07-F06 query records",
            operation_id="r07_f06_list_records",
            responses={200: dict[str, Any]},
        )
        def list(self, request: Request) -> Response:
            policy = self._get_rbac_policy()
            svc = self._get_service()
            try:
                principal = policy.authenticate(request.META.get("HTTP_AUTHORIZATION"))
                policy.authorize(principal, Permission.FLAGS_READ)
                limit = int(request.query_params.get("limit", 50))
                offset = int(request.query_params.get("offset", 0))
                records = svc.list_records(principal, limit=limit, offset=offset)
                return Response(
                    {"items": [item.model_dump(mode="json") for item in records]},
                    status=200,
                )
            except ValueError as exc:
                err = ValidationDomainError(
                    "Invalid limit or offset query parameter",
                    details={"reason": str(exc)},
                )
                return Response(err.to_dict(), status=err.status_code)
            except EdgeFlagError as exc:
                return Response(exc.to_dict(), status=exc.status_code)

        @_extend_schema(
            summary="Retrieve a tenant-scoped R07-F06 query record",
            operation_id="r07_f06_retrieve_record",
            responses={200: dict[str, Any], 404: dict[str, Any]},
        )
        def retrieve(self, request: Request, pk: str | None = None) -> Response:
            policy = self._get_rbac_policy()
            svc = self._get_service()
            try:
                principal = policy.authenticate(request.META.get("HTTP_AUTHORIZATION"))
                policy.authorize(principal, Permission.FLAGS_READ)
                record = svc.get_record(principal, str(pk or ""))
                return Response(record.model_dump(mode="json"), status=200)
            except EdgeFlagError as exc:
                return Response(exc.to_dict(), status=exc.status_code)

        @_extend_schema(
            summary="Check R07-F06 health, circuit state, and fallback store",
            operation_id="r07_f06_healthz",
            responses={200: dict[str, Any]},
        )
        def healthz(self, request: Request) -> Response:
            _ = request
            svc = self._get_service()
            return Response(svc.healthz().model_dump(mode="json"), status=200)
else:
    ServerSentEventRenderer = None  # type: ignore[assignment,misc]
    EdgeEvaluatedFeatureFlagsViewSet = None  # type: ignore[assignment,misc]
