from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import parse_qs

from pydantic import ValidationError

from core.zero_pii.auth import LocalRBACPolicy, Permission, TenantAuthorizationError, extract_bearer_token
from core.zero_pii.zero_pii_edge_ingress_scrubbing_schema import (
    BASE_ROUTE_PATH,
    DOMAIN_EVENT_TYPE,
    ScrubIngressRequest,
    ValidationFailedError,
    ZeroPiiError,
    canonical_json_bytes,
)
from core.zero_pii.zero_pii_edge_ingress_scrubbing_service import ZeroPiiEdgeScrubbingService

ASGIApp = Callable[
    [
        dict[str, Any],
        Callable[[], Awaitable[dict[str, Any]]],
        Callable[[dict[str, Any]], Awaitable[None]],
    ],
    Awaitable[None],
]

try:
    from django.core.exceptions import ImproperlyConfigured as _ImpCfg
except ImportError:
    _DRF_IMPORT_ERRORS: tuple[type[Exception], ...] = (ImportError,)
else:
    _DRF_IMPORT_ERRORS = (ImportError, _ImpCfg)

try:
    from django.http import StreamingHttpResponse

    from rest_framework import renderers, status, viewsets
    from rest_framework.request import Request as DRFRequest
    from rest_framework.response import Response as DRFResponse

    DRF_AVAILABLE = True
except _DRF_IMPORT_ERRORS:
    DRF_AVAILABLE = False

try:
    from drf_spectacular.utils import extend_schema as _spectacular_extend_schema

    SPECTACULAR_AVAILABLE = True
except _DRF_IMPORT_ERRORS:
    SPECTACULAR_AVAILABLE = False

    def _spectacular_extend_schema(*args: Any, **kwargs: Any) -> Callable[[Any], Any]:
        del args, kwargs

        def _decorator(func: Any) -> Any:
            return func

        return _decorator


def _decode_headers(raw_headers: list[tuple[bytes, bytes]]) -> dict[str, str]:
    decoded: dict[str, str] = {}
    for key_bytes, val_bytes in raw_headers:
        decoded[key_bytes.decode("latin-1").lower()] = val_bytes.decode("latin-1")
    return decoded


async def _read_body(receive: Callable[[], Awaitable[dict[str, Any]]]) -> bytes:
    chunks: list[bytes] = []
    while True:
        message = await receive()
        body = message.get("body", b"")
        if body:
            chunks.append(bytes(body))
        if not message.get("more_body", False):
            break
    return b"".join(chunks)


async def _send_json(
    send: Callable[[dict[str, Any]], Awaitable[None]],
    status_code: int,
    payload: Any,
) -> None:
    body = canonical_json_bytes(payload)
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
    await send(
        {
            "type": "http.response.body",
            "body": body,
            "more_body": False,
        }
    )


def _authenticate_and_authorize(
    rbac_policy: LocalRBACPolicy,
    authorization_header: str | None,
    requested_tenant_id: str | None,
    permission: Permission,
) -> str:
    token = extract_bearer_token(authorization_header)
    principal = rbac_policy.authenticate(token)
    rbac_policy.authorize(principal, permission, tenant_id=requested_tenant_id)
    return principal.tenant_id


def create_standalone_asgi_app(
    *,
    service: ZeroPiiEdgeScrubbingService | None = None,
    rbac_policy: LocalRBACPolicy | None = None,
) -> ASGIApp:
    """Create a standalone ASGI 3.0 app serving BASE_ROUTE_PATH with SSE & RBAC."""
    active_service = service or ZeroPiiEdgeScrubbingService()
    active_rbac = rbac_policy or LocalRBACPolicy()
    base_prefix = BASE_ROUTE_PATH.rstrip("/")

    async def app(
        scope: dict[str, Any],
        receive: Callable[[], Awaitable[dict[str, Any]]],
        send: Callable[[dict[str, Any]], Awaitable[None]],
    ) -> None:
        if scope.get("type") != "http":
            return

        method = str(scope.get("method", "GET")).upper()
        raw_path = str(scope.get("path", "/"))
        path = raw_path.rstrip("/") if raw_path != "/" else "/"
        headers = _decode_headers(list(scope.get("headers", [])))
        query_string = bytes(scope.get("query_string", b"")).decode("latin-1")
        query_params = parse_qs(query_string)

        if path != base_prefix and not path.startswith(f"{base_prefix}/"):
            await _send_json(
                send,
                404,
                {
                    "error_code": "OWN14_ROUTE_NOT_FOUND",
                    "message": f"Route '{raw_path}' not found.",
                    "status_code": 404,
                    "details": {},
                },
            )
            return

        subpath = path[len(base_prefix) :].lstrip("/")

        try:
            if subpath == "healthz":
                if method != "GET":
                    await _send_json(
                        send,
                        405,
                        {
                            "error_code": "OWN14_METHOD_NOT_ALLOWED",
                            "message": "Method not allowed.",
                            "status_code": 405,
                            "details": {},
                        },
                    )
                    return
                health = active_service.healthz()
                await _send_json(send, 200, health.model_dump(mode="json"))
                return

            auth_header = headers.get("authorization")
            header_tenant_id = headers.get("x-tenant-id")

            if subpath == "":
                if method == "POST":
                    tenant_id = _authenticate_and_authorize(
                        active_rbac,
                        auth_header,
                        header_tenant_id,
                        Permission.INGRESS_WRITE,
                    )
                    idempotency_key = headers.get("idempotency-key", "").strip()
                    if not idempotency_key:
                        raise ValidationFailedError(
                            "Missing required Idempotency-Key header.",
                            details={"header": "Idempotency-Key"},
                        )

                    raw_body = await _read_body(receive)
                    try:
                        parsed_body = json.loads(raw_body.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                        raise ValidationFailedError(
                            f"Invalid JSON request body: {exc}",
                        ) from exc

                    try:
                        ingress_req = ScrubIngressRequest.model_validate(parsed_body)
                    except ValidationError as exc:
                        raise ValidationFailedError(
                            "Request payload failed schema validation.",
                            details={"errors": exc.errors()},
                        ) from exc

                    accept_header = headers.get("accept", "")
                    wants_sse = "text/event-stream" in accept_header.lower() or ingress_req.stream
                    if wants_sse and active_service.feature_flags.is_enabled(
                        "zero_pii.enable_sse_streaming",
                        tenant_id=tenant_id,
                    ):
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
                        async for frame in active_service.astream_scrub(
                            tenant_id=tenant_id,
                            idempotency_key=idempotency_key,
                            request=ingress_req,
                        ):
                            await send(
                                {
                                    "type": "http.response.body",
                                    "body": frame.encode("utf-8"),
                                    "more_body": True,
                                }
                            )
                        await send(
                            {
                                "type": "http.response.body",
                                "body": b"",
                                "more_body": False,
                            }
                        )
                        return

                    record, http_status = active_service.execute_scrub_and_dispatch(
                        tenant_id=tenant_id,
                        idempotency_key=idempotency_key,
                        request=ingress_req,
                    )
                    await _send_json(send, http_status, record.model_dump(mode="json"))
                    return

                if method == "GET":
                    tenant_id = _authenticate_and_authorize(
                        active_rbac,
                        auth_header,
                        header_tenant_id,
                        Permission.INGRESS_READ,
                    )
                    limit = int(query_params.get("limit", ["50"])[0])
                    offset = int(query_params.get("offset", ["0"])[0])
                    records = active_service.list_records(
                        tenant_id,
                        limit=limit,
                        offset=offset,
                    )
                    await _send_json(
                        send,
                        200,
                        {"items": [rec.model_dump(mode="json") for rec in records]},
                    )
                    return

                await _send_json(
                    send,
                    405,
                    {
                        "error_code": "OWN14_METHOD_NOT_ALLOWED",
                        "message": "Method not allowed.",
                        "status_code": 405,
                        "details": {},
                    },
                )
                return

            parts = subpath.split("/")
            if len(parts) == 1 and method == "GET":
                tenant_id = _authenticate_and_authorize(
                    active_rbac,
                    auth_header,
                    header_tenant_id,
                    Permission.INGRESS_READ,
                )
                record = active_service.get_record(tenant_id, parts[0])
                await _send_json(send, 200, record.model_dump(mode="json"))
                return

            if len(parts) == 2 and parts[1] == "verify" and method == "GET":
                tenant_id = _authenticate_and_authorize(
                    active_rbac,
                    auth_header,
                    header_tenant_id,
                    Permission.INGRESS_READ,
                )
                verification = active_service.verify_record_integrity(tenant_id, parts[0])
                await _send_json(send, 200, verification.model_dump(mode="json"))
                return

            await _send_json(
                send,
                404,
                {
                    "error_code": "OWN14_ROUTE_NOT_FOUND",
                    "message": f"Route '{raw_path}' not found.",
                    "status_code": 404,
                    "details": {},
                },
            )
        except (TenantAuthorizationError, ZeroPiiError) as exc:
            await _send_json(send, exc.status_code, exc.to_dict())

    return app


if DRF_AVAILABLE:

    class ServerSentEventRenderer(renderers.BaseRenderer):  # type: ignore[misc]
        """DRF renderer for text/event-stream emitting 'event: error' on status >= 400."""

        media_type = "text/event-stream"
        format = "sse"
        charset = "utf-8"

        def render(
            self,
            data: Any,
            accepted_media_type: str | None = None,
            renderer_context: dict[str, Any] | None = None,
        ) -> bytes:
            del accepted_media_type
            response = renderer_context.get("response") if renderer_context else None
            status_code = getattr(response, "status_code", 200)
            if status_code >= 400:
                encoded_err = canonical_json_bytes(data).decode("utf-8")
                return f"event: error\ndata: {encoded_err}\n\n".encode()
            if isinstance(data, bytes):
                return data
            if isinstance(data, str):
                return data.encode("utf-8")
            encoded_data = canonical_json_bytes(data).decode("utf-8")
            return f"event: {DOMAIN_EVENT_TYPE}\ndata: {encoded_data}\n\n".encode()

    class ZeroPiiEdgeScrubbingViewSet(viewsets.ViewSet):  # type: ignore[misc]
        """DRF ViewSet for Zero-PII Edge Ingress Scrubbing (SES-5)."""

        renderer_classes = [renderers.JSONRenderer, ServerSentEventRenderer]
        service: ZeroPiiEdgeScrubbingService = ZeroPiiEdgeScrubbingService()
        rbac_policy: LocalRBACPolicy = LocalRBACPolicy()

        def _auth(self, request: DRFRequest, permission: Permission) -> str:
            auth_header = request.META.get("HTTP_AUTHORIZATION")
            header_tenant_id = request.META.get("HTTP_X_TENANT_ID")
            return _authenticate_and_authorize(
                self.rbac_policy,
                auth_header,
                header_tenant_id,
                permission,
            )

        @_spectacular_extend_schema(
            summary="Scrub PII and dispatch CloudEvent",
            tags=["R07-F07 Zero-PII Edge Ingress Scrubbing"],
            responses={200: dict[str, Any], 201: dict[str, Any], 409: dict[str, Any], 422: dict[str, Any]},
        )
        def create(self, request: DRFRequest) -> Any:
            try:
                tenant_id = self._auth(request, Permission.INGRESS_WRITE)
                idempotency_key = str(request.META.get("HTTP_IDEMPOTENCY_KEY", "")).strip()
                if not idempotency_key:
                    raise ValidationFailedError(
                        "Missing required Idempotency-Key header.",
                        details={"header": "Idempotency-Key"},
                    )
                try:
                    ingress_req = ScrubIngressRequest.model_validate(request.data)
                except ValidationError as exc:
                    raise ValidationFailedError(
                        "Request payload failed schema validation.",
                        details={"errors": exc.errors()},
                    ) from exc

                accept_header = str(request.META.get("HTTP_ACCEPT", ""))
                if (
                    "text/event-stream" in accept_header.lower() or ingress_req.stream
                ) and self.service.feature_flags.is_enabled(
                    "zero_pii.enable_sse_streaming",
                    tenant_id=tenant_id,
                ):
                    return StreamingHttpResponse(
                        self.service.stream_scrub(
                            tenant_id=tenant_id,
                            idempotency_key=idempotency_key,
                            request=ingress_req,
                        ),
                        content_type="text/event-stream; charset=utf-8",
                        status=status.HTTP_200_OK,
                    )

                record, http_status = self.service.execute_scrub_and_dispatch(
                    tenant_id=tenant_id,
                    idempotency_key=idempotency_key,
                    request=ingress_req,
                )
                return DRFResponse(record.model_dump(mode="json"), status=http_status)
            except ZeroPiiError as exc:
                return DRFResponse(exc.to_dict(), status=exc.status_code)

        @_spectacular_extend_schema(
            summary="List scrubbed ingress records for tenant",
            tags=["R07-F07 Zero-PII Edge Ingress Scrubbing"],
            responses={200: dict[str, Any]},
        )
        def list(self, request: DRFRequest) -> DRFResponse:
            try:
                tenant_id = self._auth(request, Permission.INGRESS_READ)
                limit = int(request.query_params.get("limit", 50))
                offset = int(request.query_params.get("offset", 0))
                records = self.service.list_records(tenant_id, limit=limit, offset=offset)
                return DRFResponse(
                    {"items": [rec.model_dump(mode="json") for rec in records]},
                    status=status.HTTP_200_OK,
                )
            except ZeroPiiError as exc:
                return DRFResponse(exc.to_dict(), status=exc.status_code)

        @_spectacular_extend_schema(
            summary="Retrieve a single scrubbed ingress record",
            tags=["R07-F07 Zero-PII Edge Ingress Scrubbing"],
            responses={200: dict[str, Any], 404: dict[str, Any]},
        )
        def retrieve(self, request: DRFRequest, pk: str = "") -> DRFResponse:
            try:
                tenant_id = self._auth(request, Permission.INGRESS_READ)
                record = self.service.get_record(tenant_id, pk)
                return DRFResponse(record.model_dump(mode="json"), status=status.HTTP_200_OK)
            except ZeroPiiError as exc:
                return DRFResponse(exc.to_dict(), status=exc.status_code)

        @_spectacular_extend_schema(
            summary="Health check for Zero-PII Edge Ingress Scrubbing",
            tags=["R07-F07 Zero-PII Edge Ingress Scrubbing"],
            responses={200: dict[str, Any]},
        )
        def healthz(self, request: DRFRequest) -> DRFResponse:
            del request
            return DRFResponse(
                self.service.healthz().model_dump(mode="json"),
                status=status.HTTP_200_OK,
            )
