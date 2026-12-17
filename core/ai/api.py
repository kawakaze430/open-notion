from __future__ import annotations

import json
import threading
from collections.abc import Awaitable, Callable, Iterable, Mapping
from typing import Any

from pydantic import ValidationError

from core.ai.ai_session_replay_frustration_summary_schema import (
    BASE_ROUTE_PATH,
    DOMAIN_EVENT_TYPE,
    CheckVerificationRequest,
    DomainEventEnvelope,
    FrustrationError,
    FrustrationSummaryRequest,
)
from core.ai.ai_session_replay_frustration_summary_service import AISessionReplayFrustrationService
from core.ai.auth import TenantAuthorizationError, extract_bearer_token

ASGIReceive = Callable[[], Awaitable[dict[str, Any]]]
ASGISend = Callable[[dict[str, Any]], Awaitable[None]]
ASGIApp = Callable[[dict[str, Any], ASGIReceive, ASGISend], Awaitable[None]]

_DEFAULT_SERVICE_LOCK = threading.Lock()
_DEFAULT_SERVICE: AISessionReplayFrustrationService | None = None


def get_default_service() -> AISessionReplayFrustrationService:
    global _DEFAULT_SERVICE
    with _DEFAULT_SERVICE_LOCK:
        if _DEFAULT_SERVICE is None:
            _DEFAULT_SERVICE = AISessionReplayFrustrationService()
        return _DEFAULT_SERVICE


def set_default_service(service: AISessionReplayFrustrationService | None) -> None:
    global _DEFAULT_SERVICE
    with _DEFAULT_SERVICE_LOCK:
        _DEFAULT_SERVICE = service


def format_sse_frame(event_name: str, payload: Mapping[str, Any]) -> bytes:
    data_str = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return f"event: {event_name}\ndata: {data_str}\n\n".encode()


def _parse_headers(raw_headers: Iterable[tuple[bytes, bytes]]) -> dict[str, str]:
    headers: dict[str, str] = {}
    for key_bytes, val_bytes in raw_headers:
        headers[key_bytes.decode("latin-1").lower()] = val_bytes.decode("latin-1")
    return headers


async def _read_body(receive: ASGIReceive) -> bytes:
    chunks: list[bytes] = []
    while True:
        message = await receive()
        body = message.get("body", b"")
        if isinstance(body, (bytes, bytearray)):
            chunks.append(bytes(body))
        if not message.get("more_body", False):
            break
    return b"".join(chunks)


async def _send_json(
    send: ASGISend,
    status_code: int,
    payload: Any,
    extra_headers: list[tuple[bytes, bytes]] | None = None,
) -> None:
    body = json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    headers: list[tuple[bytes, bytes]] = [
        (b"content-type", b"application/json; charset=utf-8"),
        (b"content-length", str(len(body)).encode("ascii")),
    ]
    if extra_headers:
        headers.extend(extra_headers)
    await send(
        {
            "type": "http.response.start",
            "status": status_code,
            "headers": headers,
        }
    )
    await send(
        {
            "type": "http.response.body",
            "body": body,
            "more_body": False,
        }
    )


def create_standalone_asgi_app(service: AISessionReplayFrustrationService) -> ASGIApp:
    base_path = BASE_ROUTE_PATH.rstrip("/")

    async def app(scope: dict[str, Any], receive: ASGIReceive, send: ASGISend) -> None:
        if scope.get("type") != "http":
            return

        method = str(scope.get("method", "GET")).upper()
        raw_path = str(scope.get("path", ""))
        normalized_path = raw_path.rstrip("/") or "/"
        headers = _parse_headers(scope.get("headers", []))

        if normalized_path == f"{base_path}/healthz":
            if method != "GET":
                await _send_json(send, 405, {"error": {"code": "METHOD_NOT_ALLOWED"}})
                return
            health = service.healthz()
            await _send_json(send, 200, health.model_dump(mode="json"))
            return

        if not (normalized_path == base_path or normalized_path.startswith(f"{base_path}/")):
            await _send_json(send, 404, {"error": {"code": "OWN14_ROUTE_NOT_FOUND"}})
            return

        try:
            token = extract_bearer_token(headers.get("authorization"))
            principal = service.rbac_policy.authenticate(token)
            tenant_id = headers.get("x-tenant-id", "").strip() or principal.tenant_id

            if normalized_path == base_path:
                if method == "GET":
                    records = service.list_records(principal=principal, tenant_id=tenant_id)
                    await _send_json(
                        send,
                        200,
                        [record.model_dump(mode="json") for record in records],
                    )
                    return

                if method == "POST":
                    raw_body = await _read_body(receive)
                    try:
                        parsed_json = json.loads(raw_body.decode("utf-8") or "{}")
                    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                        await _send_json(
                            send,
                            422,
                            {
                                "error": {
                                    "code": "OWN14_INVALID_JSON",
                                    "message": f"Invalid JSON payload: {exc}",
                                }
                            },
                        )
                        return

                    req_model = FrustrationSummaryRequest.model_validate(parsed_json)
                    idem_key = headers.get("idempotency-key", "")
                    accept_header = headers.get("accept", "").lower()
                    wants_sse = "text/event-stream" in accept_header or req_model.stream

                    if wants_sse:
                        frames: list[bytes] = []
                        async for envelope in service.astream_summary(
                            principal=principal,
                            tenant_id=tenant_id,
                            idempotency_key=idem_key,
                            request=req_model,
                        ):
                            frames.append(
                                format_sse_frame(
                                    DOMAIN_EVENT_TYPE,
                                    envelope.model_dump(mode="json"),
                                )
                            )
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
                        for idx, frame in enumerate(frames):
                            await send(
                                {
                                    "type": "http.response.body",
                                    "body": frame,
                                    "more_body": idx < len(frames) - 1,
                                }
                            )
                        return

                    record, status_code = service.execute_summary(
                        principal=principal,
                        tenant_id=tenant_id,
                        idempotency_key=idem_key,
                        request=req_model,
                    )
                    await _send_json(send, status_code, record.model_dump(mode="json"))
                    return

                await _send_json(send, 405, {"error": {"code": "METHOD_NOT_ALLOWED"}})
                return

            subpath = normalized_path[len(base_path) + 1 :]
            if subpath == "check":
                if method != "POST":
                    await _send_json(send, 405, {"error": {"code": "METHOD_NOT_ALLOWED"}})
                    return
                raw_body = await _read_body(receive)
                try:
                    parsed_json = json.loads(raw_body.decode("utf-8") or "{}")
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    await _send_json(
                        send,
                        422,
                        {
                            "error": {
                                "code": "OWN14_INVALID_JSON",
                                "message": f"Invalid JSON payload: {exc}",
                            }
                        },
                    )
                    return
                check_req = CheckVerificationRequest.model_validate(parsed_json)
                check_resp = service.check_cached(
                    principal=principal,
                    tenant_id=tenant_id,
                    record_id=check_req.record_id,
                )
                await _send_json(send, 200, check_resp.model_dump(mode="json"))
                return

            if "/" not in subpath:
                if method != "GET":
                    await _send_json(send, 405, {"error": {"code": "METHOD_NOT_ALLOWED"}})
                    return
                record = service.get_record(
                    principal=principal,
                    tenant_id=tenant_id,
                    record_id=subpath,
                )
                await _send_json(send, 200, record.model_dump(mode="json"))
                return

            await _send_json(send, 404, {"error": {"code": "OWN14_ROUTE_NOT_FOUND"}})
        except TenantAuthorizationError as exc:
            await _send_json(send, exc.status_code, exc.to_dict())
        except FrustrationError as exc:
            await _send_json(send, exc.status_code, exc.to_dict())
        except ValidationError as exc:
            await _send_json(
                send,
                422,
                {
                    "error": {
                        "code": "OWN14_VALIDATION_ERROR",
                        "message": "Request schema validation failed.",
                        "details": exc.errors(),
                    }
                },
            )

    return app


try:
    from django.core.exceptions import ImproperlyConfigured as _ImpCfg
except ImportError:
    _DRF_IMPORT_ERRORS: tuple[type[Exception], ...] = (ImportError,)
else:
    _DRF_IMPORT_ERRORS = (ImportError, _ImpCfg)

try:
    from rest_framework import (
        renderers as _drf_renderers,
        status as _drf_status,
        viewsets as _drf_viewsets,
    )
    from rest_framework.decorators import action as _drf_action
    from rest_framework.request import Request as _DRFRequest
    from rest_framework.response import Response as _DRFResponse
except _DRF_IMPORT_ERRORS:
    DRF_AVAILABLE = False
else:
    DRF_AVAILABLE = True

try:
    from drf_spectacular.utils import extend_schema as _extend_schema
except _DRF_IMPORT_ERRORS:
    SPECTACULAR_AVAILABLE = False

    def _extend_schema(*_args: Any, **_kwargs: Any) -> Callable[[Any], Any]:
        def _decorator(func: Any) -> Any:
            return func

        return _decorator
else:
    SPECTACULAR_AVAILABLE = True


if DRF_AVAILABLE:

    class ServerSentEventRenderer(_drf_renderers.BaseRenderer):
        media_type = "text/event-stream"
        format = "sse"
        charset = "utf-8"

        def render(
            self,
            data: Any,
            accepted_media_type: str | None = None,
            renderer_context: Mapping[str, Any] | None = None,
        ) -> bytes:
            response = renderer_context.get("response") if renderer_context else None
            status_code = getattr(response, "status_code", 200)
            if isinstance(status_code, int) and status_code >= 400:
                payload = data if isinstance(data, Mapping) else {"detail": data}
                return format_sse_frame("error", payload)

            if isinstance(data, list):
                frames: list[bytes] = []
                for item in data:
                    if isinstance(item, DomainEventEnvelope):
                        frames.append(
                            format_sse_frame(
                                DOMAIN_EVENT_TYPE,
                                item.model_dump(mode="json"),
                            )
                        )
                    elif isinstance(item, Mapping):
                        frames.append(format_sse_frame(DOMAIN_EVENT_TYPE, item))
                return b"".join(frames)

            if isinstance(data, DomainEventEnvelope):
                return format_sse_frame(DOMAIN_EVENT_TYPE, data.model_dump(mode="json"))

            if isinstance(data, Mapping):
                return format_sse_frame(DOMAIN_EVENT_TYPE, data)

            return format_sse_frame(DOMAIN_EVENT_TYPE, {"data": data})

    class AISessionReplayFrustrationViewSet(_drf_viewsets.ViewSet):
        renderer_classes = [
            _drf_renderers.JSONRenderer,
            ServerSentEventRenderer,
        ]
        service: AISessionReplayFrustrationService | None = None

        def _get_service(self) -> AISessionReplayFrustrationService:
            return self.service if self.service is not None else get_default_service()

        def _authenticate_request(self, request: _DRFRequest) -> tuple[Any, str]:
            svc = self._get_service()
            auth_header = request.META.get("HTTP_AUTHORIZATION")
            token = extract_bearer_token(str(auth_header) if auth_header is not None else None)
            principal = svc.rbac_policy.authenticate(token)
            raw_tenant = request.META.get("HTTP_X_TENANT_ID", "")
            tenant_id = str(raw_tenant).strip() or principal.tenant_id
            return principal, tenant_id

        @_extend_schema(
            operation_id="listFrustrationSummaries",
            summary="List frustration summary records for the authenticated tenant",
            responses={200: dict[str, Any]},
        )
        def list(self, request: _DRFRequest) -> _DRFResponse:
            svc = self._get_service()
            try:
                principal, tenant_id = self._authenticate_request(request)
                records = svc.list_records(principal=principal, tenant_id=tenant_id)
                return _DRFResponse(
                    [r.model_dump(mode="json") for r in records],
                    status=_drf_status.HTTP_200_OK,
                )
            except TenantAuthorizationError as exc:
                return _DRFResponse(exc.to_dict(), status=exc.status_code)
            except FrustrationError as exc:
                return _DRFResponse(exc.to_dict(), status=exc.status_code)

        @_extend_schema(
            operation_id="createFrustrationSummary",
            summary="Evaluate session replay frustration DAG and persist signed summary",
            responses={201: dict[str, Any], 200: dict[str, Any]},
        )
        def create(self, request: _DRFRequest) -> _DRFResponse:
            svc = self._get_service()
            try:
                principal, tenant_id = self._authenticate_request(request)
                req_model = FrustrationSummaryRequest.model_validate(request.data)
                idem_key = str(request.META.get("HTTP_IDEMPOTENCY_KEY", ""))
                accept_header = str(request.META.get("HTTP_ACCEPT", "")).lower()
                wants_sse = "text/event-stream" in accept_header or req_model.stream

                if wants_sse:
                    envelopes = list(
                        svc.stream_summary(
                            principal=principal,
                            tenant_id=tenant_id,
                            idempotency_key=idem_key,
                            request=req_model,
                        )
                    )
                    return _DRFResponse(
                        envelopes,
                        status=_drf_status.HTTP_200_OK,
                        content_type="text/event-stream",
                    )

                record, status_code = svc.execute_summary(
                    principal=principal,
                    tenant_id=tenant_id,
                    idempotency_key=idem_key,
                    request=req_model,
                )
                return _DRFResponse(record.model_dump(mode="json"), status=status_code)
            except TenantAuthorizationError as exc:
                return _DRFResponse(exc.to_dict(), status=exc.status_code)
            except FrustrationError as exc:
                return _DRFResponse(exc.to_dict(), status=exc.status_code)
            except ValidationError as exc:
                return _DRFResponse(
                    {
                        "error": {
                            "code": "OWN14_VALIDATION_ERROR",
                            "message": "Request schema validation failed.",
                            "details": exc.errors(),
                        }
                    },
                    status=422,
                )

        @_extend_schema(
            operation_id="retrieveFrustrationSummary",
            summary="Retrieve a single frustration summary record",
            responses={200: dict[str, Any]},
        )
        def retrieve(self, request: _DRFRequest, pk: str = "") -> _DRFResponse:
            svc = self._get_service()
            try:
                principal, tenant_id = self._authenticate_request(request)
                record = svc.get_record(
                    principal=principal,
                    tenant_id=tenant_id,
                    record_id=pk,
                )
                return _DRFResponse(
                    record.model_dump(mode="json"),
                    status=_drf_status.HTTP_200_OK,
                )
            except TenantAuthorizationError as exc:
                return _DRFResponse(exc.to_dict(), status=exc.status_code)
            except FrustrationError as exc:
                return _DRFResponse(exc.to_dict(), status=exc.status_code)

        @_extend_schema(
            operation_id="checkFrustrationSummaryIntegrity",
            summary="Low-latency cached cryptographic & audit chain verification",
            responses={200: dict[str, Any]},
        )
        @_drf_action(detail=False, methods=["post"], url_path="check")
        def check(self, request: _DRFRequest) -> _DRFResponse:
            svc = self._get_service()
            try:
                principal, tenant_id = self._authenticate_request(request)
                check_req = CheckVerificationRequest.model_validate(request.data)
                resp = svc.check_cached(
                    principal=principal,
                    tenant_id=tenant_id,
                    record_id=check_req.record_id,
                )
                return _DRFResponse(
                    resp.model_dump(mode="json"),
                    status=_drf_status.HTTP_200_OK,
                )
            except TenantAuthorizationError as exc:
                return _DRFResponse(exc.to_dict(), status=exc.status_code)
            except FrustrationError as exc:
                return _DRFResponse(exc.to_dict(), status=exc.status_code)
            except ValidationError as exc:
                return _DRFResponse(
                    {
                        "error": {
                            "code": "OWN14_VALIDATION_ERROR",
                            "message": "Check request validation failed.",
                            "details": exc.errors(),
                        }
                    },
                    status=422,
                )

        @_extend_schema(
            operation_id="frustrationSummaryHealthz",
            summary="Health and circuit breaker status",
            responses={200: dict[str, Any]},
        )
        @_drf_action(detail=False, methods=["get"], url_path="healthz")
        def healthz(self, _request: _DRFRequest) -> _DRFResponse:
            svc = self._get_service()
            return _DRFResponse(
                svc.healthz().model_dump(mode="json"),
                status=_drf_status.HTTP_200_OK,
            )
