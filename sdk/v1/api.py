"""DRF ViewSet, ServerSentEventRenderer, and standalone ASGI app for R07-F16."""

from __future__ import annotations

import os
import json
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import parse_qs

from pydantic import ValidationError

from .auth import AuthError, HMACTokenSigner, Principal
from .contracts import CONTRACT_VERSION, ENDPOINT_PATH, FEATURE_ID
from .frozen_v1_0_openapi_grpc_typed_client_sdks_schema import (
    DomainError,
    GatewayValidationRequest,
    MintAPIKeyGrantRequest,
    RevokeAPIKeyGrantRequest,
    RotateAPIKeyGrantRequest,
)
from .frozen_v1_0_openapi_grpc_typed_client_sdks_service import FrozenSDKService

try:
    from django.core.exceptions import ImproperlyConfigured

    _DRF_IMPORT_ERRORS: tuple[type[BaseException], ...] = (ImportError, ImproperlyConfigured)
except ImportError:
    _DRF_IMPORT_ERRORS = (ImportError,)

try:
    from django.conf import settings as _django_settings
    from django.core.exceptions import ImproperlyConfigured as _ImproperlyConfigured

    if not _django_settings.configured:
        raise _ImproperlyConfigured("Django settings are not configured")
    from django.http import StreamingHttpResponse

    from rest_framework.decorators import action
    from rest_framework.renderers import BaseRenderer, JSONRenderer
    from rest_framework.response import Response
    from rest_framework.viewsets import ViewSet

    DRF_AVAILABLE = True
except _DRF_IMPORT_ERRORS:
    DRF_AVAILABLE = False
    StreamingHttpResponse = None  # type: ignore[assignment, misc]

    class BaseRenderer:  # type: ignore[no-redef]
        """Fallback renderer base when Django/DRF is unavailable."""

        media_type: str = "application/octet-stream"
        format: str = ""
        charset: str | None = "utf-8"

        def render(
            self,
            data: Any,
            accepted_media_type: str | None = None,
            renderer_context: dict[str, Any] | None = None,
        ) -> bytes:
            return b""

    class JSONRenderer(BaseRenderer):  # type: ignore[no-redef]
        """Fallback JSON renderer when Django/DRF is unavailable."""

        media_type = "application/json"
        format = "json"

        def render(
            self,
            data: Any,
            accepted_media_type: str | None = None,
            renderer_context: dict[str, Any] | None = None,
        ) -> bytes:
            return json.dumps(data, default=str).encode("utf-8")

    class ViewSet:  # type: ignore[no-redef]
        """Fallback ViewSet base when Django/DRF is unavailable."""

        def __init__(self, **kwargs: Any) -> None:
            for key, value in kwargs.items():
                setattr(self, key, value)

    class Response:  # type: ignore[no-redef]
        """Fallback DRF-compatible Response object."""

        def __init__(
            self,
            data: Any = None,
            status: int = 200,
            headers: dict[str, str] | None = None,
        ) -> None:
            self.data = data
            self.status_code = status
            self.headers = headers or {}

    def action(  # type: ignore[no-redef]
        methods: list[str] | None = None,
        detail: bool = False,
        url_path: str | None = None,
        url_name: str | None = None,
        **kwargs: Any,
    ) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        """Fallback no-op @action decorator when DRF is unavailable."""

        def _decorator(func: Callable[..., Any]) -> Callable[..., Any]:
            return func

        return _decorator


try:
    from django.conf import settings as _django_settings
    from django.core.exceptions import ImproperlyConfigured as _ImproperlyConfigured

    if not _django_settings.configured:
        raise _ImproperlyConfigured("Django settings are not configured")
    from drf_spectacular.utils import OpenApiParameter, OpenApiResponse, extend_schema

    SPECTACULAR_AVAILABLE = True
except _DRF_IMPORT_ERRORS:
    SPECTACULAR_AVAILABLE = False

    def extend_schema(  # type: ignore[no-redef]
        *args: Any,
        **kwargs: Any,
    ) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        """Fallback no-op @extend_schema decorator when drf-spectacular is unavailable."""

        def _decorator(func: Callable[..., Any]) -> Callable[..., Any]:
            return func

        return _decorator

    class OpenApiParameter:  # type: ignore[no-redef]
        """Fallback OpenApiParameter placeholder."""

        def __init__(self, *args: Any, **kwargs: Any) -> None:
            self.args = args
            self.kwargs = kwargs

    class OpenApiResponse:  # type: ignore[no-redef]
        """Fallback OpenApiResponse placeholder."""

        def __init__(self, *args: Any, **kwargs: Any) -> None:
            self.args = args
            self.kwargs = kwargs


DEFAULT_SIGNING_SECRET = os.environ.get(
    "OPEN_NOTION_R07_F16_HMAC_SECRET",
    "r07-f16-default-local-dev-hmac-secret-key",
)


def map_exception_to_http(exc: Exception) -> tuple[int, dict[str, Any]]:
    """Map domain, auth, and validation exceptions to HTTP status code and error body."""
    if isinstance(exc, AuthError):
        return exc.status_code, {
            "error": {
                "code": exc.code,
                "message": exc.message,
                "feature_id": FEATURE_ID,
            }
        }
    if isinstance(exc, DomainError):
        return exc.status_code, {
            "error": {
                "code": exc.code,
                "message": exc.message,
                "details": exc.details,
                "feature_id": FEATURE_ID,
            }
        }
    if isinstance(exc, ValidationError):
        return 400, {
            "error": {
                "code": "VALIDATION_ERROR",
                "message": "Request payload failed schema validation",
                "details": exc.errors(),
                "feature_id": FEATURE_ID,
            }
        }
    return 500, {
        "error": {
            "code": "INTERNAL_ERROR",
            "message": str(exc) or "Internal server error",
            "feature_id": FEATURE_ID,
        }
    }


class ServerSentEventRenderer(BaseRenderer):
    """DRF and standalone renderer for text/event-stream CloudEvents responses."""

    media_type = "text/event-stream"
    format = "sse"
    charset = "utf-8"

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
            return data.encode("utf-8")
        if isinstance(data, list):
            return "".join(str(item) for item in data).encode("utf-8")
        return f"data: {json.dumps(data, default=str)}\n\n".encode()


def _extract_header(request: Any, name: str) -> str | None:
    headers = getattr(request, "headers", None)
    if headers is not None and hasattr(headers, "get"):
        value = headers.get(name) or headers.get(name.lower())
        if isinstance(value, str):
            return value
    meta = getattr(request, "META", None)
    if isinstance(meta, dict):
        meta_key = f"HTTP_{name.upper().replace('-', '_')}"
        raw = meta.get(meta_key)
        if isinstance(raw, str):
            return raw
    return None


def _extract_query_param(request: Any, name: str) -> str | None:
    params = getattr(request, "query_params", None) or getattr(request, "GET", None)
    if params is not None and hasattr(params, "get"):
        value = params.get(name)
        if isinstance(value, str):
            return value
    return None


class FrozenSDKViewSet(ViewSet):
    """DRF ViewSet exposing R07-F16 frozen v1.0 schemas, SDK grants, audit verification, and SSE."""

    renderer_classes = [JSONRenderer, ServerSentEventRenderer]
    authentication_classes: list[Any] = []
    permission_classes: list[Any] = []
    lookup_field = "record_id"

    def __init__(
        self,
        *,
        service: FrozenSDKService | None = None,
        signer: HMACTokenSigner | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self.service = service or FrozenSDKService()
        self.signer = signer or HMACTokenSigner(DEFAULT_SIGNING_SECRET)

    def _authenticate(self, request: Any) -> Principal:
        auth_header = _extract_header(request, "Authorization")
        return self.signer.authenticate_authorization_header(auth_header)

    def _default_headers(self) -> dict[str, str]:
        return {
            "X-Feature-ID": FEATURE_ID,
            "X-Contract-Version": CONTRACT_VERSION,
        }

    @extend_schema(
        operation_id="r07_f16_list_grants",
        summary="List tenant API key grants, frozen schemas, metrics, or SSE stream",
        parameters=[
            OpenApiParameter(name="stream", description="Set to 'sse' for CloudEvents SSE stream", required=False),
            OpenApiParameter(name="view", description="Optional view: 'schemas' or 'metrics'", required=False),
        ],
        responses={200: OpenApiResponse(description="Tenant grants, schemas, metrics, or SSE stream")},
    )
    def list(self, request: Any) -> Any:
        try:
            principal = self._authenticate(request)
            stream_mode = _extract_query_param(request, "stream")
            view_mode = _extract_query_param(request, "view")
            if stream_mode == "sse":
                frames = list(self.service.stream_cloudevents_sse(principal))
                if DRF_AVAILABLE and StreamingHttpResponse is not None:
                    resp = StreamingHttpResponse(iter(frames), content_type="text/event-stream")
                    resp["X-Feature-ID"] = FEATURE_ID
                    resp["X-Contract-Version"] = CONTRACT_VERSION
                    return resp
                return Response(
                    "".join(frames),
                    status=200,
                    headers={**self._default_headers(), "Content-Type": "text/event-stream"},
                )
            if view_mode == "schemas":
                schemas = self.service.get_frozen_schemas(principal)
                return Response(
                    {k: v.model_dump(mode="json") for k, v in schemas.items()},
                    status=200,
                    headers=self._default_headers(),
                )
            if view_mode == "metrics":
                return Response(
                    self.service.metrics_snapshot(principal),
                    status=200,
                    headers=self._default_headers(),
                )
            grants = self.service.list_grants(principal)
            return Response(
                {
                    "feature_id": FEATURE_ID,
                    "count": len(grants),
                    "items": [g.model_dump(mode="json") for g in grants],
                },
                status=200,
                headers=self._default_headers(),
            )
        except Exception as exc:  # noqa: BLE001
            code, payload = map_exception_to_http(exc)
            return Response(payload, status=code, headers=self._default_headers())

    @extend_schema(
        operation_id="r07_f16_mint_grant",
        summary="Mint a scoped API key grant with frozen v1.0 typed SDK lockfile manifest",
        parameters=[
            OpenApiParameter(name="Idempotency-Key", description="Optional idempotency key", required=False),
        ],
        responses={
            201: OpenApiResponse(description="Minted grant and SDK manifest"),
            409: OpenApiResponse(description="Idempotency key payload conflict"),
        },
    )
    def create(self, request: Any) -> Any:
        try:
            principal = self._authenticate(request)
            idem_key = _extract_header(request, "Idempotency-Key")
            payload = getattr(request, "data", {}) or {}
            req_model = MintAPIKeyGrantRequest.model_validate(payload)
            result = self.service.mint_grant(principal, req_model, idempotency_key=idem_key)
            http_status = 200 if result.idempotent_replay else 201
            return Response(result.model_dump(mode="json"), status=http_status, headers=self._default_headers())
        except Exception as exc:  # noqa: BLE001
            code, payload = map_exception_to_http(exc)
            return Response(payload, status=code, headers=self._default_headers())

    @extend_schema(
        operation_id="r07_f16_retrieve_grant",
        summary="Retrieve a tenant-scoped API key grant",
        responses={
            200: OpenApiResponse(description="API key grant record"),
            403: OpenApiResponse(description="Cross-tenant access denied"),
            404: OpenApiResponse(description="Grant not found"),
        },
    )
    def retrieve(self, request: Any, record_id: str | None = None, pk: str | None = None) -> Any:
        try:
            principal = self._authenticate(request)
            target_id = record_id or pk or ""
            grant = self.service.get_grant(principal, target_id)
            return Response(grant.model_dump(mode="json"), status=200, headers=self._default_headers())
        except Exception as exc:  # noqa: BLE001
            code, payload = map_exception_to_http(exc)
            return Response(payload, status=code, headers=self._default_headers())

    @extend_schema(
        operation_id="r07_f16_rotate_grant",
        summary="Rotate an active API key grant",
        responses={200: OpenApiResponse(description="Rotated API key grant")},
    )
    def partial_update(self, request: Any, record_id: str | None = None, pk: str | None = None) -> Any:
        try:
            principal = self._authenticate(request)
            target_id = record_id or pk or ""
            idem_key = _extract_header(request, "Idempotency-Key")
            payload = getattr(request, "data", {}) or {}
            req_model = RotateAPIKeyGrantRequest.model_validate(payload)
            result = self.service.rotate_grant(principal, target_id, req_model, idempotency_key=idem_key)
            return Response(result.model_dump(mode="json"), status=200, headers=self._default_headers())
        except Exception as exc:  # noqa: BLE001
            code, payload = map_exception_to_http(exc)
            return Response(payload, status=code, headers=self._default_headers())

    @extend_schema(
        operation_id="r07_f16_revoke_grant",
        summary="Revoke an API key grant",
        responses={200: OpenApiResponse(description="Revoked API key grant")},
    )
    def destroy(self, request: Any, record_id: str | None = None, pk: str | None = None) -> Any:
        try:
            principal = self._authenticate(request)
            target_id = record_id or pk or ""
            payload = getattr(request, "data", {}) or {}
            req_model = RevokeAPIKeyGrantRequest.model_validate(payload)
            result = self.service.revoke_grant(principal, target_id, req_model)
            return Response(result.model_dump(mode="json"), status=200, headers=self._default_headers())
        except Exception as exc:  # noqa: BLE001
            code, payload = map_exception_to_http(exc)
            return Response(payload, status=code, headers=self._default_headers())

    @extend_schema(
        operation_id="r07_f16_verify_audit",
        summary="Verify tamper-evident SHA-256 audit hash chain for a grant",
        responses={200: OpenApiResponse(description="Audit verification result")},
    )
    @action(detail=True, methods=["get", "post"], url_path="verify")
    def verify(self, request: Any, record_id: str | None = None, pk: str | None = None) -> Any:
        try:
            principal = self._authenticate(request)
            target_id = record_id or pk or ""
            result = self.service.verify_audit_trail(principal, target_id)
            return Response(result.model_dump(mode="json"), status=200, headers=self._default_headers())
        except Exception as exc:  # noqa: BLE001
            code, payload = map_exception_to_http(exc)
            return Response(payload, status=code, headers=self._default_headers())

    @extend_schema(
        operation_id="r07_f16_healthz",
        summary="Unauthenticated health check and degraded fallback status",
        responses={200: OpenApiResponse(description="Health status payload")},
    )
    @action(detail=False, methods=["get"], url_path="healthz")
    def healthz(self, request: Any) -> Any:
        health = self.service.health_check()
        return Response(health.model_dump(mode="json"), status=200, headers=self._default_headers())


ASGIApp = Callable[
    [
        dict[str, Any],
        Callable[[], Awaitable[dict[str, Any]]],
        Callable[[dict[str, Any]], Awaitable[None]],
    ],
    Awaitable[None],
]


def create_standalone_asgi_app(
    *,
    service: FrozenSDKService | None = None,
    signer: HMACTokenSigner | None = None,
    base_path: str = ENDPOINT_PATH,
) -> ASGIApp:
    """Create a standalone ASGI 3.0 application for R07-F16 without requiring Django."""
    svc = service or FrozenSDKService()
    token_signer = signer or HMACTokenSigner(DEFAULT_SIGNING_SECRET)
    normalized_base = base_path.rstrip("/")

    async def _read_body(receive: Callable[[], Awaitable[dict[str, Any]]]) -> bytes:
        chunks: list[bytes] = []
        while True:
            message = await receive()
            body = message.get("body", b"")
            if isinstance(body, bytes):
                chunks.append(body)
            if not message.get("more_body", False):
                break
        return b"".join(chunks)

    async def _send_json(
        send: Callable[[dict[str, Any]], Awaitable[None]],
        status_code: int,
        payload: dict[str, Any],
    ) -> None:
        raw = json.dumps(payload, default=str).encode("utf-8")
        headers = [
            (b"content-type", b"application/json"),
            (b"x-feature-id", FEATURE_ID.encode("ascii")),
            (b"x-contract-version", CONTRACT_VERSION.encode("ascii")),
        ]
        await send({"type": "http.response.start", "status": status_code, "headers": headers})
        await send({"type": "http.response.body", "body": raw, "more_body": False})

    async def _send_sse(
        send: Callable[[dict[str, Any]], Awaitable[None]],
        frames: list[str],
    ) -> None:
        headers = [
            (b"content-type", b"text/event-stream; charset=utf-8"),
            (b"cache-control", b"no-cache"),
            (b"x-feature-id", FEATURE_ID.encode("ascii")),
            (b"x-contract-version", CONTRACT_VERSION.encode("ascii")),
        ]
        await send({"type": "http.response.start", "status": 200, "headers": headers})
        body = "".join(frames).encode("utf-8")
        await send({"type": "http.response.body", "body": body, "more_body": False})

    def _parse_headers(scope: dict[str, Any]) -> dict[str, str]:
        result: dict[str, str] = {}
        for key, value in scope.get("headers", []):
            if isinstance(key, bytes) and isinstance(value, bytes):
                result[key.decode("latin1").lower()] = value.decode("latin1")
        return result

    def _parse_json_body(raw_body: bytes) -> dict[str, Any]:
        if not raw_body.strip():
            return {}
        try:
            parsed = json.loads(raw_body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise DomainError("Invalid JSON request body", code="INVALID_JSON", status_code=400) from exc
        if not isinstance(parsed, dict):
            raise DomainError("JSON request body must be an object", code="INVALID_JSON", status_code=400)
        return parsed

    async def app(
        scope: dict[str, Any],
        receive: Callable[[], Awaitable[dict[str, Any]]],
        send: Callable[[dict[str, Any]], Awaitable[None]],
    ) -> None:
        if scope.get("type") != "http":
            return

        method = str(scope.get("method", "GET")).upper()
        raw_path = str(scope.get("path", "/")).rstrip("/") or "/"
        query_bytes = scope.get("query_string", b"")
        query_str = query_bytes.decode("latin1") if isinstance(query_bytes, bytes) else str(query_bytes)
        query = parse_qs(query_str)
        headers = _parse_headers(scope)

        try:
            if raw_path in {f"{normalized_base}/healthz", "/healthz"}:
                if method != "GET":
                    await _send_json(send, 405, {"error": {"code": "METHOD_NOT_ALLOWED", "message": "Use GET"}})
                    return
                await _send_json(send, 200, svc.health_check().model_dump(mode="json"))
                return

            if not (raw_path == normalized_base or raw_path.startswith(f"{normalized_base}/")):
                await _send_json(send, 404, {"error": {"code": "NOT_FOUND", "message": "Route not found"}})
                return

            rel_path = raw_path[len(normalized_base) :].strip("/")
            principal = token_signer.authenticate_authorization_header(headers.get("authorization"))

            if rel_path == "":
                if method == "GET":
                    if query.get("stream", [None])[0] == "sse":
                        frames = list(svc.stream_cloudevents_sse(principal))
                        await _send_sse(send, frames)
                        return
                    view_mode = query.get("view", [None])[0]
                    if view_mode == "schemas":
                        schemas = svc.get_frozen_schemas(principal)
                        await _send_json(send, 200, {k: v.model_dump(mode="json") for k, v in schemas.items()})
                        return
                    if view_mode == "metrics":
                        await _send_json(send, 200, svc.metrics_snapshot(principal))
                        return
                    grants = svc.list_grants(principal)
                    await _send_json(
                        send,
                        200,
                        {
                            "feature_id": FEATURE_ID,
                            "count": len(grants),
                            "items": [g.model_dump(mode="json") for g in grants],
                        },
                    )
                    return
                if method == "POST":
                    payload = _parse_json_body(await _read_body(receive))
                    req_model = MintAPIKeyGrantRequest.model_validate(payload)
                    result = svc.mint_grant(
                        principal,
                        req_model,
                        idempotency_key=headers.get("idempotency-key"),
                    )
                    await _send_json(send, 200 if result.idempotent_replay else 201, result.model_dump(mode="json"))
                    return
                await _send_json(send, 405, {"error": {"code": "METHOD_NOT_ALLOWED", "message": "Method not allowed"}})
                return

            if rel_path == "validate":
                if method != "POST":
                    await _send_json(send, 405, {"error": {"code": "METHOD_NOT_ALLOWED", "message": "Use POST"}})
                    return
                payload = _parse_json_body(await _read_body(receive))
                val_req = GatewayValidationRequest.model_validate(payload)
                val_res = svc.validate_gateway_request(principal, val_req)
                await _send_json(send, 200, val_res.model_dump(mode="json"))
                return

            segments = rel_path.split("/")
            if len(segments) == 1:
                record_id = segments[0]
                if method == "GET":
                    grant = svc.get_grant(principal, record_id)
                    await _send_json(send, 200, grant.model_dump(mode="json"))
                    return
                if method == "PATCH":
                    payload = _parse_json_body(await _read_body(receive))
                    rot_req = RotateAPIKeyGrantRequest.model_validate(payload)
                    rot_res = svc.rotate_grant(
                        principal,
                        record_id,
                        rot_req,
                        idempotency_key=headers.get("idempotency-key"),
                    )
                    await _send_json(send, 200, rot_res.model_dump(mode="json"))
                    return
                if method == "DELETE":
                    payload = _parse_json_body(await _read_body(receive))
                    rev_req = RevokeAPIKeyGrantRequest.model_validate(payload)
                    rev_res = svc.revoke_grant(principal, record_id, rev_req)
                    await _send_json(send, 200, rev_res.model_dump(mode="json"))
                    return
                await _send_json(send, 405, {"error": {"code": "METHOD_NOT_ALLOWED", "message": "Method not allowed"}})
                return

            if len(segments) == 2 and segments[1] == "verify":
                record_id = segments[0]
                if method not in {"GET", "POST"}:
                    await _send_json(send, 405, {"error": {"code": "METHOD_NOT_ALLOWED", "message": "Use GET or POST"}})
                    return
                verification = svc.verify_audit_trail(principal, record_id)
                await _send_json(send, 200, verification.model_dump(mode="json"))
                return

            await _send_json(send, 404, {"error": {"code": "NOT_FOUND", "message": "Route not found"}})
        except Exception as exc:  # noqa: BLE001
            code, err_payload = map_exception_to_http(exc)
            await _send_json(send, code, err_payload)

    return app
