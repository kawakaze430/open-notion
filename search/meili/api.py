from __future__ import annotations

import os
import json
from collections.abc import Awaitable, Callable
from typing import Any, TypeVar
from urllib.parse import parse_qs

from pydantic import ValidationError as PydanticValidationError

from .auth import AuthenticationError, AuthorizationError, LocalRBACPolicy
from .contracts import CONTRACT_ID, CONTRACT_VERSION, ENDPOINT_PATH, FEATURE_ID
from .r24_hybrid_lexical_vector_search_adapter_adapter import MeiliHybridSearchAdapter, SQLiteFallbackStateStore
from .r24_hybrid_lexical_vector_search_adapter_schema import AdapterOperationRequest, HybridSearchError
from .r24_hybrid_lexical_vector_search_adapter_service import HybridSearchAdapterService

try:
    from django.core.exceptions import ImproperlyConfigured

    _DRF_IMPORT_ERRORS: tuple[type[BaseException], ...] = (ImportError, ImproperlyConfigured)
except ImportError:
    _DRF_IMPORT_ERRORS = (ImportError,)

try:
    from django.conf import settings as _django_settings
    from django.core.exceptions import ImproperlyConfigured

    if not _django_settings.configured:
        raise ImproperlyConfigured("Django settings are not configured")

    from django.http import StreamingHttpResponse

    from rest_framework import serializers, viewsets
    from rest_framework.decorators import action
    from rest_framework.renderers import BaseRenderer, JSONRenderer
    from rest_framework.request import Request
    from rest_framework.response import Response

    DRF_AVAILABLE = True
except _DRF_IMPORT_ERRORS:
    DRF_AVAILABLE = False

try:
    from django.conf import settings as _django_settings
    from django.core.exceptions import ImproperlyConfigured

    if not _django_settings.configured:
        raise ImproperlyConfigured("Django settings are not configured")

    from drf_spectacular.utils import OpenApiParameter, extend_schema

    SPECTACULAR_AVAILABLE = True
except _DRF_IMPORT_ERRORS:
    SPECTACULAR_AVAILABLE = False

_F = TypeVar("_F", bound=Callable[..., Any])
_DEFAULT_SERVICE: HybridSearchAdapterService | None = None


def _schema_decorator(*args: Any, **kwargs: Any) -> Callable[[_F], _F]:
    if SPECTACULAR_AVAILABLE:
        return extend_schema(*args, **kwargs)  # type: ignore[no-any-return]

    def _identity(func: _F) -> _F:
        return func

    return _identity


def get_default_service() -> HybridSearchAdapterService:
    """Lazily initialize and return the process-wide default HybridSearchAdapterService."""
    global _DEFAULT_SERVICE
    if _DEFAULT_SERVICE is None:
        db_path = os.environ.get("R07_F14_SQLITE_PATH", ":memory:")
        secret = os.environ.get("R07_F14_HMAC_SECRET", "r07-f14-dev-hmac-secret")
        store = SQLiteFallbackStateStore(db_path=db_path)
        adapter = MeiliHybridSearchAdapter(store=store)
        rbac = LocalRBACPolicy(secret=secret)
        _DEFAULT_SERVICE = HybridSearchAdapterService(store=store, adapter=adapter, rbac=rbac)
    return _DEFAULT_SERVICE


def set_default_service(service: HybridSearchAdapterService | None) -> None:
    """Override or clear the process-wide default service (useful for testing)."""
    global _DEFAULT_SERVICE
    _DEFAULT_SERVICE = service


def map_exception_to_http(exc: Exception) -> tuple[int, dict[str, Any]]:
    """Map domain, auth, and validation exceptions to deterministic HTTP status codes and payloads."""
    if isinstance(exc, AuthenticationError):
        return (
            401,
            {
                "error": "authentication_failed",
                "message": str(exc),
                "feature_id": FEATURE_ID,
                "contract_id": CONTRACT_ID,
            },
        )
    if isinstance(exc, AuthorizationError):
        return (
            403,
            {
                "error": "forbidden",
                "message": str(exc),
                "feature_id": FEATURE_ID,
                "contract_id": CONTRACT_ID,
            },
        )
    if isinstance(exc, HybridSearchError):
        return (
            exc.status_code,
            {
                "error": exc.error_code,
                "message": exc.message,
                "details": exc.details,
                "feature_id": FEATURE_ID,
                "contract_id": CONTRACT_ID,
            },
        )
    if isinstance(exc, PydanticValidationError):
        return (
            400,
            {
                "error": "validation_error",
                "message": "Invalid request payload",
                "details": {"errors": exc.errors()},
                "feature_id": FEATURE_ID,
                "contract_id": CONTRACT_ID,
            },
        )
    if isinstance(exc, ValueError):
        return (
            400,
            {
                "error": "bad_request",
                "message": str(exc),
                "feature_id": FEATURE_ID,
                "contract_id": CONTRACT_ID,
            },
        )
    return (
        500,
        {
            "error": "internal_server_error",
            "message": "Unexpected internal error",
            "feature_id": FEATURE_ID,
            "contract_id": CONTRACT_ID,
        },
    )


if DRF_AVAILABLE:

    class ServerSentEventRenderer(BaseRenderer):
        """DRF renderer for text/event-stream CloudEvents 1.0 streams."""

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
                return data.encode("utf-8")
            return f"data: {json.dumps(data, sort_keys=True)}\n\n".encode()

    class AdapterOperationSerializer(serializers.Serializer):
        """OpenAPI request serializer for unified R07-F14 thin-adapter operations."""

        action = serializers.ChoiceField(choices=["index_document", "hybrid_search", "sync_checkpoint"])
        contract_version = serializers.CharField(default=CONTRACT_VERSION, required=False)
        document = serializers.DictField(required=False, allow_null=True)
        search = serializers.DictField(required=False, allow_null=True)
        checkpoint = serializers.DictField(required=False, allow_null=True)

    class SyncCheckpointSerializer(serializers.Serializer):
        """OpenAPI serializer for open_notion_search_sync_checkpoints_f14 records."""

        record_id = serializers.CharField()
        tenant_id = serializers.CharField()
        index_name = serializers.CharField()
        watermark = serializers.CharField()
        cursor = serializers.CharField()
        documents_synced = serializers.IntegerField()
        status = serializers.CharField()
        degraded_mode = serializers.BooleanField()
        metadata = serializers.DictField()
        created_at = serializers.CharField()
        updated_at = serializers.CharField()
        audit_hash = serializers.CharField()

    class CheckpointListSerializer(serializers.Serializer):
        """OpenAPI serializer for checkpoint list responses."""

        feature_id = serializers.CharField()
        contract_id = serializers.CharField()
        items = SyncCheckpointSerializer(many=True)
        metrics = serializers.DictField()

    class AuditVerificationSerializer(serializers.Serializer):
        """OpenAPI serializer for SHA-256 audit hash-chain verification responses."""

        record_id = serializers.CharField()
        tenant_id = serializers.CharField()
        valid = serializers.BooleanField()
        entries_checked = serializers.IntegerField()
        head_hash = serializers.CharField(allow_null=True)
        tampered_entry_id = serializers.CharField(allow_null=True, required=False)
        reason = serializers.CharField(allow_null=True, required=False)

    class HealthCheckSerializer(serializers.Serializer):
        """OpenAPI serializer for R07-F14 healthz endpoint."""

        status = serializers.CharField()
        feature_id = serializers.CharField()
        contract_id = serializers.CharField()
        contract_version = serializers.CharField()
        backend_available = serializers.BooleanField()
        degraded_mode = serializers.BooleanField()
        sqlite_ok = serializers.BooleanField()
        metrics = serializers.DictField()

    class HybridSearchAdapterViewSet(viewsets.ViewSet):
        """DRF ViewSet exposing the R07-F14 hybrid lexical-vector search thin adapter."""

        serializer_class = AdapterOperationSerializer
        renderer_classes = [JSONRenderer, ServerSentEventRenderer]
        lookup_field = "record_id"
        service: HybridSearchAdapterService | None = None

        def _get_service(self) -> HybridSearchAdapterService:
            if self.service is not None:
                return self.service
            return get_default_service()

        def _authenticate(self, request: Request) -> Any:
            auth_header = request.META.get("HTTP_AUTHORIZATION")
            return self._get_service().rbac.authenticate_header(auth_header)

        @_schema_decorator(
            operation_id="r07_f14_list_checkpoints",
            summary="List tenant sync checkpoints or stream CloudEvents via SSE",
            parameters=(
                [
                    OpenApiParameter(name="limit", type=int, required=False),
                    OpenApiParameter(name="stream", type=str, required=False),
                ]
                if SPECTACULAR_AVAILABLE
                else []
            ),
            responses={200: CheckpointListSerializer},
        )
        def list(self, request: Request) -> Response | StreamingHttpResponse:
            svc = self._get_service()
            try:
                principal = self._authenticate(request)
                accept_header = str(request.META.get("HTTP_ACCEPT", ""))
                wants_sse = "text/event-stream" in accept_header or request.query_params.get("stream") == "1"
                if wants_sse:
                    return StreamingHttpResponse(
                        svc.stream_sse_events(principal),
                        content_type="text/event-stream",
                    )
                limit_raw = request.query_params.get("limit", "50")
                limit = max(1, min(200, int(limit_raw)))
                items = [rec.model_dump() for rec in svc.list_checkpoints(principal, limit=limit)]
                return Response(
                    {
                        "feature_id": FEATURE_ID,
                        "contract_id": CONTRACT_ID,
                        "items": items,
                        "metrics": svc.get_metrics_snapshot().model_dump(),
                    },
                    status=200,
                )
            except Exception as exc:
                code, body = map_exception_to_http(exc)
                return Response(body, status=code)

        @_schema_decorator(
            operation_id="r07_f14_execute_operation",
            summary="Execute index_document, hybrid_search, or sync_checkpoint operation",
            request=AdapterOperationSerializer,
            responses={200: serializers.DictField, 201: serializers.DictField},
        )
        def create(self, request: Request) -> Response:
            svc = self._get_service()
            try:
                principal = self._authenticate(request)
                idem_key = request.META.get("HTTP_IDEMPOTENCY_KEY")
                payload = dict(request.data) if isinstance(request.data, dict) else {}
                op_req = AdapterOperationRequest.model_validate(payload)
                result, status_code, replayed = svc.execute_operation(
                    principal,
                    op_req,
                    idempotency_key=str(idem_key) if idem_key else None,
                )
                headers = {"X-Idempotency-Replayed": "true" if replayed else "false"}
                return Response(result, status=status_code, headers=headers)
            except Exception as exc:
                code, body = map_exception_to_http(exc)
                return Response(body, status=code)

        @_schema_decorator(
            operation_id="r07_f14_retrieve_checkpoint",
            summary="Retrieve a tenant-scoped sync checkpoint by record_id",
            responses={200: SyncCheckpointSerializer},
        )
        def retrieve(self, request: Request, record_id: str | None = None) -> Response:
            svc = self._get_service()
            try:
                principal = self._authenticate(request)
                record = svc.get_checkpoint(principal, str(record_id or ""))
                return Response(record.model_dump(), status=200)
            except Exception as exc:
                code, body = map_exception_to_http(exc)
                return Response(body, status=code)

        @_schema_decorator(
            operation_id="r07_f14_verify_audit_chain",
            summary="Verify tamper-evident SHA-256 audit hash chain for a record",
            responses={200: AuditVerificationSerializer},
        )
        @action(detail=True, methods=["get"], url_path="verify")
        def verify(self, request: Request, record_id: str | None = None) -> Response:
            svc = self._get_service()
            try:
                principal = self._authenticate(request)
                result = svc.verify_audit_chain(principal, str(record_id or ""))
                return Response(result.model_dump(), status=200)
            except Exception as exc:
                code, body = map_exception_to_http(exc)
                return Response(body, status=code)

        @_schema_decorator(
            operation_id="r07_f14_healthz",
            summary="Health and degraded-mode status with OTel metrics snapshot",
            responses={200: HealthCheckSerializer},
        )
        @action(detail=False, methods=["get"], url_path="healthz")
        def healthz(self, request: Request) -> Response:
            del request
            svc = self._get_service()
            health = svc.get_health()
            http_status = 200 if health.sqlite_ok else 503
            return Response(health.model_dump(), status=http_status)

else:

    class ServerSentEventRenderer:  # type: ignore[no-redef]
        """Fallback SSE renderer when Django/DRF is not configured."""

        media_type = "text/event-stream"
        format = "sse"
        charset = "utf-8"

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
                return data.encode("utf-8")
            return f"data: {json.dumps(data, sort_keys=True)}\n\n".encode()

    HybridSearchAdapterViewSet = None  # type: ignore[misc, assignment]


def _normalize_asgi_subpath(path: str) -> str:
    cleaned = path.rstrip("/")
    prefix = ENDPOINT_PATH.rstrip("/")
    if cleaned == prefix:
        return ""
    if cleaned.startswith(prefix + "/"):
        return cleaned[len(prefix) + 1 :]
    return cleaned.lstrip("/")


async def _read_asgi_body(receive: Callable[[], Awaitable[dict[str, Any]]]) -> bytes:
    chunks: list[bytes] = []
    while True:
        event = await receive()
        body = event.get("body", b"")
        if isinstance(body, (bytes, bytearray)):
            chunks.append(bytes(body))
        if not event.get("more_body", False):
            break
    return b"".join(chunks)


async def _send_json_response(
    send: Callable[[dict[str, Any]], Awaitable[None]],
    status_code: int,
    payload: dict[str, Any],
    extra_headers: dict[str, str] | None = None,
) -> None:
    body = json.dumps(payload, sort_keys=True).encode("utf-8")
    headers: list[tuple[bytes, bytes]] = [
        (b"content-type", b"application/json; charset=utf-8"),
        (b"content-length", str(len(body)).encode("ascii")),
    ]
    if extra_headers:
        for key, value in extra_headers.items():
            headers.append((key.lower().encode("ascii"), value.encode("utf-8")))
    await send({"type": "http.response.start", "status": status_code, "headers": headers})
    await send({"type": "http.response.body", "body": body, "more_body": False})


async def _send_sse_response(
    send: Callable[[dict[str, Any]], Awaitable[None]],
    frames: list[str],
) -> None:
    headers: list[tuple[bytes, bytes]] = [
        (b"content-type", b"text/event-stream; charset=utf-8"),
        (b"cache-control", b"no-cache"),
    ]
    await send({"type": "http.response.start", "status": 200, "headers": headers})
    if not frames:
        await send({"type": "http.response.body", "body": b"", "more_body": False})
        return
    for idx, frame in enumerate(frames):
        is_last = idx == len(frames) - 1
        await send({"type": "http.response.body", "body": frame.encode("utf-8"), "more_body": not is_last})


def create_standalone_asgi_app(
    service: HybridSearchAdapterService | None = None,
) -> Callable[
    [
        dict[str, Any],
        Callable[[], Awaitable[dict[str, Any]]],
        Callable[[dict[str, Any]], Awaitable[None]],
    ],
    Awaitable[None],
]:
    """Build a standalone ASGI 3.0 application for the R07-F14 thin adapter."""
    svc = service or get_default_service()

    async def asgi_app(
        scope: dict[str, Any],
        receive: Callable[[], Awaitable[dict[str, Any]]],
        send: Callable[[dict[str, Any]], Awaitable[None]],
    ) -> None:
        if scope.get("type") != "http":
            return

        method = str(scope.get("method", "GET")).upper()
        path = str(scope.get("path", "/"))
        subpath = _normalize_asgi_subpath(path)
        raw_headers = scope.get("headers", [])
        headers = {
            k.decode("latin1").lower(): v.decode("latin1")
            for k, v in raw_headers
            if isinstance(k, (bytes, bytearray)) and isinstance(v, (bytes, bytearray))
        }
        query_string = scope.get("query_string", b"")
        query_params = parse_qs(
            query_string.decode("utf-8") if isinstance(query_string, (bytes, bytearray)) else str(query_string)
        )

        if subpath == "healthz":
            if method != "GET":
                await _send_json_response(send, 405, {"error": "method_not_allowed", "message": "Use GET"})
                return
            health = svc.get_health()
            await _send_json_response(send, 200 if health.sqlite_ok else 503, health.model_dump())
            return

        try:
            principal = svc.rbac.authenticate_header(headers.get("authorization"))

            if subpath == "":
                if method == "GET":
                    accept_header = headers.get("accept", "")
                    wants_sse = "text/event-stream" in accept_header or query_params.get("stream", [""])[0] == "1"
                    if wants_sse:
                        frames = list(svc.stream_sse_events(principal))
                        await _send_sse_response(send, frames)
                        return
                    limit = max(1, min(200, int(query_params.get("limit", ["50"])[0])))
                    items = [rec.model_dump() for rec in svc.list_checkpoints(principal, limit=limit)]
                    await _send_json_response(
                        send,
                        200,
                        {
                            "feature_id": FEATURE_ID,
                            "contract_id": CONTRACT_ID,
                            "items": items,
                            "metrics": svc.get_metrics_snapshot().model_dump(),
                        },
                    )
                    return
                if method == "POST":
                    raw_body = await _read_asgi_body(receive)
                    try:
                        parsed = json.loads(raw_body.decode("utf-8")) if raw_body else {}
                    except json.JSONDecodeError as exc:
                        raise ValueError("Request body must be valid JSON") from exc
                    if not isinstance(parsed, dict):
                        raise ValueError("Request body must be a JSON object")
                    op_req = AdapterOperationRequest.model_validate(parsed)
                    idem_key = headers.get("idempotency-key")
                    result, status_code, replayed = svc.execute_operation(
                        principal,
                        op_req,
                        idempotency_key=idem_key,
                    )
                    await _send_json_response(
                        send,
                        status_code,
                        result,
                        extra_headers={"X-Idempotency-Replayed": "true" if replayed else "false"},
                    )
                    return
                await _send_json_response(send, 405, {"error": "method_not_allowed", "message": "Use GET or POST"})
                return

            segments = [seg for seg in subpath.split("/") if seg]
            if len(segments) == 1:
                if method != "GET":
                    await _send_json_response(send, 405, {"error": "method_not_allowed", "message": "Use GET"})
                    return
                record = svc.get_checkpoint(principal, segments[0])
                await _send_json_response(send, 200, record.model_dump())
                return

            if len(segments) == 2 and segments[1] == "verify":
                if method != "GET":
                    await _send_json_response(send, 405, {"error": "method_not_allowed", "message": "Use GET"})
                    return
                verification = svc.verify_audit_chain(principal, segments[0])
                await _send_json_response(send, 200, verification.model_dump())
                return

            await _send_json_response(send, 404, {"error": "not_found", "message": f"Unknown route: {path}"})
        except Exception as exc:
            status_code, body = map_exception_to_http(exc)
            await _send_json_response(send, status_code, body)

    return asgi_app
