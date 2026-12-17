"""DRF ViewSet, ServerSentEventRenderer, HTTP error mapping, and standalone ASGI app for R07-F15."""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from typing import Any, TypeVar
from urllib.parse import parse_qs

from pydantic import ValidationError as PydanticValidationError

from .auth import AuthError, ForbiddenError, LocalRBACPolicy, TenantIsolationError, UnauthenticatedError
from .automated_contract_load_regression_ci_suite_adapter import SQLiteFallbackStateStore
from .automated_contract_load_regression_ci_suite_schema import CISuiteDomainError, CISuiteRunRequest
from .automated_contract_load_regression_ci_suite_service import AutomatedContractLoadRegressionCISuiteService
from .contracts import API_ENDPOINT

_F = TypeVar("_F", bound=Callable[..., Any])
ASGIApp = Callable[
    [
        dict[str, Any],
        Callable[[], Awaitable[dict[str, Any]]],
        Callable[[dict[str, Any]], Awaitable[None]],
    ],
    Awaitable[None],
]

try:
    from django.core.exceptions import ImproperlyConfigured

    _DRF_IMPORT_ERRORS: tuple[type[BaseException], ...] = (ImportError, ImproperlyConfigured)
except ImportError:  # pragma: no cover

    class ImproperlyConfigured(Exception):  # type: ignore[no-redef]
        """Fallback exception when Django is not installed."""

    _DRF_IMPORT_ERRORS = (ImportError,)


try:
    from django.conf import settings as _django_settings

    if not _django_settings.configured:
        raise ImproperlyConfigured("Django settings are not configured")
    from django.http import StreamingHttpResponse as _StreamingHttpResponse

    from rest_framework import (
        serializers as _drf_serializers,
        viewsets as _drf_viewsets,
    )
    from rest_framework.decorators import action as _drf_action
    from rest_framework.renderers import (
        BaseRenderer as _BaseRenderer,
        JSONRenderer as _JSONRenderer,
    )
    from rest_framework.response import Response as _DRFResponse

    DRF_AVAILABLE = True
except _DRF_IMPORT_ERRORS:  # pragma: no cover
    DRF_AVAILABLE = False
    _StreamingHttpResponse = None  # type: ignore[assignment]
    _drf_serializers = None  # type: ignore[assignment]
    _drf_viewsets = None  # type: ignore[assignment]
    _JSONRenderer = None  # type: ignore[assignment]
    _DRFResponse = None  # type: ignore[assignment]

    class _FallbackRenderer:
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
            return str(data).encode("utf-8")

    def _fallback_action(*args: Any, **kwargs: Any) -> Callable[[_F], _F]:
        def _decorator(func: _F) -> _F:
            return func

        return _decorator

    _BaseRenderer = _FallbackRenderer  # type: ignore[assignment,misc]
    _drf_action = _fallback_action  # type: ignore[assignment]


try:
    from django.conf import settings as _spectacular_django_settings

    if not _spectacular_django_settings.configured:
        raise ImproperlyConfigured("Django settings are not configured")
    from drf_spectacular.utils import (
        OpenApiParameter as _OpenApiParameter,
        extend_schema as _spectacular_extend_schema,
    )

    SPECTACULAR_AVAILABLE = True
except _DRF_IMPORT_ERRORS:  # pragma: no cover
    SPECTACULAR_AVAILABLE = False
    _OpenApiParameter = None  # type: ignore[assignment]

    def _fallback_extend_schema(*args: Any, **kwargs: Any) -> Callable[[_F], _F]:
        def _decorator(func: _F) -> _F:
            return func

        return _decorator

    _spectacular_extend_schema = _fallback_extend_schema  # type: ignore[assignment]


def map_exception_to_http(exc: Exception) -> tuple[int, dict[str, Any]]:
    """Map domain, auth, and validation exceptions into deterministic HTTP status and JSON body."""
    if isinstance(exc, UnauthenticatedError):
        return (401, {"error": exc.code, "detail": exc.message, "details": exc.details})
    if isinstance(exc, (TenantIsolationError, ForbiddenError)):
        return (403, {"error": exc.code, "detail": exc.message, "details": exc.details})
    if isinstance(exc, AuthError):
        return (exc.status_code, {"error": exc.code, "detail": exc.message, "details": exc.details})
    if isinstance(exc, PydanticValidationError):
        return (400, {"error": "validation_error", "detail": "Invalid request payload", "errors": exc.errors()})
    if isinstance(exc, CISuiteDomainError):
        return (exc.status_code, {"error": exc.code, "detail": exc.message, "details": exc.details})
    return (500, {"error": "internal_server_error", "detail": str(exc)})


class ServerSentEventRenderer(_BaseRenderer):  # type: ignore[valid-type,misc]
    """DRF-compatible renderer for Server-Sent Events (text/event-stream)."""

    media_type = "text/event-stream"
    format = "sse"
    charset = "utf-8"

    def render(
        self,
        data: Any,
        accepted_media_type: str | None = None,
        renderer_context: dict[str, Any] | None = None,
    ) -> bytes:
        """Encode string or bytes SSE payloads as UTF-8 bytes."""
        if data is None:
            return b""
        if isinstance(data, bytes):
            return data
        if isinstance(data, str):
            return data.encode("utf-8")
        return f"data: {json.dumps(data)}\n\n".encode()


_DEFAULT_SERVICE: AutomatedContractLoadRegressionCISuiteService | None = None


def get_default_service() -> AutomatedContractLoadRegressionCISuiteService:
    """Return a lazily initialized process-local default service instance."""
    global _DEFAULT_SERVICE
    if _DEFAULT_SERVICE is None:
        _DEFAULT_SERVICE = AutomatedContractLoadRegressionCISuiteService(
            store=SQLiteFallbackStateStore(":memory:"),
            policy=LocalRBACPolicy(secret="r07-f15-default-dev-secret"),
        )
    return _DEFAULT_SERVICE


def _wants_sse(accept_header: str, query_params: dict[str, list[str]]) -> bool:
    if "text/event-stream" in accept_header.lower():
        return True
    stream_values = query_params.get("stream", [])
    return any(val.lower() in {"1", "true", "yes"} for val in stream_values)


if DRF_AVAILABLE:

    class CISuiteRunRequestSerializer(_drf_serializers.Serializer):
        """OpenAPI / DRF serializer for R07-F15 suite execution requests."""

        tenant_id = _drf_serializers.CharField()
        pipeline_ref = _drf_serializers.CharField()
        commit_sha = _drf_serializers.CharField()
        seed = _drf_serializers.IntegerField(required=False, default=42)
        fixtures = _drf_serializers.ListField(child=_drf_serializers.DictField(), required=False)
        baseline_schema = _drf_serializers.DictField()
        candidate_schema = _drf_serializers.DictField()
        target_tenants = _drf_serializers.ListField(child=_drf_serializers.CharField(), required=False)
        fuzz_vectors_per_pair = _drf_serializers.IntegerField(required=False, default=2)
        load_metrics = _drf_serializers.DictField()
        simulate_idor_leak = _drf_serializers.BooleanField(required=False, default=False)
        max_p95_regression_pct = _drf_serializers.FloatField(required=False, default=15.0)
        max_error_rate = _drf_serializers.FloatField(required=False, default=0.01)
        sla_budget_seconds = _drf_serializers.FloatField(required=False, default=480.0)

    class CIQualitySnapshotSerializer(_drf_serializers.Serializer):
        """OpenAPI / DRF serializer for R07-F15 quality snapshots."""

        record_id = _drf_serializers.CharField()
        tenant_id = _drf_serializers.CharField()
        feature_id = _drf_serializers.CharField()
        status = _drf_serializers.CharField()
        execution_mode = _drf_serializers.CharField()
        degraded = _drf_serializers.BooleanField()
        created_at = _drf_serializers.CharField()
        audit_head_hash = _drf_serializers.CharField()

    class AuditVerificationSerializer(_drf_serializers.Serializer):
        """OpenAPI / DRF serializer for audit chain verification responses."""

        record_id = _drf_serializers.CharField()
        tenant_id = _drf_serializers.CharField()
        valid = _drf_serializers.BooleanField()
        checked_entries = _drf_serializers.IntegerField()
        head_hash = _drf_serializers.CharField()
        mismatch_seq = _drf_serializers.IntegerField(allow_null=True, required=False)
        reason = _drf_serializers.CharField(allow_null=True, required=False)

    class HealthCheckSerializer(_drf_serializers.Serializer):
        """OpenAPI / DRF serializer for /healthz/ responses."""

        status = _drf_serializers.CharField()
        feature_id = _drf_serializers.CharField()
        contract_namespace = _drf_serializers.CharField()
        sqlite_ok = _drf_serializers.BooleanField()
        remote_ci_ok = _drf_serializers.BooleanField()
        degraded = _drf_serializers.BooleanField()
        metrics = _drf_serializers.DictField()

    _DRFBaseViewSet: type[Any] = _drf_viewsets.ViewSet
else:  # pragma: no cover

    class _FallbackViewSet:
        pass

    _DRFBaseViewSet = _FallbackViewSet


class AutomatedContractLoadRegressionCISuiteViewSet(_DRFBaseViewSet):  # type: ignore[valid-type,misc]
    """DRF ViewSet exposing R07-F15 contract, load, regression, IDOR, and audit endpoints."""

    service: AutomatedContractLoadRegressionCISuiteService | None = None
    authentication_classes: list[Any] = []
    permission_classes: list[Any] = []
    if DRF_AVAILABLE:
        serializer_class = CIQualitySnapshotSerializer
        renderer_classes = [_JSONRenderer, ServerSentEventRenderer]

    def _get_service(self) -> AutomatedContractLoadRegressionCISuiteService:
        return self.service if self.service is not None else get_default_service()

    def _authenticate(self, request: Any) -> Any:
        auth_header = request.headers.get("Authorization") or request.META.get("HTTP_AUTHORIZATION")
        return self._get_service().policy.authenticate(auth_header)

    @_spectacular_extend_schema(
        operation_id="r07_f15_list_snapshots",
        responses={200: CIQualitySnapshotSerializer(many=True)} if DRF_AVAILABLE else None,
        parameters=(
            [_OpenApiParameter("tenant_id", str, required=False, description="Tenant identifier")]
            if SPECTACULAR_AVAILABLE
            else None
        ),
    )
    def list(self, request: Any) -> Any:
        """List CI quality snapshots for the authenticated tenant."""
        try:
            principal = self._authenticate(request)
            tenant_id = str(request.query_params.get("tenant_id") or principal.tenant_id)
            limit = int(request.query_params.get("limit", 50))
            snapshots = self._get_service().list_snapshots(
                principal=principal,
                tenant_id=tenant_id,
                limit=limit,
            )
            return _DRFResponse({"results": [s.model_dump(mode="json") for s in snapshots]}, status=200)
        except Exception as exc:
            code, body = map_exception_to_http(exc)
            return _DRFResponse(body, status=code)

    @_spectacular_extend_schema(
        operation_id="r07_f15_run_ci_suite",
        request=CISuiteRunRequestSerializer if DRF_AVAILABLE else None,
        responses={201: CIQualitySnapshotSerializer, 200: CIQualitySnapshotSerializer} if DRF_AVAILABLE else None,
    )
    def create(self, request: Any) -> Any:
        """Execute R07-F15 CI suite and persist tamper-evident snapshot."""
        try:
            principal = self._authenticate(request)
            run_request = CISuiteRunRequest.model_validate(request.data)
            idem_key = request.headers.get("Idempotency-Key") or request.META.get("HTTP_IDEMPOTENCY_KEY")
            snapshot, replayed = self._get_service().run_suite(
                principal=principal,
                request=run_request,
                idempotency_key=idem_key,
            )
            headers = {"X-Idempotency-Replayed": "true" if replayed else "false"}
            return _DRFResponse(
                snapshot.model_dump(mode="json"),
                status=200 if replayed else 201,
                headers=headers,
            )
        except Exception as exc:
            code, body = map_exception_to_http(exc)
            return _DRFResponse(body, status=code)

    @_spectacular_extend_schema(
        operation_id="r07_f15_retrieve_snapshot",
        responses={200: CIQualitySnapshotSerializer} if DRF_AVAILABLE else None,
    )
    def retrieve(self, request: Any, record_id: str | None = None, pk: str | None = None) -> Any:
        """Retrieve a CI quality snapshot or stream SSE events."""
        target_id = record_id or pk or ""
        try:
            principal = self._authenticate(request)
            accept = str(request.headers.get("Accept") or request.META.get("HTTP_ACCEPT") or "")
            stream_flag = str(request.query_params.get("stream", "")).lower() in {"1", "true", "yes"}
            if "text/event-stream" in accept.lower() or stream_flag:
                stream = self._get_service().stream_snapshot_events(
                    principal=principal,
                    record_id=target_id,
                )
                return _StreamingHttpResponse(stream, content_type="text/event-stream")
            snapshot = self._get_service().get_snapshot(principal=principal, record_id=target_id)
            return _DRFResponse(snapshot.model_dump(mode="json"), status=200)
        except Exception as exc:
            code, body = map_exception_to_http(exc)
            return _DRFResponse(body, status=code)

    @_spectacular_extend_schema(
        operation_id="r07_f15_verify_audit_chain",
        responses={200: AuditVerificationSerializer} if DRF_AVAILABLE else None,
    )
    @_drf_action(detail=True, methods=["get"], url_path="verify")
    def verify(self, request: Any, record_id: str | None = None, pk: str | None = None) -> Any:
        """Verify the SHA-256 hash-chained audit trail for a snapshot."""
        target_id = record_id or pk or ""
        try:
            principal = self._authenticate(request)
            result = self._get_service().verify_audit_chain(principal=principal, record_id=target_id)
            return _DRFResponse(result.model_dump(mode="json"), status=200)
        except Exception as exc:
            code, body = map_exception_to_http(exc)
            return _DRFResponse(body, status=code)

    @_spectacular_extend_schema(
        operation_id="r07_f15_healthz",
        responses={200: HealthCheckSerializer} if DRF_AVAILABLE else None,
    )
    @_drf_action(detail=False, methods=["get"], url_path="healthz")
    def healthz(self, request: Any) -> Any:
        """Return R07-F15 health and OTel metrics snapshot."""
        health = self._get_service().health_check()
        http_status = 200 if health.sqlite_ok else 503
        return _DRFResponse(health.model_dump(mode="json"), status=http_status)


def _normalize_asgi_subpath(raw_path: str) -> str:
    path = raw_path.strip()
    if path.startswith(API_ENDPOINT):
        path = path[len(API_ENDPOINT) :]
    stripped = path.strip("/")
    return stripped


def create_standalone_asgi_app(service: AutomatedContractLoadRegressionCISuiteService) -> ASGIApp:
    """Create a standalone ASGI 3.0 application exposing all R07-F15 endpoints."""

    async def _send_json(
        send: Callable[[dict[str, Any]], Awaitable[None]],
        status_code: int,
        payload: dict[str, Any],
        extra_headers: list[tuple[bytes, bytes]] | None = None,
    ) -> None:
        body = json.dumps(payload).encode("utf-8")
        headers: list[tuple[bytes, bytes]] = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode("ascii")),
        ]
        if extra_headers:
            headers.extend(extra_headers)
        await send({"type": "http.response.start", "status": status_code, "headers": headers})
        await send({"type": "http.response.body", "body": body, "more_body": False})

    async def _read_body(receive: Callable[[], Awaitable[dict[str, Any]]]) -> bytes:
        chunks: list[bytes] = []
        while True:
            message = await receive()
            chunk = message.get("body", b"")
            if isinstance(chunk, bytes) and chunk:
                chunks.append(chunk)
            if not message.get("more_body", False):
                break
        return b"".join(chunks)

    async def app(
        scope: dict[str, Any],
        receive: Callable[[], Awaitable[dict[str, Any]]],
        send: Callable[[dict[str, Any]], Awaitable[None]],
    ) -> None:
        if scope.get("type") != "http":
            return

        method = str(scope.get("method", "GET")).upper()
        raw_path = str(scope.get("path", "/"))
        subpath = _normalize_asgi_subpath(raw_path)
        raw_qs = scope.get("query_string", b"")
        query_params = parse_qs(raw_qs.decode("utf-8") if isinstance(raw_qs, bytes) else str(raw_qs))

        headers_map: dict[str, str] = {}
        for key, value in scope.get("headers", []):
            headers_map[key.decode("latin-1").lower()] = value.decode("latin-1")

        try:
            if method == "GET" and subpath == "healthz":
                health = service.health_check()
                await _send_json(send, 200 if health.sqlite_ok else 503, health.model_dump(mode="json"))
                return

            principal = service.policy.authenticate(headers_map.get("authorization"))

            if method == "GET" and subpath == "":
                tenant_id = query_params.get("tenant_id", [principal.tenant_id])[0]
                limit = int(query_params.get("limit", ["50"])[0])
                snapshots = service.list_snapshots(principal=principal, tenant_id=tenant_id, limit=limit)
                await _send_json(
                    send,
                    200,
                    {"results": [s.model_dump(mode="json") for s in snapshots]},
                )
                return

            if method == "POST" and subpath == "":
                raw_body = await _read_body(receive)
                try:
                    data = json.loads(raw_body.decode("utf-8")) if raw_body else {}
                except json.JSONDecodeError as exc:
                    await _send_json(send, 400, {"error": "invalid_json", "detail": str(exc)})
                    return
                run_request = CISuiteRunRequest.model_validate(data)
                idem_key = headers_map.get("idempotency-key")
                snapshot, replayed = service.run_suite(
                    principal=principal,
                    request=run_request,
                    idempotency_key=idem_key,
                )
                await _send_json(
                    send,
                    200 if replayed else 201,
                    snapshot.model_dump(mode="json"),
                    extra_headers=[(b"x-idempotency-replayed", b"true" if replayed else b"false")],
                )
                return

            parts = [p for p in subpath.split("/") if p]
            if method == "GET" and len(parts) == 2 and parts[1] == "verify":
                verification = service.verify_audit_chain(principal=principal, record_id=parts[0])
                await _send_json(send, 200, verification.model_dump(mode="json"))
                return

            if method == "GET" and len(parts) == 1:
                record_id = parts[0]
                if _wants_sse(headers_map.get("accept", ""), query_params):
                    events = list(service.stream_snapshot_events(principal=principal, record_id=record_id))
                    await send(
                        {
                            "type": "http.response.start",
                            "status": 200,
                            "headers": [(b"content-type", b"text/event-stream; charset=utf-8")],
                        }
                    )
                    for idx, chunk in enumerate(events):
                        await send(
                            {
                                "type": "http.response.body",
                                "body": chunk.encode("utf-8"),
                                "more_body": idx < len(events) - 1,
                            }
                        )
                    return

                snapshot = service.get_snapshot(principal=principal, record_id=record_id)
                await _send_json(send, 200, snapshot.model_dump(mode="json"))
                return

            await _send_json(send, 404, {"error": "not_found", "detail": f"Unknown route {raw_path!r}"})
        except Exception as exc:
            status_code, error_body = map_exception_to_http(exc)
            await _send_json(send, status_code, error_body)

    return app
