from __future__ import annotations

import json
import uuid
import threading
from collections.abc import Callable, Iterator
from typing import Any

from fastapi import FastAPI, Query, Request
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import ValidationError

from core.clickhouse.auth import LocalRBACPolicy, Permission, TenantAuthorizationError, extract_bearer_token
from core.clickhouse.clickhouse_s3_cold_storage_tiering_adapter import ClickHouseS3TieringAdapter
from core.clickhouse.clickhouse_s3_cold_storage_tiering_schema import (
    BASE_ROUTE_PATH,
    CONTRACT_VERSION,
    DOMAIN_EVENT_TYPE,
    FLAGS_CONTRACT_ID,
    OTEL_CONTRACT_ID,
    SCHEMA_VERSION,
    TieringAnalysisRequest,
    TieringError,
    TieringExecutionResponse,
    canonical_json_bytes,
)
from core.clickhouse.clickhouse_s3_cold_storage_tiering_service import ClickHouseS3TieringService

MAX_PAYLOAD_BYTES = 1_048_576  # 1 MiB

_RUNTIME_LOCK = threading.RLock()
_DEFAULT_SERVICE: ClickHouseS3TieringService | None = None
_DEFAULT_RBAC_POLICY: LocalRBACPolicy | None = None


def configure_default_runtime(
    service: ClickHouseS3TieringService | None = None,
    rbac_policy: LocalRBACPolicy | None = None,
) -> tuple[ClickHouseS3TieringService, LocalRBACPolicy]:
    """Configure or reset the process-wide default service and RBAC policy."""
    global _DEFAULT_SERVICE, _DEFAULT_RBAC_POLICY
    with _RUNTIME_LOCK:
        if service is not None:
            _DEFAULT_SERVICE = service
        elif _DEFAULT_SERVICE is None:
            _DEFAULT_SERVICE = ClickHouseS3TieringService(persistence=ClickHouseS3TieringAdapter())
        if rbac_policy is not None:
            _DEFAULT_RBAC_POLICY = rbac_policy
        elif _DEFAULT_RBAC_POLICY is None:
            _DEFAULT_RBAC_POLICY = LocalRBACPolicy()
        return _DEFAULT_SERVICE, _DEFAULT_RBAC_POLICY


def get_default_service() -> ClickHouseS3TieringService:
    """Return the default ClickHouseS3TieringService singleton."""
    with _RUNTIME_LOCK:
        if _DEFAULT_SERVICE is None:
            service, _ = configure_default_runtime()
            return service
        return _DEFAULT_SERVICE


def get_default_rbac_policy() -> LocalRBACPolicy:
    """Return the default LocalRBACPolicy singleton."""
    with _RUNTIME_LOCK:
        if _DEFAULT_RBAC_POLICY is None:
            _, policy = configure_default_runtime()
            return policy
        return _DEFAULT_RBAC_POLICY


def _serialize_model(obj: Any) -> Any:
    if hasattr(obj, "model_dump"):
        return obj.model_dump(mode="json")
    return obj


def _build_error_payload(
    *,
    code: str,
    message: str,
    status_code: int,
    correlation_id: str,
    retryable: bool = False,
    degraded_fallback_used: bool = False,
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "error": {
            "code": code,
            "message": message,
            "status_code": status_code,
            "retryable": retryable,
            "degraded_fallback_used": degraded_fallback_used,
            "correlation_id": correlation_id,
            "details": details or {},
        },
        "contract_version": CONTRACT_VERSION,
        "schema_version": SCHEMA_VERSION,
    }


def _map_exception_to_http(
    exc: Exception,
    correlation_id: str,
) -> tuple[int, dict[str, Any]]:
    if isinstance(exc, TenantAuthorizationError):
        envelope = exc.to_envelope()
        return exc.http_status, _build_error_payload(
            code=envelope.code,
            message=envelope.message,
            status_code=exc.http_status,
            correlation_id=envelope.correlation_id or correlation_id,
            retryable=envelope.retryable,
            degraded_fallback_used=envelope.degraded_fallback_used,
            details=envelope.details,
        )
    if isinstance(exc, TieringError):
        envelope = exc.to_envelope()
        return exc.http_status, _build_error_payload(
            code=envelope.code,
            message=envelope.message,
            status_code=exc.http_status,
            correlation_id=envelope.correlation_id or correlation_id,
            retryable=envelope.retryable,
            degraded_fallback_used=envelope.degraded_fallback_used,
            details=envelope.details,
        )
    if isinstance(exc, ValidationError):
        return 422, _build_error_payload(
            code="OWN14_VALIDATION_ERROR",
            message="Request payload failed schema validation.",
            status_code=422,
            correlation_id=correlation_id,
            details={"errors": exc.errors()},
        )
    return 500, _build_error_payload(
        code="OWN14_INTERNAL_ERROR",
        message="Unexpected internal server error.",
        status_code=500,
        correlation_id=correlation_id,
    )


def _service_healthz(service: ClickHouseS3TieringService) -> dict[str, Any]:
    health_data: dict[str, Any] = dict(service.persistence.healthz())
    health_data.setdefault("status", "ok")
    health_data["contract_version"] = CONTRACT_VERSION
    health_data["schema_version"] = SCHEMA_VERSION
    health_data["otel_contract_id"] = OTEL_CONTRACT_ID
    health_data["flags_contract_id"] = FLAGS_CONTRACT_ID
    health_data["base_route_path"] = BASE_ROUTE_PATH
    return health_data


def _format_sse_frame(event_name: str, data: Any, event_id: str | None = None) -> str:
    payload_str = canonical_json_bytes(_serialize_model(data)).decode("utf-8")
    lines: list[str] = [f"event: {event_name}"]
    if event_id:
        lines.append(f"id: {event_id}")
    lines.append(f"data: {payload_str}")
    return "\n".join(lines) + "\n\n"


def _iter_sse_frames(
    execution_response: TieringExecutionResponse,
    correlation_id: str,
) -> Iterator[str]:
    event_id = execution_response.domain_event.id or execution_response.record_id or correlation_id
    yield _format_sse_frame(
        DOMAIN_EVENT_TYPE,
        execution_response.domain_event.model_dump(mode="json"),
        event_id=event_id,
    )
    yield _format_sse_frame(
        "tiering.completed",
        execution_response.model_dump(mode="json"),
        event_id=f"{event_id}:done",
    )


def _wants_sse(accept_header: str | None, parsed_request: TieringAnalysisRequest) -> bool:
    if accept_header and "text/event-stream" in accept_header.lower():
        return True
    return bool(parsed_request.stream)


def create_standalone_asgi_app(
    service: ClickHouseS3TieringService | None = None,
    rbac_policy: LocalRBACPolicy | None = None,
) -> FastAPI:
    """Create a standalone FastAPI ASGI application for ClickHouse S3 cold-storage tiering."""
    active_service = service or get_default_service()
    active_policy = rbac_policy or get_default_rbac_policy()

    app = FastAPI(
        title="ClickHouse S3 Cold-Storage Tiering API",
        version=CONTRACT_VERSION,
    )

    route_base = BASE_ROUTE_PATH.rstrip("/")

    @app.get(f"{route_base}/healthz")
    async def healthz_endpoint() -> JSONResponse:
        return JSONResponse(
            status_code=200,
            content=_service_healthz(active_service),
        )

    @app.post(route_base)
    async def create_tiering_endpoint(request: Request) -> Any:
        correlation_id = request.headers.get("X-Correlation-ID") or uuid.uuid4().hex
        try:
            raw_body = await request.body()
            if len(raw_body) > MAX_PAYLOAD_BYTES:
                return JSONResponse(
                    status_code=413,
                    content=_build_error_payload(
                        code="OWN14_PAYLOAD_TOO_LARGE",
                        message=f"Payload exceeds maximum allowed size of {MAX_PAYLOAD_BYTES} bytes.",
                        status_code=413,
                        correlation_id=correlation_id,
                    ),
                    headers={"X-Correlation-ID": correlation_id},
                )

            token = extract_bearer_token(request.headers.get("Authorization"))
            principal = active_policy.authenticate(token, correlation_id=correlation_id)

            tenant_id = (request.headers.get("X-Tenant-ID") or "").strip()
            active_policy.authorize(
                principal,
                tenant_id,
                Permission.TIERING_WRITE,
                correlation_id=correlation_id,
            )

            idempotency_key = (request.headers.get("Idempotency-Key") or "").strip()
            if not idempotency_key:
                return JSONResponse(
                    status_code=422,
                    content=_build_error_payload(
                        code="OWN14_VALIDATION_ERROR",
                        message="Missing required Idempotency-Key header.",
                        status_code=422,
                        correlation_id=correlation_id,
                    ),
                    headers={"X-Correlation-ID": correlation_id},
                )

            try:
                raw_json = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                return JSONResponse(
                    status_code=422,
                    content=_build_error_payload(
                        code="OWN14_VALIDATION_ERROR",
                        message=f"Malformed JSON request body: {exc}",
                        status_code=422,
                        correlation_id=correlation_id,
                    ),
                    headers={"X-Correlation-ID": correlation_id},
                )

            parsed_request = TieringAnalysisRequest.model_validate(raw_json)
            execution_response = active_service.execute_tiering(
                tenant_id=tenant_id,
                idempotency_key=idempotency_key,
                request=parsed_request,
                correlation_id=correlation_id,
            )

            if _wants_sse(request.headers.get("Accept"), parsed_request):
                return StreamingResponse(
                    _iter_sse_frames(execution_response, correlation_id),
                    media_type="text/event-stream",
                    status_code=200,
                    headers={
                        "Cache-Control": "no-cache",
                        "X-Correlation-ID": correlation_id,
                    },
                )

            replayed = execution_response.replayed
            return JSONResponse(
                status_code=200 if replayed else 201,
                content=execution_response.model_dump(mode="json"),
                headers={
                    "X-Correlation-ID": correlation_id,
                    "X-Idempotent-Replay": "true" if replayed else "false",
                },
            )
        except Exception as exc:
            status_code, payload = _map_exception_to_http(exc, correlation_id)
            return JSONResponse(
                status_code=status_code,
                content=payload,
                headers={"X-Correlation-ID": correlation_id},
            )

    @app.get(route_base)
    async def list_tiering_endpoint(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
    ) -> JSONResponse:
        correlation_id = request.headers.get("X-Correlation-ID") or uuid.uuid4().hex
        try:
            token = extract_bearer_token(request.headers.get("Authorization"))
            principal = active_policy.authenticate(token, correlation_id=correlation_id)
            tenant_id = (request.headers.get("X-Tenant-ID") or "").strip()
            active_policy.authorize(
                principal,
                tenant_id,
                Permission.TIERING_READ,
                correlation_id=correlation_id,
            )
            records = active_service.list_records(tenant_id=tenant_id, limit=limit)
            items = [r.model_dump(mode="json") for r in records]
            return JSONResponse(
                status_code=200,
                content={
                    "items": items,
                    "count": len(items),
                    "tenant_id": tenant_id,
                    "contract_version": CONTRACT_VERSION,
                },
                headers={"X-Correlation-ID": correlation_id},
            )
        except Exception as exc:
            status_code, payload = _map_exception_to_http(exc, correlation_id)
            return JSONResponse(
                status_code=status_code,
                content=payload,
                headers={"X-Correlation-ID": correlation_id},
            )

    @app.get(f"{route_base}/{{record_id}}")
    async def get_tiering_record_endpoint(
        record_id: str,
        request: Request,
    ) -> JSONResponse:
        correlation_id = request.headers.get("X-Correlation-ID") or uuid.uuid4().hex
        try:
            token = extract_bearer_token(request.headers.get("Authorization"))
            principal = active_policy.authenticate(token, correlation_id=correlation_id)
            tenant_id = (request.headers.get("X-Tenant-ID") or "").strip()
            active_policy.authorize(
                principal,
                tenant_id,
                Permission.TIERING_READ,
                correlation_id=correlation_id,
            )
            record = active_service.get_record(tenant_id=tenant_id, record_id=record_id)
            return JSONResponse(
                status_code=200,
                content=record.model_dump(mode="json"),
                headers={"X-Correlation-ID": correlation_id},
            )
        except Exception as exc:
            status_code, payload = _map_exception_to_http(exc, correlation_id)
            return JSONResponse(
                status_code=status_code,
                content=payload,
                headers={"X-Correlation-ID": correlation_id},
            )

    return app


# ---------------------------------------------------------------------------
# Guarded Django REST Framework ViewSet ([SES-5]: zero Django dependency in L1)
# ---------------------------------------------------------------------------

_DRF_IMPORT_ERRORS: tuple[type[BaseException], ...]
try:
    from django.core.exceptions import ImproperlyConfigured as _ImpCfg

    _DRF_IMPORT_ERRORS = (ImportError, _ImpCfg)
except ImportError:
    _DRF_IMPORT_ERRORS = (ImportError,)

try:
    from django.http import StreamingHttpResponse

    from rest_framework import viewsets
    from rest_framework.decorators import action
    from rest_framework.renderers import BaseRenderer, JSONRenderer
    from rest_framework.request import Request as DRFRequest
    from rest_framework.response import Response as DRFResponse

    DRF_AVAILABLE = True
except _DRF_IMPORT_ERRORS:
    DRF_AVAILABLE = False

try:
    from drf_spectacular.utils import OpenApiParameter, OpenApiResponse, extend_schema

    SPECTACULAR_AVAILABLE = True
except _DRF_IMPORT_ERRORS:
    SPECTACULAR_AVAILABLE = False


def _maybe_extend_schema(*args: Any, **kwargs: Any) -> Callable[[Any], Any]:
    if SPECTACULAR_AVAILABLE:
        return extend_schema(*args, **kwargs)

    def _passthrough(func: Any) -> Any:
        return func

    return _passthrough


if DRF_AVAILABLE:

    class ServerSentEventRenderer(BaseRenderer):
        """DRF renderer enabling Accept: text/event-stream content negotiation."""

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
            response = (renderer_context or {}).get("response")
            status_code = getattr(response, "status_code", 200)
            if isinstance(status_code, int) and status_code >= 400:
                return _format_sse_frame("error", data).encode("utf-8")
            if isinstance(data, bytes):
                return data
            if isinstance(data, str):
                return data.encode("utf-8")
            return _format_sse_frame(DOMAIN_EVENT_TYPE, data).encode("utf-8")

    class ClickHouseS3TieringViewSet(viewsets.ViewSet):
        """DRF ViewSet for ClickHouse S3 cold-storage tiering (R07-F04)."""

        renderer_classes = [JSONRenderer, ServerSentEventRenderer]
        authentication_classes: list[Any] = []
        permission_classes: list[Any] = []

        def _get_service(self) -> ClickHouseS3TieringService:
            return get_default_service()

        def _get_policy(self) -> LocalRBACPolicy:
            return get_default_rbac_policy()

        @_maybe_extend_schema(
            operation_id="clickhouse_s3_tiering_list",
            summary="List ClickHouse S3 cold-storage tiering records",
            tags=["clickhouse_s3_cold_storage_tiering"],
            parameters=[
                OpenApiParameter(
                    name="X-Tenant-ID",
                    location=OpenApiParameter.HEADER,
                    required=True,
                    type=str,
                ),
                OpenApiParameter(
                    name="limit",
                    location=OpenApiParameter.QUERY,
                    required=False,
                    type=int,
                ),
            ]
            if SPECTACULAR_AVAILABLE
            else [],
            responses={
                200: OpenApiResponse(description="Tenant-scoped list of tiering records"),
                401: OpenApiResponse(description="Unauthorized"),
                403: OpenApiResponse(description="Forbidden"),
            }
            if SPECTACULAR_AVAILABLE
            else None,
        )
        def list(self, request: DRFRequest) -> DRFResponse:
            correlation_id = request.headers.get("X-Correlation-ID") or uuid.uuid4().hex
            try:
                policy = self._get_policy()
                token = extract_bearer_token(request.headers.get("Authorization"))
                principal = policy.authenticate(token, correlation_id=correlation_id)
                tenant_id = (request.headers.get("X-Tenant-ID") or "").strip()
                policy.authorize(
                    principal,
                    tenant_id,
                    Permission.TIERING_READ,
                    correlation_id=correlation_id,
                )
                raw_limit = request.query_params.get("limit", "50")
                try:
                    limit = max(1, min(int(raw_limit), 200))
                except ValueError:
                    limit = 50
                records = self._get_service().list_records(
                    tenant_id=tenant_id,
                    limit=limit,
                )
                items = [r.model_dump(mode="json") for r in records]
                return DRFResponse(
                    {
                        "items": items,
                        "count": len(items),
                        "tenant_id": tenant_id,
                        "contract_version": CONTRACT_VERSION,
                    },
                    status=200,
                    headers={"X-Correlation-ID": correlation_id},
                )
            except Exception as exc:
                status_code, payload = _map_exception_to_http(exc, correlation_id)
                return DRFResponse(
                    payload,
                    status=status_code,
                    headers={"X-Correlation-ID": correlation_id},
                )

        @_maybe_extend_schema(
            operation_id="clickhouse_s3_tiering_create",
            summary="Execute ClickHouse S3 cold-storage tiering analysis",
            tags=["clickhouse_s3_cold_storage_tiering"],
            parameters=[
                OpenApiParameter(
                    name="X-Tenant-ID",
                    location=OpenApiParameter.HEADER,
                    required=True,
                    type=str,
                ),
                OpenApiParameter(
                    name="Idempotency-Key",
                    location=OpenApiParameter.HEADER,
                    required=True,
                    type=str,
                ),
            ]
            if SPECTACULAR_AVAILABLE
            else [],
            responses={
                201: OpenApiResponse(description="Tiering execution created"),
                200: OpenApiResponse(description="Idempotent replay or SSE stream"),
                401: OpenApiResponse(description="Unauthorized"),
                403: OpenApiResponse(description="Forbidden"),
                409: OpenApiResponse(description="Idempotency conflict"),
                413: OpenApiResponse(description="Payload too large"),
                422: OpenApiResponse(description="Schema validation error"),
                503: OpenApiResponse(description="Provider unavailable"),
            }
            if SPECTACULAR_AVAILABLE
            else None,
        )
        def create(self, request: DRFRequest) -> DRFResponse | StreamingHttpResponse:
            correlation_id = request.headers.get("X-Correlation-ID") or uuid.uuid4().hex
            try:
                raw_body = request.body
                if len(raw_body) > MAX_PAYLOAD_BYTES:
                    return DRFResponse(
                        _build_error_payload(
                            code="OWN14_PAYLOAD_TOO_LARGE",
                            message=f"Payload exceeds maximum allowed size of {MAX_PAYLOAD_BYTES} bytes.",
                            status_code=413,
                            correlation_id=correlation_id,
                        ),
                        status=413,
                        headers={"X-Correlation-ID": correlation_id},
                    )

                policy = self._get_policy()
                token = extract_bearer_token(request.headers.get("Authorization"))
                principal = policy.authenticate(token, correlation_id=correlation_id)
                tenant_id = (request.headers.get("X-Tenant-ID") or "").strip()
                policy.authorize(
                    principal,
                    tenant_id,
                    Permission.TIERING_WRITE,
                    correlation_id=correlation_id,
                )

                idempotency_key = (request.headers.get("Idempotency-Key") or "").strip()
                if not idempotency_key:
                    return DRFResponse(
                        _build_error_payload(
                            code="OWN14_VALIDATION_ERROR",
                            message="Missing required Idempotency-Key header.",
                            status_code=422,
                            correlation_id=correlation_id,
                        ),
                        status=422,
                        headers={"X-Correlation-ID": correlation_id},
                    )

                try:
                    raw_json = json.loads(raw_body.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    return DRFResponse(
                        _build_error_payload(
                            code="OWN14_VALIDATION_ERROR",
                            message=f"Malformed JSON request body: {exc}",
                            status_code=422,
                            correlation_id=correlation_id,
                        ),
                        status=422,
                        headers={"X-Correlation-ID": correlation_id},
                    )

                parsed_request = TieringAnalysisRequest.model_validate(raw_json)
                execution_response = self._get_service().execute_tiering(
                    tenant_id=tenant_id,
                    idempotency_key=idempotency_key,
                    request=parsed_request,
                    correlation_id=correlation_id,
                )

                if _wants_sse(request.headers.get("Accept"), parsed_request):
                    stream_resp = StreamingHttpResponse(
                        _iter_sse_frames(execution_response, correlation_id),
                        content_type="text/event-stream",
                        status=200,
                    )
                    stream_resp["Cache-Control"] = "no-cache"
                    stream_resp["X-Correlation-ID"] = correlation_id
                    return stream_resp

                replayed = execution_response.replayed
                return DRFResponse(
                    execution_response.model_dump(mode="json"),
                    status=200 if replayed else 201,
                    headers={
                        "X-Correlation-ID": correlation_id,
                        "X-Idempotent-Replay": "true" if replayed else "false",
                    },
                )
            except Exception as exc:
                status_code, payload = _map_exception_to_http(exc, correlation_id)
                return DRFResponse(
                    payload,
                    status=status_code,
                    headers={"X-Correlation-ID": correlation_id},
                )

        @_maybe_extend_schema(
            operation_id="clickhouse_s3_tiering_retrieve",
            summary="Retrieve a single ClickHouse S3 cold-storage tiering record",
            tags=["clickhouse_s3_cold_storage_tiering"],
            parameters=[
                OpenApiParameter(
                    name="X-Tenant-ID",
                    location=OpenApiParameter.HEADER,
                    required=True,
                    type=str,
                ),
            ]
            if SPECTACULAR_AVAILABLE
            else [],
            responses={
                200: OpenApiResponse(description="Tiering record"),
                401: OpenApiResponse(description="Unauthorized"),
                403: OpenApiResponse(description="Forbidden"),
                404: OpenApiResponse(description="Not found"),
            }
            if SPECTACULAR_AVAILABLE
            else None,
        )
        def retrieve(self, request: DRFRequest, pk: str | None = None) -> DRFResponse:
            correlation_id = request.headers.get("X-Correlation-ID") or uuid.uuid4().hex
            try:
                policy = self._get_policy()
                token = extract_bearer_token(request.headers.get("Authorization"))
                principal = policy.authenticate(token, correlation_id=correlation_id)
                tenant_id = (request.headers.get("X-Tenant-ID") or "").strip()
                policy.authorize(
                    principal,
                    tenant_id,
                    Permission.TIERING_READ,
                    correlation_id=correlation_id,
                )
                record_id = str(pk or "")
                record = self._get_service().get_record(
                    tenant_id=tenant_id,
                    record_id=record_id,
                )
                return DRFResponse(
                    record.model_dump(mode="json"),
                    status=200,
                    headers={"X-Correlation-ID": correlation_id},
                )
            except Exception as exc:
                status_code, payload = _map_exception_to_http(exc, correlation_id)
                return DRFResponse(
                    payload,
                    status=status_code,
                    headers={"X-Correlation-ID": correlation_id},
                )

        @_maybe_extend_schema(
            operation_id="clickhouse_s3_tiering_healthz",
            summary="Health and circuit breaker status for ClickHouse S3 tiering",
            tags=["clickhouse_s3_cold_storage_tiering"],
            responses={
                200: OpenApiResponse(description="Health status payload"),
            }
            if SPECTACULAR_AVAILABLE
            else None,
        )
        @action(detail=False, methods=["get"], url_path="healthz")
        def healthz(self, request: DRFRequest) -> DRFResponse:
            return DRFResponse(
                _service_healthz(self._get_service()),
                status=200,
            )
