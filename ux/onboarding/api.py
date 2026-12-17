from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from typing import Any, TypeVar, cast
from urllib.parse import parse_qs

from pydantic import ValidationError as PydanticValidationError

from .contracts import API_ENDPOINT, CANONICAL_OWNER, FEATURE_ID, OnboardingError, OperationErrorCode, TemplateCategory
from .zero_friction_importer_interactive_templates_schema import (
    ActivateWorkspaceRequest,
    ConnectSourceRequest,
    ExecuteImportRequest,
    SelectTemplateRequest,
    StartOnboardingRequest,
    TransitionRequest,
)
from .zero_friction_importer_interactive_templates_service import ZeroFrictionOnboardingService

try:
    from django.core.exceptions import ImproperlyConfigured

    _DRF_IMPORT_ERRORS: tuple[type[BaseException], ...] = (
        ImportError,
        ImproperlyConfigured,
        RuntimeError,
    )
except ImportError:
    _DRF_IMPORT_ERRORS = (ImportError, RuntimeError)

try:
    from django.conf import settings as _django_settings

    if not _django_settings.configured:
        raise ImproperlyConfigured("Django settings are not configured")

    from rest_framework import serializers as _imported_drf_serializers
    from rest_framework.decorators import action as _imported_drf_action
    from rest_framework.renderers import BaseRenderer as _ImportedDRFBaseRenderer
    from rest_framework.response import Response as _ImportedDRFResponse
    from rest_framework.viewsets import ViewSet as _ImportedDRFViewSet

    _drf_serializers: Any = _imported_drf_serializers
    _drf_action: Any = _imported_drf_action
    _DRFBaseRenderer: Any = _ImportedDRFBaseRenderer
    _DRFResponse: Any = _ImportedDRFResponse
    _DRFViewSet: Any = _ImportedDRFViewSet
    DRF_AVAILABLE: bool = True
except _DRF_IMPORT_ERRORS:
    _drf_serializers = None
    _drf_action = None
    _DRFBaseRenderer = object
    _DRFResponse = None
    _DRFViewSet = object
    DRF_AVAILABLE = False

try:
    from django.conf import settings as _django_settings

    if not _django_settings.configured:
        raise ImproperlyConfigured("Django settings are not configured")

    from drf_spectacular.types import OpenApiTypes as _ImportedOpenApiTypes
    from drf_spectacular.utils import extend_schema as _imported_extend_schema

    _spectacular_extend_schema: Any = _imported_extend_schema
    _OpenApiTypes: Any = _ImportedOpenApiTypes
    SPECTACULAR_AVAILABLE: bool = True
except _DRF_IMPORT_ERRORS:
    _spectacular_extend_schema = None
    _OpenApiTypes = None
    SPECTACULAR_AVAILABLE = False

_F = TypeVar("_F", bound=Callable[..., Any])
ASGIReceive = Callable[[], Awaitable[dict[str, Any]]]
ASGISend = Callable[[dict[str, Any]], Awaitable[None]]
ASGIApp = Callable[[dict[str, Any], ASGIReceive, ASGISend], Awaitable[None]]


def _route_action(*args: Any, **kwargs: Any) -> Callable[[_F], _F]:
    if DRF_AVAILABLE and _drf_action is not None:
        return cast(Callable[[_F], _F], _drf_action(*args, **kwargs))

    def _noop(func: _F) -> _F:
        return func

    return _noop


def _schema_doc(*args: Any, **kwargs: Any) -> Callable[[_F], _F]:
    if SPECTACULAR_AVAILABLE and _spectacular_extend_schema is not None:
        return cast(Callable[[_F], _F], _spectacular_extend_schema(*args, **kwargs))

    def _noop(func: _F) -> _F:
        return func

    return _noop


class ServerSentEventRenderer(_DRFBaseRenderer):
    media_type = "text/event-stream"
    format = "sse"
    charset = "utf-8"

    def render(
        self,
        data: Any,
        accepted_media_type: str | None = None,
        renderer_context: dict[str, Any] | None = None,
    ) -> bytes:
        if isinstance(data, bytes):
            return data
        if isinstance(data, str):
            return data.encode("utf-8")
        return f"data: {json.dumps(data, default=str)}\n\n".encode()


_SerializerBase: Any = _drf_serializers.Serializer if (DRF_AVAILABLE and _drf_serializers is not None) else object


class OnboardingPayloadSerializer(_SerializerBase):
    if DRF_AVAILABLE and _drf_serializers is not None:
        payload = _drf_serializers.DictField(required=False)


_default_service: ZeroFrictionOnboardingService | None = None


def get_default_service() -> ZeroFrictionOnboardingService:
    global _default_service
    if _default_service is None:
        _default_service = ZeroFrictionOnboardingService()
    return _default_service


def _parse_category(raw_category: str | None) -> TemplateCategory | None:
    if not raw_category:
        return None
    try:
        return TemplateCategory(raw_category)
    except ValueError as exc:
        raise OnboardingError(
            f"Unknown template category '{raw_category}'",
            status_code=422,
            error_code=OperationErrorCode.VALIDATION_ERROR,
        ) from exc


class ZeroFrictionImporterViewSet(_DRFViewSet):
    """DRF ViewSet for R07-F19 Zero-Friction Importer & Interactive Templates."""

    serializer_class = OnboardingPayloadSerializer
    authentication_classes: list[Any] = []
    permission_classes: list[Any] = []
    service: ZeroFrictionOnboardingService | None = None

    def _get_service(self) -> ZeroFrictionOnboardingService:
        return self.service or get_default_service()

    def _headers(self) -> dict[str, str]:
        return {
            "X-Feature-Id": FEATURE_ID,
            "X-Canonical-Owner": CANONICAL_OWNER,
        }

    def _json_response(self, payload: Any, *, status_code: int = 200) -> Any:
        if not DRF_AVAILABLE or _DRFResponse is None:
            return {"status_code": status_code, "data": payload, "headers": self._headers()}
        return _DRFResponse(payload, status=status_code, headers=self._headers())

    def _authenticate(self, request: Any) -> Any:
        auth_header = request.META.get("HTTP_AUTHORIZATION") if hasattr(request, "META") else None
        return self._get_service().token_authority.authenticate_header(auth_header)

    def _idempotency_key(self, request: Any) -> str | None:
        if hasattr(request, "META"):
            key = request.META.get("HTTP_IDEMPOTENCY_KEY")
            if isinstance(key, str) and key.strip():
                return key.strip()
        return None

    def _handle(self, handler: Callable[[], tuple[int, Any]]) -> Any:
        try:
            status_code, payload = handler()
            return self._json_response(payload, status_code=status_code)
        except OnboardingError as exc:
            return self._json_response(exc.to_payload(), status_code=exc.status_code)
        except PydanticValidationError as exc:
            return self._json_response(
                {
                    "error": OperationErrorCode.VALIDATION_ERROR.value,
                    "detail": "Request validation failed",
                    "feature_id": FEATURE_ID,
                    "errors": exc.errors(),
                },
                status_code=422,
            )

    @_schema_doc(
        summary="List onboarding progress records for the authenticated tenant",
        responses={200: _OpenApiTypes.OBJECT} if SPECTACULAR_AVAILABLE else None,
        tags=["R07-F19 Onboarding"],
    )
    def list(self, request: Any) -> Any:
        def _op() -> tuple[int, Any]:
            principal = self._authenticate(request)
            records = self._get_service().list_progress(principal)
            return 200, {"feature_id": FEATURE_ID, "items": [rec.model_dump() for rec in records]}

        return self._handle(_op)

    @_schema_doc(
        summary="Start a new zero-friction onboarding session",
        request=_OpenApiTypes.OBJECT if SPECTACULAR_AVAILABLE else None,
        responses={201: _OpenApiTypes.OBJECT} if SPECTACULAR_AVAILABLE else None,
        tags=["R07-F19 Onboarding"],
    )
    def create(self, request: Any) -> Any:
        def _op() -> tuple[int, Any]:
            principal = self._authenticate(request)
            payload = StartOnboardingRequest.model_validate(dict(request.data))
            record = self._get_service().start_onboarding(
                principal,
                payload,
                idempotency_key=self._idempotency_key(request),
            )
            return 201, record.model_dump()

        return self._handle(_op)

    @_schema_doc(
        summary="Retrieve a specific onboarding progress record",
        responses={200: _OpenApiTypes.OBJECT} if SPECTACULAR_AVAILABLE else None,
        tags=["R07-F19 Onboarding"],
    )
    def retrieve(self, request: Any, pk: str | None = None) -> Any:
        def _op() -> tuple[int, Any]:
            principal = self._authenticate(request)
            record = self._get_service().get_progress(principal, str(pk or ""))
            return 200, record.model_dump()

        return self._handle(_op)

    @_schema_doc(
        summary="List interactive starter templates",
        responses={200: _OpenApiTypes.OBJECT} if SPECTACULAR_AVAILABLE else None,
        tags=["R07-F19 Onboarding"],
    )
    @_route_action(detail=False, methods=["get"], url_path="templates")
    def templates(self, request: Any) -> Any:
        def _op() -> tuple[int, Any]:
            principal = self._authenticate(request)
            raw_cat = request.query_params.get("category") if hasattr(request, "query_params") else None
            category = _parse_category(raw_cat)
            return 200, self._get_service().list_templates(principal, category=category)

        return self._handle(_op)

    @_schema_doc(
        summary="Connect and normalize an import source (Markdown, Notion, Confluence, CSV)",
        request=_OpenApiTypes.OBJECT if SPECTACULAR_AVAILABLE else None,
        responses={200: _OpenApiTypes.OBJECT} if SPECTACULAR_AVAILABLE else None,
        tags=["R07-F19 Onboarding"],
    )
    @_route_action(detail=True, methods=["post"], url_path="connect-source")
    def connect_source(self, request: Any, pk: str | None = None) -> Any:
        def _op() -> tuple[int, Any]:
            principal = self._authenticate(request)
            payload = ConnectSourceRequest.model_validate(dict(request.data))
            record = self._get_service().connect_source(
                principal,
                str(pk or ""),
                payload,
                idempotency_key=self._idempotency_key(request),
            )
            return 200, record.model_dump()

        return self._handle(_op)

    @_schema_doc(
        summary="Select and instantiate an interactive starter template",
        request=_OpenApiTypes.OBJECT if SPECTACULAR_AVAILABLE else None,
        responses={200: _OpenApiTypes.OBJECT} if SPECTACULAR_AVAILABLE else None,
        tags=["R07-F19 Onboarding"],
    )
    @_route_action(detail=True, methods=["post"], url_path="select-template")
    def select_template(self, request: Any, pk: str | None = None) -> Any:
        def _op() -> tuple[int, Any]:
            principal = self._authenticate(request)
            payload = SelectTemplateRequest.model_validate(dict(request.data))
            record = self._get_service().select_template(
                principal,
                str(pk or ""),
                payload,
                idempotency_key=self._idempotency_key(request),
            )
            return 200, record.model_dump()

        return self._handle(_op)

    @_schema_doc(
        summary="Execute workspace import merging template and normalized source AST",
        request=_OpenApiTypes.OBJECT if SPECTACULAR_AVAILABLE else None,
        responses={200: _OpenApiTypes.OBJECT} if SPECTACULAR_AVAILABLE else None,
        tags=["R07-F19 Onboarding"],
    )
    @_route_action(detail=True, methods=["post"], url_path="import")
    def execute_import(self, request: Any, pk: str | None = None) -> Any:
        def _op() -> tuple[int, Any]:
            principal = self._authenticate(request)
            payload = ExecuteImportRequest.model_validate(dict(request.data))
            record = self._get_service().execute_import(
                principal,
                str(pk or ""),
                payload,
                idempotency_key=self._idempotency_key(request),
            )
            return 200, record.model_dump()

        return self._handle(_op)

    @_schema_doc(
        summary="Activate the imported onboarding workspace",
        request=_OpenApiTypes.OBJECT if SPECTACULAR_AVAILABLE else None,
        responses={200: _OpenApiTypes.OBJECT} if SPECTACULAR_AVAILABLE else None,
        tags=["R07-F19 Onboarding"],
    )
    @_route_action(detail=True, methods=["post"], url_path="activate")
    def activate(self, request: Any, pk: str | None = None) -> Any:
        def _op() -> tuple[int, Any]:
            principal = self._authenticate(request)
            payload = ActivateWorkspaceRequest.model_validate(dict(request.data))
            record = self._get_service().activate_workspace(
                principal,
                str(pk or ""),
                payload,
                idempotency_key=self._idempotency_key(request),
            )
            return 200, record.model_dump()

        return self._handle(_op)

    @_schema_doc(
        summary="Perform an explicit progressive disclosure stage transition",
        request=_OpenApiTypes.OBJECT if SPECTACULAR_AVAILABLE else None,
        responses={200: _OpenApiTypes.OBJECT} if SPECTACULAR_AVAILABLE else None,
        tags=["R07-F19 Onboarding"],
    )
    @_route_action(detail=True, methods=["post"], url_path="transition")
    def transition(self, request: Any, pk: str | None = None) -> Any:
        def _op() -> tuple[int, Any]:
            principal = self._authenticate(request)
            payload = TransitionRequest.model_validate(dict(request.data))
            record = self._get_service().transition_stage(
                principal,
                str(pk or ""),
                payload,
                idempotency_key=self._idempotency_key(request),
            )
            return 200, record.model_dump()

        return self._handle(_op)

    @_schema_doc(
        summary="Retrieve tamper-evident SHA-256 audit trail for an onboarding record",
        responses={200: _OpenApiTypes.OBJECT} if SPECTACULAR_AVAILABLE else None,
        tags=["R07-F19 Onboarding"],
    )
    @_route_action(detail=True, methods=["get"], url_path="audit")
    def audit(self, request: Any, pk: str | None = None) -> Any:
        def _op() -> tuple[int, Any]:
            principal = self._authenticate(request)
            entries = self._get_service().list_audit_entries(principal, str(pk or ""))
            return 200, {"progress_id": str(pk or ""), "entries": [entry.model_dump() for entry in entries]}

        return self._handle(_op)

    @_schema_doc(
        summary="Verify SHA-256 hash chain integrity of an onboarding audit trail",
        responses={200: _OpenApiTypes.OBJECT} if SPECTACULAR_AVAILABLE else None,
        tags=["R07-F19 Onboarding"],
    )
    @_route_action(detail=True, methods=["get"], url_path="audit/verify")
    def verify_audit(self, request: Any, pk: str | None = None) -> Any:
        def _op() -> tuple[int, Any]:
            principal = self._authenticate(request)
            report = self._get_service().verify_audit_trail(principal, str(pk or ""))
            return 200, report.model_dump()

        return self._handle(_op)

    @_schema_doc(
        summary="Stream CloudEvents 1.0 onboarding events via Server-Sent Events",
        responses={200: _OpenApiTypes.STR} if SPECTACULAR_AVAILABLE else None,
        tags=["R07-F19 Onboarding"],
    )
    @_route_action(
        detail=False,
        methods=["get"],
        url_path="events",
        renderer_classes=[ServerSentEventRenderer],
    )
    def events(self, request: Any) -> Any:
        def _op() -> tuple[int, Any]:
            principal = self._authenticate(request)
            progress_id = request.query_params.get("progress_id") if hasattr(request, "query_params") else None
            stream = self._get_service().format_sse_stream(principal, progress_id=progress_id)
            return 200, stream

        return self._handle(_op)

    @_schema_doc(
        summary="Retrieve OTel-compatible metrics snapshot for R07-F19",
        responses={200: _OpenApiTypes.OBJECT} if SPECTACULAR_AVAILABLE else None,
        tags=["R07-F19 Onboarding"],
    )
    @_route_action(detail=False, methods=["get"], url_path="metrics")
    def metrics(self, request: Any) -> Any:
        def _op() -> tuple[int, Any]:
            principal = self._authenticate(request)
            snapshot = self._get_service().get_metrics_snapshot(principal)
            return 200, snapshot.model_dump()

        return self._handle(_op)


async def _read_asgi_body(receive: ASGIReceive) -> bytes:
    chunks: list[bytes] = []
    while True:
        message = await receive()
        body = message.get("body", b"")
        if isinstance(body, bytes):
            chunks.append(body)
        if not message.get("more_body", False):
            break
    return b"".join(chunks)


async def _send_asgi_response(
    send: ASGISend,
    *,
    status_code: int,
    body: bytes,
    content_type: str = "application/json",
) -> None:
    headers = [
        (b"content-type", content_type.encode("utf-8")),
        (b"x-feature-id", FEATURE_ID.encode("utf-8")),
        (b"x-canonical-owner", CANONICAL_OWNER.encode("utf-8")),
    ]
    await send({"type": "http.response.start", "status": status_code, "headers": headers})
    await send({"type": "http.response.body", "body": body, "more_body": False})


def _extract_asgi_headers(scope: dict[str, Any]) -> dict[str, str]:
    headers: dict[str, str] = {}
    for raw_key, raw_val in scope.get("headers", []):
        if isinstance(raw_key, bytes) and isinstance(raw_val, bytes):
            headers[raw_key.decode("latin-1").lower()] = raw_val.decode("latin-1")
    return headers


def _parse_json_body(raw_body: bytes) -> dict[str, Any]:
    if not raw_body.strip():
        return {}
    try:
        parsed = json.loads(raw_body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise OnboardingError(
            "Invalid JSON request body",
            status_code=400,
            error_code=OperationErrorCode.VALIDATION_ERROR,
        ) from exc
    if not isinstance(parsed, dict):
        raise OnboardingError(
            "JSON request body must be an object",
            status_code=400,
            error_code=OperationErrorCode.VALIDATION_ERROR,
        )
    return parsed


def create_standalone_asgi_app(
    service: ZeroFrictionOnboardingService | None = None,
    *,
    base_path: str = API_ENDPOINT,
) -> ASGIApp:
    """Create a standalone zero-dependency ASGI 3.0 app for R07-F19."""
    svc = service or ZeroFrictionOnboardingService()
    normalized_base = base_path.rstrip("/")

    async def _app(scope: dict[str, Any], receive: ASGIReceive, send: ASGISend) -> None:
        if scope.get("type") != "http":
            return

        method = str(scope.get("method", "GET")).upper()
        raw_path = str(scope.get("path", "")).rstrip("/")
        query_bytes = scope.get("query_string", b"")
        query_str = query_bytes.decode("utf-8") if isinstance(query_bytes, bytes) else str(query_bytes)
        query = parse_qs(query_str)
        headers = _extract_asgi_headers(scope)
        auth_header = headers.get("authorization")
        idempotency_key = headers.get("idempotency-key")

        if raw_path != normalized_base and not raw_path.startswith(f"{normalized_base}/"):
            payload = {
                "error": OperationErrorCode.NOT_FOUND.value,
                "detail": f"Unknown route '{raw_path}'",
                "feature_id": FEATURE_ID,
            }
            await _send_asgi_response(send, status_code=404, body=json.dumps(payload).encode("utf-8"))
            return

        suffix = raw_path[len(normalized_base) :].strip("/")
        segments = [seg for seg in suffix.split("/") if seg]

        try:
            principal = svc.token_authority.authenticate_header(auth_header)

            if not segments and method == "GET":
                records = svc.list_progress(principal)
                data: dict[str, Any] = {
                    "feature_id": FEATURE_ID,
                    "items": [rec.model_dump() for rec in records],
                }
                await _send_asgi_response(send, status_code=200, body=json.dumps(data).encode("utf-8"))
                return

            if not segments and method == "POST":
                body_dict = _parse_json_body(await _read_asgi_body(receive))
                req = StartOnboardingRequest.model_validate(body_dict)
                record = svc.start_onboarding(principal, req, idempotency_key=idempotency_key)
                await _send_asgi_response(
                    send,
                    status_code=201,
                    body=record.model_dump_json().encode("utf-8"),
                )
                return

            if segments == ["templates"] and method == "GET":
                raw_cat = query.get("category", [None])[0]
                category = _parse_category(raw_cat)
                tpl_resp = svc.list_templates(principal, category=category)
                await _send_asgi_response(send, status_code=200, body=json.dumps(tpl_resp).encode("utf-8"))
                return

            if segments == ["metrics"] and method == "GET":
                snapshot = svc.get_metrics_snapshot(principal)
                await _send_asgi_response(
                    send,
                    status_code=200,
                    body=snapshot.model_dump_json().encode("utf-8"),
                )
                return

            if segments == ["events"] and method == "GET":
                progress_filter = query.get("progress_id", [None])[0]
                sse_text = svc.format_sse_stream(principal, progress_id=progress_filter)
                await _send_asgi_response(
                    send,
                    status_code=200,
                    body=sse_text.encode("utf-8"),
                    content_type="text/event-stream; charset=utf-8",
                )
                return

            if len(segments) == 1 and method == "GET":
                record = svc.get_progress(principal, segments[0])
                await _send_asgi_response(
                    send,
                    status_code=200,
                    body=record.model_dump_json().encode("utf-8"),
                )
                return

            if len(segments) == 2 and segments[1] == "connect-source" and method == "POST":
                body_dict = _parse_json_body(await _read_asgi_body(receive))
                connect_req = ConnectSourceRequest.model_validate(body_dict)
                record = svc.connect_source(
                    principal,
                    segments[0],
                    connect_req,
                    idempotency_key=idempotency_key,
                )
                await _send_asgi_response(
                    send,
                    status_code=200,
                    body=record.model_dump_json().encode("utf-8"),
                )
                return

            if len(segments) == 2 and segments[1] == "select-template" and method == "POST":
                body_dict = _parse_json_body(await _read_asgi_body(receive))
                select_req = SelectTemplateRequest.model_validate(body_dict)
                record = svc.select_template(
                    principal,
                    segments[0],
                    select_req,
                    idempotency_key=idempotency_key,
                )
                await _send_asgi_response(
                    send,
                    status_code=200,
                    body=record.model_dump_json().encode("utf-8"),
                )
                return

            if len(segments) == 2 and segments[1] == "import" and method == "POST":
                body_dict = _parse_json_body(await _read_asgi_body(receive))
                import_req = ExecuteImportRequest.model_validate(body_dict)
                record = svc.execute_import(
                    principal,
                    segments[0],
                    import_req,
                    idempotency_key=idempotency_key,
                )
                await _send_asgi_response(
                    send,
                    status_code=200,
                    body=record.model_dump_json().encode("utf-8"),
                )
                return

            if len(segments) == 2 and segments[1] == "activate" and method == "POST":
                body_dict = _parse_json_body(await _read_asgi_body(receive))
                activate_req = ActivateWorkspaceRequest.model_validate(body_dict)
                record = svc.activate_workspace(
                    principal,
                    segments[0],
                    activate_req,
                    idempotency_key=idempotency_key,
                )
                await _send_asgi_response(
                    send,
                    status_code=200,
                    body=record.model_dump_json().encode("utf-8"),
                )
                return

            if len(segments) == 2 and segments[1] == "transition" and method == "POST":
                body_dict = _parse_json_body(await _read_asgi_body(receive))
                transition_req = TransitionRequest.model_validate(body_dict)
                record = svc.transition_stage(
                    principal,
                    segments[0],
                    transition_req,
                    idempotency_key=idempotency_key,
                )
                await _send_asgi_response(
                    send,
                    status_code=200,
                    body=record.model_dump_json().encode("utf-8"),
                )
                return

            if len(segments) == 2 and segments[1] == "audit" and method == "GET":
                entries = svc.list_audit_entries(principal, segments[0])
                audit_payload = {
                    "progress_id": segments[0],
                    "entries": [entry.model_dump() for entry in entries],
                }
                await _send_asgi_response(
                    send,
                    status_code=200,
                    body=json.dumps(audit_payload).encode("utf-8"),
                )
                return

            if len(segments) == 3 and segments[1] == "audit" and segments[2] == "verify" and method == "GET":
                report = svc.verify_audit_trail(principal, segments[0])
                await _send_asgi_response(
                    send,
                    status_code=200,
                    body=report.model_dump_json().encode("utf-8"),
                )
                return

            not_found_payload = {
                "error": OperationErrorCode.NOT_FOUND.value,
                "detail": f"No handler for {method} {raw_path}",
                "feature_id": FEATURE_ID,
            }
            await _send_asgi_response(
                send,
                status_code=404,
                body=json.dumps(not_found_payload).encode("utf-8"),
            )
        except OnboardingError as exc:
            await _send_asgi_response(
                send,
                status_code=exc.status_code,
                body=json.dumps(exc.to_payload()).encode("utf-8"),
            )
        except PydanticValidationError as exc:
            val_payload = {
                "error": OperationErrorCode.VALIDATION_ERROR.value,
                "detail": "Request validation failed",
                "feature_id": FEATURE_ID,
                "errors": exc.errors(),
            }
            await _send_asgi_response(
                send,
                status_code=422,
                body=json.dumps(val_payload, default=str).encode("utf-8"),
            )

    return _app
