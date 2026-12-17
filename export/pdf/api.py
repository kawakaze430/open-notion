"""DRF ViewSet, drf-spectacular schema, SSE renderer, and standalone ASGI app for R07-F24."""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from typing import Any, TypeVar
from urllib.parse import parse_qs

from pydantic import ValidationError as PydanticValidationError

from .contracts import CONTRACT_ID, ENDPOINT_PATH, FEATURE_ID, PdfExportError, PdfExportRequest
from .r01_deterministic_pdf_branded_report_export_service import R01PdfExportService

try:
    from django.core.exceptions import ImproperlyConfigured as _DjangoImproperlyConfigured

    _DRF_IMPORT_ERRORS: tuple[type[BaseException], ...] = (ImportError, _DjangoImproperlyConfigured)
except ImportError:
    _DRF_IMPORT_ERRORS = (ImportError,)

_HttpResponse: Any = None
_drf_renderers: Any = None
_drf_serializers: Any = None
_drf_viewsets: Any = None
_drf_action_raw: Any = None
_DrfResponse: Any = None

try:
    from django.conf import settings as _django_settings
    from django.core.exceptions import ImproperlyConfigured

    if not _django_settings.configured:
        raise ImproperlyConfigured("Django settings are not configured")

    from django.http import HttpResponse

    from rest_framework import renderers, serializers, viewsets
    from rest_framework.decorators import action
    from rest_framework.response import Response

    _HttpResponse = HttpResponse
    _drf_renderers = renderers
    _drf_serializers = serializers
    _drf_viewsets = viewsets
    _drf_action_raw = action
    _DrfResponse = Response
    DRF_AVAILABLE = True
except _DRF_IMPORT_ERRORS:
    DRF_AVAILABLE = False

_extend_schema_raw: Any = None
_OpenApiParameter: Any = None
_OpenApiResponse: Any = None

try:
    from django.conf import settings as _django_settings
    from django.core.exceptions import ImproperlyConfigured

    if not _django_settings.configured:
        raise ImproperlyConfigured("Django settings are not configured")

    from drf_spectacular.utils import OpenApiParameter, OpenApiResponse, extend_schema

    _extend_schema_raw = extend_schema
    _OpenApiParameter = OpenApiParameter
    _OpenApiResponse = OpenApiResponse
    SPECTACULAR_AVAILABLE = True
except _DRF_IMPORT_ERRORS:
    SPECTACULAR_AVAILABLE = False

_F = TypeVar("_F", bound=Callable[..., Any])

AsgiReceive = Callable[[], Awaitable[dict[str, Any]]]
AsgiSend = Callable[[dict[str, Any]], Awaitable[None]]
AsgiApp = Callable[[dict[str, Any], AsgiReceive, AsgiSend], Awaitable[None]]

_DEFAULT_SERVICE: R01PdfExportService | None = None


def get_default_service() -> R01PdfExportService:
    """Return a lazily initialized singleton service for default DRF/ASGI wiring."""
    global _DEFAULT_SERVICE
    if _DEFAULT_SERVICE is None:
        _DEFAULT_SERVICE = R01PdfExportService()
    return _DEFAULT_SERVICE


def _noop_decorator(*_args: Any, **_kwargs: Any) -> Callable[[_F], _F]:
    def _wrap(func: _F) -> _F:
        return func

    return _wrap


def _drf_field(field_name: str, *args: Any, **kwargs: Any) -> Any:
    if DRF_AVAILABLE:
        return getattr(_drf_serializers, field_name)(*args, **kwargs)
    return None


_drf_action: Any = _drf_action_raw if DRF_AVAILABLE else _noop_decorator
_extend_schema: Any = _extend_schema_raw if SPECTACULAR_AVAILABLE else _noop_decorator
_RendererBase: type[Any] = _drf_renderers.BaseRenderer if DRF_AVAILABLE else object
_ViewSetBase: type[Any] = _drf_viewsets.ViewSet if DRF_AVAILABLE else object
_SerializerBase: type[Any] = _drf_serializers.Serializer if DRF_AVAILABLE else object


class ServerSentEventRenderer(_RendererBase):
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
        """Render SSE frame list, string, or JSON payload as UTF-8 event-stream bytes."""
        del accepted_media_type, renderer_context
        if data is None:
            return b""
        if isinstance(data, bytes):
            return data
        if isinstance(data, str):
            return data.encode("utf-8")
        if isinstance(data, list):
            return "".join(str(item) for item in data).encode("utf-8")
        return f"data: {json.dumps(data)}\n\n".encode()


class PdfExportRequestSerializer(_SerializerBase):
    """OpenAPI request schema serializer for R07-F24 PDF export creation."""

    document_id = _drf_field("CharField", max_length=128)
    title = _drf_field("CharField", max_length=256)
    template_id = _drf_field("CharField", max_length=128, required=False, default="executive-report-v1")
    ast = _drf_field("ListField", child=_drf_field("DictField"))
    branding = _drf_field("DictField", required=False)
    options = _drf_field("DictField", required=False)
    metadata = _drf_field("DictField", required=False)


class ExportJobResponseSerializer(_SerializerBase):
    """OpenAPI response schema serializer for an export job record."""

    job_id = _drf_field("CharField")
    tenant_id = _drf_field("CharField")
    document_id = _drf_field("CharField")
    title = _drf_field("CharField")
    status = _drf_field("CharField")
    pdf_sha256 = _drf_field("CharField")
    html_sha256 = _drf_field("CharField")
    ast_canonical_sha256 = _drf_field("CharField")
    pdf_size_bytes = _drf_field("IntegerField")
    page_count = _drf_field("IntegerField")
    conformance = _drf_field("CharField")
    renderer_mode = _drf_field("CharField")
    render_duration_ms = _drf_field("FloatField")
    sla_met = _drf_field("BooleanField")
    created_at = _drf_field("CharField")


class AuditVerificationSerializer(_SerializerBase):
    """OpenAPI response schema serializer for audit chain verification."""

    tenant_id = _drf_field("CharField")
    valid = _drf_field("BooleanField")
    total_entries = _drf_field("IntegerField")
    verified_entries = _drf_field("IntegerField")
    broken_at_seq = _drf_field("IntegerField", allow_null=True, required=False)
    reason = _drf_field("CharField", allow_null=True, required=False)


class OtelMetricsSerializer(_SerializerBase):
    """OpenAPI response schema serializer for OTel metrics snapshot."""

    feature_id = _drf_field("CharField")
    contract_id = _drf_field("CharField")
    total_exports = _drf_field("IntegerField")
    completed_exports = _drf_field("IntegerField")
    degraded_exports = _drf_field("IntegerField")
    failed_exports = _drf_field("IntegerField")
    idempotent_replays = _drf_field("IntegerField")
    idempotency_conflicts = _drf_field("IntegerField")
    tenant_idor_blocks = _drf_field("IntegerField")
    render_p50_ms = _drf_field("FloatField")
    render_p95_ms = _drf_field("FloatField")
    sla_target_p95_ms = _drf_field("FloatField")
    sla_compliance_ratio = _drf_field("FloatField")
    renderer_mode = _drf_field("CharField")


def _extract_drf_header(request: Any, header_name: str, meta_key: str) -> str | None:
    headers = getattr(request, "headers", None)
    if headers is not None:
        val = headers.get(header_name)
        if isinstance(val, str) and val:
            return val
    meta = getattr(request, "META", None)
    if isinstance(meta, dict):
        raw = meta.get(meta_key)
        if isinstance(raw, str) and raw:
            return raw
    return None


class R01PdfExportViewSet(_ViewSetBase):
    renderer_classes = [_drf_renderers.JSONRenderer, ServerSentEventRenderer] if DRF_AVAILABLE else []
    """DRF ViewSet implementing R07-F24 deterministic PDF/A branded report export."""

    serializer_class = ExportJobResponseSerializer
    service: R01PdfExportService | None = None
    authentication_classes: list[Any] = []
    permission_classes: list[Any] = []

    def _service(self) -> R01PdfExportService:
        return self.service if self.service is not None else get_default_service()

    def _authenticate(self, request: Any) -> Any:
        auth_header = _extract_drf_header(request, "Authorization", "HTTP_AUTHORIZATION")
        return self._service().authenticator.authenticate_authorization_header(auth_header)

    def _error_response(self, exc: PdfExportError) -> Any:
        return _DrfResponse(exc.to_dict(), status=exc.status_code)

    @_extend_schema(
        summary="Create deterministic PDF/A branded report export",
        request=PdfExportRequestSerializer,
        responses={201: ExportJobResponseSerializer, 200: ExportJobResponseSerializer},
        parameters=(
            [_OpenApiParameter(name="Idempotency-Key", location="header", required=False, type=str)]
            if SPECTACULAR_AVAILABLE
            else []
        ),
    )
    def create(self, request: Any) -> Any:
        """POST /: Render deterministic PDF/A export with idempotency support."""
        try:
            principal = self._authenticate(request)
            payload = PdfExportRequest.model_validate(request.data)
            idem_key = _extract_drf_header(request, "Idempotency-Key", "HTTP_IDEMPOTENCY_KEY")
            job, cloudevent, is_replay = self._service().create_export(
                principal,
                payload,
                idempotency_key=idem_key,
            )
            body = job.model_dump(mode="json")
            body["cloudevent"] = cloudevent.model_dump(mode="json")
            body["idempotent_replay"] = is_replay
            resp = _DrfResponse(body, status=200 if is_replay else 201)
            resp["X-Idempotent-Replay"] = "true" if is_replay else "false"
            resp["X-Pdf-Sha256"] = job.pdf_sha256
            resp["X-Feature-Id"] = FEATURE_ID
            return resp
        except PdfExportError as exc:
            return self._error_response(exc)
        except PydanticValidationError as exc:
            return _DrfResponse({"error": "validation_error", "details": exc.errors()}, status=422)

    @_extend_schema(
        summary="List tenant PDF export jobs",
        responses={200: ExportJobResponseSerializer(many=True)} if DRF_AVAILABLE else {},
    )
    def list(self, request: Any) -> Any:
        """GET /: List export jobs scoped to the authenticated tenant."""
        try:
            principal = self._authenticate(request)
            limit = int(request.query_params.get("limit", 50))
            offset = int(request.query_params.get("offset", 0))
            jobs = self._service().list_exports(principal, limit=limit, offset=offset)
            return _DrfResponse(
                {"results": [job.model_dump(mode="json") for job in jobs], "count": len(jobs)},
                status=200,
            )
        except PdfExportError as exc:
            return self._error_response(exc)

    @_extend_schema(summary="Retrieve a single PDF export job", responses={200: ExportJobResponseSerializer})
    def retrieve(self, request: Any, pk: str | None = None) -> Any:
        """GET /<pk>/: Retrieve an export job with strict tenant isolation."""
        try:
            principal = self._authenticate(request)
            job = self._service().get_export(principal, str(pk or ""))
            return _DrfResponse(job.model_dump(mode="json"), status=200)
        except PdfExportError as exc:
            return self._error_response(exc)

    @_extend_schema(
        summary="Download rendered PDF/A binary bytes",
        responses={200: _OpenApiResponse(description="PDF/A binary document")} if SPECTACULAR_AVAILABLE else {},
    )
    @_drf_action(detail=True, methods=["get"], url_path="download")
    def download(self, request: Any, pk: str | None = None) -> Any:
        """GET /<pk>/download/: Return raw PDF/A bytes."""
        try:
            principal = self._authenticate(request)
            pdf_bytes, job = self._service().download_pdf_bytes(principal, str(pk or ""))
            response = _HttpResponse(pdf_bytes, content_type="application/pdf", status=200)
            response["Content-Disposition"] = f'inline; filename="{job.job_id}.pdf"'
            response["X-Pdf-Sha256"] = job.pdf_sha256
            return response
        except PdfExportError as exc:
            return self._error_response(exc)

    @_extend_schema(
        summary="Stream export CloudEvents over SSE",
        responses={200: _OpenApiResponse(description="Server-Sent Events stream")} if SPECTACULAR_AVAILABLE else {},
    )
    @_drf_action(detail=True, methods=["get"], url_path="stream", renderer_classes=[ServerSentEventRenderer])
    def stream(self, request: Any, pk: str | None = None) -> Any:
        """GET /<pk>/stream/: Stream CloudEvents 1.0 frames as text/event-stream."""
        try:
            principal = self._authenticate(request)
            frames = self._service().stream_export_sse_events(principal, str(pk or ""))
            return _DrfResponse(frames, status=200, content_type="text/event-stream")
        except PdfExportError as exc:
            return self._error_response(exc)

    @_extend_schema(summary="Verify SHA-256 hash-chained audit trail", responses={200: AuditVerificationSerializer})
    @_drf_action(detail=False, methods=["get"], url_path="audit/verify")
    def audit_verify(self, request: Any) -> Any:
        """GET /audit/verify/: Verify integrity of the tenant's hash-chained audit trail."""
        try:
            principal = self._authenticate(request)
            result = self._service().verify_audit_trail(principal)
            return _DrfResponse(result.model_dump(mode="json"), status=200)
        except PdfExportError as exc:
            return self._error_response(exc)

    @_extend_schema(summary="Fetch OTel-compatible metrics snapshot", responses={200: OtelMetricsSerializer})
    @_drf_action(detail=False, methods=["get"], url_path="metrics")
    def metrics(self, request: Any) -> Any:
        """GET /metrics/: Return OpenTelemetry-compatible export metrics and SLA health."""
        try:
            principal = self._authenticate(request)
            snapshot = self._service().get_metrics_snapshot(principal)
            return _DrfResponse(snapshot.model_dump(mode="json"), status=200)
        except PdfExportError as exc:
            return self._error_response(exc)

    @_extend_schema(summary="Service readiness and contract metadata")
    @_drf_action(detail=False, methods=["get"], url_path="health")
    def health(self, request: Any) -> Any:
        """GET /health/: Return feature health and contract metadata."""
        del request
        return _DrfResponse(self._service().health_payload(), status=200)


async def _read_asgi_body(receive: AsgiReceive) -> bytes:
    chunks: list[bytes] = []
    while True:
        message = await receive()
        body = message.get("body", b"")
        if isinstance(body, (bytes, bytearray)):
            chunks.append(bytes(body))
        if not message.get("more_body", False):
            break
    return b"".join(chunks)


async def _send_asgi_bytes(
    send: AsgiSend,
    status_code: int,
    body: bytes,
    *,
    content_type: str,
    extra_headers: list[tuple[bytes, bytes]] | None = None,
) -> None:
    headers: list[tuple[bytes, bytes]] = [
        (b"content-type", content_type.encode("ascii")),
        (b"content-length", str(len(body)).encode("ascii")),
        (b"x-feature-id", FEATURE_ID.encode("ascii")),
        (b"x-contract-id", CONTRACT_ID.encode("ascii")),
    ]
    if extra_headers:
        headers.extend(extra_headers)
    await send({"type": "http.response.start", "status": status_code, "headers": headers})
    await send({"type": "http.response.body", "body": body, "more_body": False})


async def _send_asgi_json(
    send: AsgiSend,
    status_code: int,
    payload: Any,
    *,
    extra_headers: list[tuple[bytes, bytes]] | None = None,
) -> None:
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    await _send_asgi_bytes(
        send,
        status_code,
        body,
        content_type="application/json; charset=utf-8",
        extra_headers=extra_headers,
    )


def create_standalone_asgi_app(service: R01PdfExportService | None = None) -> AsgiApp:
    """Create a zero-dependency standalone ASGI 3.0 application for R07-F24."""
    resolved_service = service if service is not None else get_default_service()
    base_prefix = ENDPOINT_PATH.rstrip("/")

    async def app(scope: dict[str, Any], receive: AsgiReceive, send: AsgiSend) -> None:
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
        raw_path = str(scope.get("path", "/")).rstrip("/") or "/"
        raw_headers = scope.get("headers", [])
        headers_map: dict[str, str] = {
            bytes(k).decode("latin-1").lower(): bytes(v).decode("latin-1") for k, v in raw_headers
        }
        raw_qs = scope.get("query_string", b"")
        qs_str = raw_qs.decode("latin-1") if isinstance(raw_qs, (bytes, bytearray)) else str(raw_qs)
        query_params = parse_qs(qs_str)

        if raw_path != base_prefix and not raw_path.startswith(f"{base_prefix}/"):
            await _send_asgi_json(send, 404, {"error": "not_found", "path": raw_path})
            return

        subpath = raw_path[len(base_prefix) :]

        try:
            if subpath == "/health" and method == "GET":
                await _send_asgi_json(send, 200, resolved_service.health_payload())
                return

            principal = resolved_service.authenticator.authenticate_authorization_header(
                headers_map.get("authorization")
            )

            if subpath == "" and method == "POST":
                body_bytes = await _read_asgi_body(receive)
                try:
                    raw_data = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    await _send_asgi_json(send, 400, {"error": "invalid_json", "message": str(exc)})
                    return
                export_req = PdfExportRequest.model_validate(raw_data)
                idem_key = headers_map.get("idempotency-key")
                job, cloudevent, is_replay = resolved_service.create_export(
                    principal,
                    export_req,
                    idempotency_key=idem_key,
                )
                resp_payload = job.model_dump(mode="json")
                resp_payload["cloudevent"] = cloudevent.model_dump(mode="json")
                resp_payload["idempotent_replay"] = is_replay
                await _send_asgi_json(
                    send,
                    200 if is_replay else 201,
                    resp_payload,
                    extra_headers=[
                        (b"x-idempotent-replay", b"true" if is_replay else b"false"),
                        (b"x-pdf-sha256", job.pdf_sha256.encode("ascii")),
                    ],
                )
                return

            if subpath == "" and method == "GET":
                limit = int(query_params.get("limit", ["50"])[0])
                offset = int(query_params.get("offset", ["0"])[0])
                jobs = resolved_service.list_exports(principal, limit=limit, offset=offset)
                await _send_asgi_json(
                    send,
                    200,
                    {"results": [job.model_dump(mode="json") for job in jobs], "count": len(jobs)},
                )
                return

            if subpath == "/audit/verify" and method == "GET":
                result = resolved_service.verify_audit_trail(principal)
                await _send_asgi_json(send, 200, result.model_dump(mode="json"))
                return

            if subpath == "/audit/entries" and method == "GET":
                entries = resolved_service.list_audit_entries(principal)
                await _send_asgi_json(
                    send,
                    200,
                    {"results": [entry.model_dump(mode="json") for entry in entries], "count": len(entries)},
                )
                return

            if subpath == "/metrics" and method == "GET":
                snapshot = resolved_service.get_metrics_snapshot(principal)
                await _send_asgi_json(send, 200, snapshot.model_dump(mode="json"))
                return

            segments = [seg for seg in subpath.split("/") if seg]
            if len(segments) == 1 and method == "GET":
                job = resolved_service.get_export(principal, segments[0])
                await _send_asgi_json(send, 200, job.model_dump(mode="json"))
                return

            if len(segments) == 2 and segments[1] == "download" and method == "GET":
                pdf_bytes, job = resolved_service.download_pdf_bytes(principal, segments[0])
                await _send_asgi_bytes(
                    send,
                    200,
                    pdf_bytes,
                    content_type="application/pdf",
                    extra_headers=[
                        (b"content-disposition", f'inline; filename="{job.job_id}.pdf"'.encode("ascii")),
                        (b"x-pdf-sha256", job.pdf_sha256.encode("ascii")),
                    ],
                )
                return

            if len(segments) == 2 and segments[1] == "stream" and method == "GET":
                frames = resolved_service.stream_export_sse_events(principal, segments[0])
                sse_bytes = "".join(frames).encode("utf-8")
                await _send_asgi_bytes(
                    send,
                    200,
                    sse_bytes,
                    content_type="text/event-stream; charset=utf-8",
                    extra_headers=[(b"cache-control", b"no-cache")],
                )
                return

            await _send_asgi_json(send, 405, {"error": "method_not_allowed", "method": method, "path": raw_path})
        except PdfExportError as exc:
            await _send_asgi_json(send, exc.status_code, exc.to_dict())
        except PydanticValidationError as exc:
            await _send_asgi_json(send, 422, {"error": "validation_error", "details": exc.errors()})

    return app
