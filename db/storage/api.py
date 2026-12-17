from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import parse_qs

from pydantic import ValidationError

from .auth import (
    DEFAULT_TOKEN_SECRET,
    AuthenticationError,
    AuthorizationError,
    Principal,
    TenantIsolationError,
    verify_bearer_token,
)
from .contracts import ENDPOINT_PATH
from .postgres_object_store_partitioning_backup_schema import (
    IdempotencyConflictError,
    IntegrityVerificationError,
    PartitionBackupRequest,
    PartitionBackupUpdateRequest,
    ReadSLAViolationError,
    RecordNotFoundError,
)
from .postgres_object_store_partitioning_backup_service import PartitionBackupService

_DRF_IMPORT_ERRORS: tuple[type[BaseException], ...]
try:
    from django.core.exceptions import ImproperlyConfigured as _DjangoImproperlyConfigured

    _DRF_IMPORT_ERRORS = (ImportError, _DjangoImproperlyConfigured)
except ImportError:  # pragma: no cover
    _DRF_IMPORT_ERRORS = (ImportError,)

DRF_AVAILABLE: bool = False
SPECTACULAR_AVAILABLE: bool = False

try:
    from django.conf import settings as _django_settings
    from django.core.exceptions import ImproperlyConfigured
    from django.http import HttpResponse, StreamingHttpResponse

    from rest_framework import serializers, status, viewsets
    from rest_framework.decorators import action
    from rest_framework.renderers import BaseRenderer, JSONRenderer
    from rest_framework.request import Request
    from rest_framework.response import Response

    if not _django_settings.configured:
        raise ImproperlyConfigured("Django settings are not configured")
    DRF_AVAILABLE = True
except _DRF_IMPORT_ERRORS:  # pragma: no cover
    DRF_AVAILABLE = False

try:
    from django.conf import settings as _django_settings_spec
    from django.core.exceptions import ImproperlyConfigured as _SpecImproperlyConfigured

    from drf_spectacular.utils import OpenApiParameter, extend_schema

    if not _django_settings_spec.configured:
        raise _SpecImproperlyConfigured("Django settings are not configured")
    SPECTACULAR_AVAILABLE = True
except _DRF_IMPORT_ERRORS:  # pragma: no cover
    SPECTACULAR_AVAILABLE = False


_DEFAULT_SERVICE: PartitionBackupService = PartitionBackupService()


def get_default_service() -> PartitionBackupService:
    """Return the module-level default PartitionBackupService instance."""
    return _DEFAULT_SERVICE


def set_default_service(service: PartitionBackupService) -> None:
    """Replace the module-level default PartitionBackupService (useful for testing/DI)."""
    global _DEFAULT_SERVICE  # noqa: PLW0603
    _DEFAULT_SERVICE = service


def map_exception_to_http(exc: Exception) -> tuple[int, dict[str, Any]]:
    """Map R07-F17 auth/domain/validation exceptions to deterministic HTTP status codes and payloads."""
    if isinstance(exc, AuthenticationError):
        return (401, {"error_code": "authentication_failed", "detail": str(exc)})
    if isinstance(exc, TenantIsolationError):
        return (403, {"error_code": "tenant_isolation_violation", "detail": str(exc)})
    if isinstance(exc, AuthorizationError):
        return (403, {"error_code": "forbidden", "detail": str(exc)})
    if isinstance(exc, RecordNotFoundError):
        return (404, {"error_code": "not_found", "detail": str(exc)})
    if isinstance(exc, IdempotencyConflictError):
        return (409, {"error_code": "idempotency_conflict", "detail": str(exc)})
    if isinstance(exc, ReadSLAViolationError):
        return (422, {"error_code": "read_sla_violation", "detail": str(exc)})
    if isinstance(exc, IntegrityVerificationError):
        return (422, {"error_code": "integrity_verification_failed", "detail": str(exc)})
    if isinstance(exc, ValidationError):
        return (400, {"error_code": "validation_error", "detail": exc.errors()})
    if isinstance(exc, ValueError):
        return (400, {"error_code": "bad_request", "detail": str(exc)})
    return (500, {"error_code": "internal_error", "detail": str(exc)})


if DRF_AVAILABLE:

    class ServerSentEventRenderer(BaseRenderer):
        """DRF renderer emitting UTF-8 Server-Sent Events (text/event-stream)."""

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
                return data.encode(self.charset)
            return f"data: {json.dumps(data, sort_keys=True, default=str)}\n\n".encode(self.charset)

    class PartitionBackupRequestSerializer(serializers.Serializer):
        table_name = serializers.CharField(max_length=63)
        tenant_id = serializers.CharField(required=False, allow_null=True, max_length=128)
        hash_algorithm = serializers.ChoiceField(choices=["crc32", "sha256"], default="sha256")
        hash_bucket_count = serializers.IntegerField(default=32, min_value=1, max_value=256)
        time_granularity = serializers.ChoiceField(choices=["monthly", "daily"], default="monthly")
        window_start = serializers.DateField()
        window_end = serializers.DateField()
        total_rows = serializers.IntegerField(default=50_000_000, min_value=1)
        index_strategy = serializers.ChoiceField(
            choices=["btree", "btree_covering", "brin"],
            default="btree_covering",
        )
        cache_hit_ratio = serializers.FloatField(default=0.95, min_value=0.0, max_value=1.0)
        backup_mode = serializers.ChoiceField(
            choices=["pitr_continuous", "s3_snapshot", "hybrid_pitr_s3"],
            default="hybrid_pitr_s3",
        )
        s3_bucket = serializers.CharField(default="strataiq-r07-backups", max_length=63)
        s3_prefix = serializers.CharField(default="open_notion/pg_snapshots", max_length=128)
        pitr_retention_days = serializers.IntegerField(default=35, min_value=1, max_value=3650)
        enforce_read_sla = serializers.BooleanField(default=True)
        pruning_query = serializers.DictField(required=False, allow_null=True)
        metadata = serializers.DictField(required=False, default=dict)

    class PartitionBackupUpdateSerializer(serializers.Serializer):
        pitr_retention_days = serializers.IntegerField(required=False, min_value=1, max_value=3650)
        cache_hit_ratio = serializers.FloatField(required=False, min_value=0.0, max_value=1.0)
        index_strategy = serializers.ChoiceField(
            choices=["btree", "btree_covering", "brin"],
            required=False,
        )
        enforce_read_sla = serializers.BooleanField(required=False)
        pruning_query = serializers.DictField(required=False, allow_null=True)
        trigger_backup_refresh = serializers.BooleanField(required=False, default=False)
        metadata = serializers.DictField(required=False)

    class PartitionCatalogRecordSerializer(serializers.Serializer):
        record_id = serializers.CharField()
        tenant_id = serializers.CharField()
        table_name = serializers.CharField()
        status = serializers.CharField()
        hash_algorithm = serializers.CharField()
        hash_bucket_count = serializers.IntegerField()
        tenant_hash_bucket = serializers.IntegerField()
        time_granularity = serializers.CharField()
        window_start = serializers.DateField()
        window_end = serializers.DateField()
        total_rows = serializers.IntegerField()
        storage_backend = serializers.CharField()
        degraded_mode = serializers.BooleanField()
        idempotent_replay = serializers.BooleanField()
        audit_head_hash = serializers.CharField()
        read_sla = serializers.DictField()
        pruning_summary = serializers.DictField()
        backup_manifest = serializers.DictField()

    class VerificationReportSerializer(serializers.Serializer):
        record_id = serializers.CharField()
        tenant_id = serializers.CharField()
        verified_at = serializers.CharField()
        valid = serializers.BooleanField()
        audit_chain_valid = serializers.BooleanField()
        backup_checksum_valid = serializers.BooleanField()
        pitr_restorable = serializers.BooleanField()
        checked_entries = serializers.IntegerField()
        tampered_indices = serializers.ListField(child=serializers.IntegerField())
        expected_checksum_sha256 = serializers.CharField()
        observed_checksum_sha256 = serializers.CharField(allow_null=True)
        details = serializers.ListField(child=serializers.CharField())

    class HealthResponseSerializer(serializers.Serializer):
        status = serializers.CharField()
        feature_id = serializers.CharField()
        contract_version = serializers.CharField()
        storage_backend = serializers.CharField()
        degraded_mode = serializers.BooleanField()
        fallback_reason = serializers.CharField(allow_null=True)
        metrics = serializers.DictField()

    def _schema_decorator(**kwargs: Any) -> Callable[[Any], Any]:
        if SPECTACULAR_AVAILABLE:
            return extend_schema(**kwargs)
        return lambda fn: fn

    class PartitionBackupViewSet(viewsets.ViewSet):
        """DRF ViewSet for R07-F17 Postgres/Object-Store Partitioning & Backup."""

        authentication_classes: list[Any] = []
        permission_classes: list[Any] = []
        renderer_classes = [JSONRenderer, ServerSentEventRenderer]
        lookup_field = "record_id"
        serializer_class = PartitionCatalogRecordSerializer
        token_secret: str = DEFAULT_TOKEN_SECRET
        service: PartitionBackupService | None = None

        def _get_service(self) -> PartitionBackupService:
            return self.service if self.service is not None else get_default_service()

        def _authenticate(self, request: Request) -> Principal:
            auth_header = request.META.get("HTTP_AUTHORIZATION", "")
            return verify_bearer_token(str(auth_header), secret=self.token_secret)

        @staticmethod
        def _wants_sse(request: Request) -> bool:
            accept = str(request.META.get("HTTP_ACCEPT", ""))
            stream_param = str(request.query_params.get("stream", "")).lower()
            return "text/event-stream" in accept or stream_param in {"1", "true", "yes"}

        @_schema_decorator(
            summary="List partition & backup catalog records",
            responses={200: PartitionCatalogRecordSerializer(many=True)},
            parameters=(
                [OpenApiParameter(name="stream", type=bool, required=False)] if SPECTACULAR_AVAILABLE else None
            ),
        )
        def list(self, request: Request) -> HttpResponse | Response:
            try:
                principal = self._authenticate(request)
                svc = self._get_service()
                if self._wants_sse(request):
                    stream = svc.stream_cloudevents_sse(principal)
                    return StreamingHttpResponse(stream, content_type="text/event-stream; charset=utf-8")
                records = svc.list_records(principal)
                return Response([r.model_dump(mode="json") for r in records], status=status.HTTP_200_OK)
            except Exception as exc:
                code, body = map_exception_to_http(exc)
                return Response(body, status=code)

        @_schema_decorator(
            summary="Plan and apply Postgres partition layout and PITR/S3 snapshot backup",
            request=PartitionBackupRequestSerializer,
            responses={200: PartitionCatalogRecordSerializer, 201: PartitionCatalogRecordSerializer},
        )
        def create(self, request: Request) -> HttpResponse | Response:
            try:
                principal = self._authenticate(request)
                svc = self._get_service()
                payload = PartitionBackupRequest.model_validate(request.data)
                idem_key = request.META.get("HTTP_IDEMPOTENCY_KEY")
                record = svc.create_partition_backup_plan(
                    principal,
                    payload,
                    idempotency_key=str(idem_key) if idem_key else None,
                )
                if self._wants_sse(request):
                    event_str = svc.format_sse_event(svc.build_cloudevent(record, action="partition_backup.created"))
                    return HttpResponse(event_str, content_type="text/event-stream; charset=utf-8", status=201)
                http_status = status.HTTP_200_OK if record.idempotent_replay else status.HTTP_201_CREATED
                return Response(record.model_dump(mode="json"), status=http_status)
            except Exception as exc:
                code, body = map_exception_to_http(exc)
                return Response(body, status=code)

        @_schema_decorator(
            summary="Retrieve a partition & backup catalog record",
            responses={200: PartitionCatalogRecordSerializer},
        )
        def retrieve(self, request: Request, record_id: str = "") -> HttpResponse | Response:
            try:
                principal = self._authenticate(request)
                svc = self._get_service()
                if self._wants_sse(request):
                    stream = svc.stream_cloudevents_sse(principal, record_id=record_id)
                    return StreamingHttpResponse(stream, content_type="text/event-stream; charset=utf-8")
                record = svc.get_record(principal, record_id)
                return Response(record.model_dump(mode="json"), status=status.HTTP_200_OK)
            except Exception as exc:
                code, body = map_exception_to_http(exc)
                return Response(body, status=code)

        @_schema_decorator(
            summary="Update retention, pruning query, or refresh backup snapshot",
            request=PartitionBackupUpdateSerializer,
            responses={200: PartitionCatalogRecordSerializer},
        )
        def partial_update(self, request: Request, record_id: str = "") -> Response:
            try:
                principal = self._authenticate(request)
                svc = self._get_service()
                update_req = PartitionBackupUpdateRequest.model_validate(request.data)
                updated = svc.update_record(principal, record_id, update_req)
                return Response(updated.model_dump(mode="json"), status=status.HTTP_200_OK)
            except Exception as exc:
                code, body = map_exception_to_http(exc)
                return Response(body, status=code)

        @_schema_decorator(
            summary="Delete a partition & backup catalog record",
            responses={204: None},
        )
        def destroy(self, request: Request, record_id: str = "") -> Response:
            try:
                principal = self._authenticate(request)
                svc = self._get_service()
                svc.delete_record(principal, record_id)
                return Response(status=status.HTTP_204_NO_CONTENT)
            except Exception as exc:
                code, body = map_exception_to_http(exc)
                return Response(body, status=code)

        @_schema_decorator(
            summary="Verify SHA-256 audit hash chain and S3/PITR backup checksum integrity",
            responses={200: VerificationReportSerializer},
        )
        @action(detail=True, methods=["get", "post"], url_path="verify")
        def verify(self, request: Request, record_id: str = "") -> Response:
            try:
                principal = self._authenticate(request)
                svc = self._get_service()
                report = svc.verify_record_integrity(principal, record_id)
                return Response(report.model_dump(mode="json"), status=status.HTTP_200_OK)
            except Exception as exc:
                code, body = map_exception_to_http(exc)
                return Response(body, status=code)

        @_schema_decorator(
            summary="Health check and OpenTelemetry metrics snapshot",
            responses={200: HealthResponseSerializer},
        )
        @action(detail=False, methods=["get"], url_path="healthz")
        def healthz(self, request: Request) -> Response:
            svc = self._get_service()
            health = svc.health_snapshot()
            return Response(health.model_dump(mode="json"), status=status.HTTP_200_OK)

else:  # pragma: no cover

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
            if isinstance(data, bytes):
                return data
            if isinstance(data, str):
                return data.encode(self.charset)
            return f"data: {json.dumps(data, sort_keys=True, default=str)}\n\n".encode(self.charset)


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


async def _read_asgi_body(receive: ASGIReceive) -> bytes:
    chunks: list[bytes] = []
    while True:
        event = await receive()
        if event.get("type") != "http.request":
            break
        body = event.get("body", b"")
        if isinstance(body, bytes):
            chunks.append(body)
        if not event.get("more_body", False):
            break
    return b"".join(chunks)


async def _send_asgi_response(
    send: ASGISend,
    status_code: int,
    body: bytes,
    *,
    content_type: str = "application/json; charset=utf-8",
) -> None:
    headers = [
        (b"content-type", content_type.encode("ascii")),
        (b"content-length", str(len(body)).encode("ascii")),
    ]
    await send({"type": "http.response.start", "status": status_code, "headers": headers})
    await send({"type": "http.response.body", "body": body, "more_body": False})


def create_standalone_asgi_app(
    service: PartitionBackupService | None = None,
    *,
    token_secret: str = DEFAULT_TOKEN_SECRET,
) -> ASGIApp:
    """Create a standalone ASGI 3.0 application exposing all R07-F17 endpoints."""
    svc = service or PartitionBackupService()

    async def app(scope: dict[str, Any], receive: ASGIReceive, send: ASGISend) -> None:
        if scope.get("type") != "http":
            return

        method = str(scope.get("method", "GET")).upper()
        subpath = _normalize_asgi_subpath(str(scope.get("path", "/")))
        trimmed = subpath.strip("/")
        segments = [seg for seg in trimmed.split("/") if seg]

        raw_headers = scope.get("headers", [])
        headers: dict[str, str] = {}
        for k, v in raw_headers:
            key_str = k.decode("latin-1").lower() if isinstance(k, bytes) else str(k).lower()
            val_str = v.decode("latin-1") if isinstance(v, bytes) else str(v)
            headers[key_str] = val_str

        query_bytes = scope.get("query_string", b"")
        query_str = query_bytes.decode("utf-8") if isinstance(query_bytes, bytes) else str(query_bytes)
        query_params = parse_qs(query_str)
        wants_sse = "text/event-stream" in headers.get("accept", "") or any(
            val.lower() in {"1", "true", "yes"} for val in query_params.get("stream", [])
        )

        # Unauthenticated health probe
        if segments == ["healthz"] and method == "GET":
            health = svc.health_snapshot()
            body = json.dumps(health.model_dump(mode="json"), sort_keys=True).encode("utf-8")
            await _send_asgi_response(send, 200, body)
            return

        try:
            principal = verify_bearer_token(headers.get("authorization", ""), secret=token_secret)

            if not segments:
                if method == "GET":
                    if wants_sse:
                        sse_text = "".join(svc.stream_cloudevents_sse(principal))
                        await _send_asgi_response(
                            send,
                            200,
                            sse_text.encode("utf-8"),
                            content_type="text/event-stream; charset=utf-8",
                        )
                        return
                    records = svc.list_records(principal)
                    body = json.dumps([r.model_dump(mode="json") for r in records], sort_keys=True).encode("utf-8")
                    await _send_asgi_response(send, 200, body)
                    return

                if method == "POST":
                    raw_body = await _read_asgi_body(receive)
                    parsed = json.loads(raw_body.decode("utf-8")) if raw_body else {}
                    req_model = PartitionBackupRequest.model_validate(parsed)
                    idem_key = headers.get("idempotency-key")
                    record = svc.create_partition_backup_plan(
                        principal,
                        req_model,
                        idempotency_key=idem_key,
                    )
                    if wants_sse:
                        sse_chunk = svc.format_sse_event(
                            svc.build_cloudevent(record, action="partition_backup.created")
                        )
                        await _send_asgi_response(
                            send,
                            201,
                            sse_chunk.encode("utf-8"),
                            content_type="text/event-stream; charset=utf-8",
                        )
                        return
                    status_code = 200 if record.idempotent_replay else 201
                    body = json.dumps(record.model_dump(mode="json"), sort_keys=True).encode("utf-8")
                    await _send_asgi_response(send, status_code, body)
                    return

                err_405 = json.dumps({"error_code": "method_not_allowed", "detail": f"{method} not allowed"})
                await _send_asgi_response(send, 405, err_405.encode("utf-8"))
                return

            if len(segments) == 1:
                record_id = segments[0]
                if method == "GET":
                    if wants_sse:
                        sse_text = "".join(svc.stream_cloudevents_sse(principal, record_id=record_id))
                        await _send_asgi_response(
                            send,
                            200,
                            sse_text.encode("utf-8"),
                            content_type="text/event-stream; charset=utf-8",
                        )
                        return
                    record = svc.get_record(principal, record_id)
                    body = json.dumps(record.model_dump(mode="json"), sort_keys=True).encode("utf-8")
                    await _send_asgi_response(send, 200, body)
                    return

                if method == "PATCH":
                    raw_body = await _read_asgi_body(receive)
                    parsed = json.loads(raw_body.decode("utf-8")) if raw_body else {}
                    upd_model = PartitionBackupUpdateRequest.model_validate(parsed)
                    updated = svc.update_record(principal, record_id, upd_model)
                    body = json.dumps(updated.model_dump(mode="json"), sort_keys=True).encode("utf-8")
                    await _send_asgi_response(send, 200, body)
                    return

                if method == "DELETE":
                    svc.delete_record(principal, record_id)
                    await _send_asgi_response(send, 204, b"")
                    return

                err_405 = json.dumps({"error_code": "method_not_allowed", "detail": f"{method} not allowed"})
                await _send_asgi_response(send, 405, err_405.encode("utf-8"))
                return

            if len(segments) == 2 and segments[1] == "verify":
                record_id = segments[0]
                if method in {"GET", "POST"}:
                    report = svc.verify_record_integrity(principal, record_id)
                    body = json.dumps(report.model_dump(mode="json"), sort_keys=True).encode("utf-8")
                    await _send_asgi_response(send, 200, body)
                    return
                err_405 = json.dumps({"error_code": "method_not_allowed", "detail": f"{method} not allowed"})
                await _send_asgi_response(send, 405, err_405.encode("utf-8"))
                return

            await _send_asgi_response(
                send,
                404,
                json.dumps({"error_code": "not_found", "detail": f"Unknown path: {subpath}"}).encode("utf-8"),
            )
        except Exception as exc:
            status_code, err_payload = map_exception_to_http(exc)
            body = json.dumps(err_payload, sort_keys=True, default=str).encode("utf-8")
            await _send_asgi_response(send, status_code, body)

    return app
