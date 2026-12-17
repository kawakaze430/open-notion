from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import parse_qs

from pydantic import ValidationError

from .auth import Principal
from .contracts import ENDPOINT_PATH, FEATURE_ID, SCHEMA_NAMESPACE, PerfDomainError
from .edge_caching_streaming_latency_optimization_schema import (
    BenchmarkRunRequest,
    CacheFetchRequest,
    CacheInvalidateRequest,
)
from .edge_caching_streaming_latency_optimization_service import EdgeCachingStreamingLatencyOptimizationService

try:
    from django.core.exceptions import ImproperlyConfigured

    _DRF_IMPORT_ERRORS: tuple[type[BaseException], ...] = (ImportError, ImproperlyConfigured)
except ImportError:

    class ImproperlyConfigured(Exception):  # type: ignore[no-redef]
        """Fallback exception when Django is not installed."""

    _DRF_IMPORT_ERRORS = (ImportError, ImproperlyConfigured)

try:
    from django.conf import settings as _django_settings

    if not _django_settings.configured:
        raise ImproperlyConfigured("Django settings are not configured")
    from rest_framework import serializers, status, viewsets
    from rest_framework.decorators import action
    from rest_framework.renderers import BaseRenderer, JSONRenderer
    from rest_framework.request import Request
    from rest_framework.response import Response

    DRF_AVAILABLE = True
except _DRF_IMPORT_ERRORS:
    DRF_AVAILABLE = False

try:
    from django.conf import settings as _django_settings

    if not _django_settings.configured:
        raise ImproperlyConfigured("Django settings are not configured")
    from drf_spectacular.utils import OpenApiParameter, extend_schema

    SPECTACULAR_AVAILABLE = True
except _DRF_IMPORT_ERRORS:
    SPECTACULAR_AVAILABLE = False

_DEFAULT_SERVICE: EdgeCachingStreamingLatencyOptimizationService | None = None


def get_default_service() -> EdgeCachingStreamingLatencyOptimizationService:
    """Return a lazily initialized process-default R07-F21 service instance."""
    global _DEFAULT_SERVICE
    if _DEFAULT_SERVICE is None:
        _DEFAULT_SERVICE = EdgeCachingStreamingLatencyOptimizationService()
    return _DEFAULT_SERVICE


def set_default_service(service: EdgeCachingStreamingLatencyOptimizationService | None) -> None:
    """Override or reset the process-default R07-F21 service instance."""
    global _DEFAULT_SERVICE
    _DEFAULT_SERVICE = service


def _schema_decorator(**kwargs: Any) -> Callable[[Any], Any]:
    if SPECTACULAR_AVAILABLE:
        return extend_schema(**kwargs)
    return lambda obj: obj


def _query_param(name: str, description: str) -> Any:
    if SPECTACULAR_AVAILABLE:
        return OpenApiParameter(name=name, description=description, required=False, type=str)
    return None


if DRF_AVAILABLE:

    class ServerSentEventRenderer(BaseRenderer):
        """DRF renderer for text/event-stream Server-Sent Events responses."""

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
            return json.dumps(data, sort_keys=True, default=str).encode(self.charset)

    class CacheFetchRequestSerializer(serializers.Serializer):
        """OpenAPI serializer for edge cache fetch requests."""

        tenant_id = serializers.CharField(max_length=128)
        cache_key = serializers.CharField(max_length=256)
        payload = serializers.DictField(required=False, default=dict)
        policy = serializers.DictField(required=False, default=dict)
        force_refresh = serializers.BooleanField(required=False, default=False)

    class CacheFetchResponseSerializer(serializers.Serializer):
        """OpenAPI serializer for edge cache fetch responses."""

        tenant_id = serializers.CharField()
        cache_key = serializers.CharField()
        namespaced_key = serializers.CharField()
        status = serializers.CharField()
        backend_mode = serializers.CharField()
        coalesced = serializers.BooleanField()
        value = serializers.DictField()
        ttl_effective_seconds = serializers.FloatField()
        stale_until_epoch = serializers.FloatField()
        latency_ms = serializers.FloatField()
        cloudevent = serializers.DictField()

    class CacheInvalidateRequestSerializer(serializers.Serializer):
        """OpenAPI serializer for tenant-scoped cache invalidation requests."""

        tenant_id = serializers.CharField(max_length=128)
        cache_key = serializers.CharField(required=False, allow_null=True, default=None)

    class BenchmarkRunRequestSerializer(serializers.Serializer):
        """OpenAPI serializer for P95 latency benchmark requests."""

        tenant_id = serializers.CharField(max_length=128)
        workload_name = serializers.CharField(max_length=128)
        baseline_latencies_ms = serializers.ListField(child=serializers.FloatField())
        optimized_latencies_ms = serializers.ListField(child=serializers.FloatField())
        cache_hit_ratio = serializers.FloatField(required=False, default=0.0)
        coalesced_requests = serializers.IntegerField(required=False, default=0)
        target_p95_reduction_pct = serializers.FloatField(required=False, default=40.0)
        metadata = serializers.DictField(required=False, default=dict)

    class BenchmarkRunRecordSerializer(serializers.Serializer):
        """OpenAPI serializer for persisted benchmark run records."""

        run_id = serializers.CharField()
        tenant_id = serializers.CharField()
        workload_name = serializers.CharField()
        baseline_p50_ms = serializers.FloatField()
        baseline_p95_ms = serializers.FloatField()
        optimized_p50_ms = serializers.FloatField()
        optimized_p95_ms = serializers.FloatField()
        p95_reduction_pct = serializers.FloatField()
        target_p95_reduction_pct = serializers.FloatField()
        sla_met = serializers.BooleanField()
        status = serializers.CharField()
        cache_hit_ratio = serializers.FloatField()
        coalesced_requests = serializers.IntegerField()
        backend_mode = serializers.CharField()
        degraded_mode = serializers.BooleanField()
        idempotency_key = serializers.CharField(allow_null=True, required=False)
        created_at = serializers.CharField()
        metadata = serializers.DictField()
        cloudevent = serializers.DictField()

    class AuditIntegrityReportSerializer(serializers.Serializer):
        """OpenAPI serializer for SHA-256 audit hash-chain verification reports."""

        tenant_id = serializers.CharField()
        valid = serializers.BooleanField()
        checked_entries = serializers.IntegerField()
        broken_at_seq = serializers.IntegerField(allow_null=True)
        reason = serializers.CharField(allow_null=True)
        head_hash = serializers.CharField()

    class OtelMetricsSnapshotSerializer(serializers.Serializer):
        """OpenAPI serializer for OpenTelemetry-compatible metrics snapshots."""

        feature_id = serializers.CharField()
        schema_namespace = serializers.CharField()
        backend_mode = serializers.CharField()
        degraded_mode = serializers.BooleanField()
        cache_hits = serializers.IntegerField()
        cache_stale_hits = serializers.IntegerField()
        cache_misses = serializers.IntegerField()
        coalesced_requests = serializers.IntegerField()
        cache_evictions = serializers.IntegerField()
        benchmark_runs_total = serializers.IntegerField()
        benchmark_sla_passed = serializers.IntegerField()
        benchmark_sla_failed = serializers.IntegerField()
        avg_p95_reduction_pct = serializers.FloatField()
        tenant_cache_sizes = serializers.DictField()
        recorded_at = serializers.CharField()

    class EdgeCachingStreamingLatencyOptimizationViewSet(viewsets.ViewSet):
        """DRF ViewSet for R07-F21 Edge Caching, Streaming & Latency Optimization."""

        lookup_field = "run_id"
        renderer_classes = [JSONRenderer, ServerSentEventRenderer]
        service: EdgeCachingStreamingLatencyOptimizationService | None = None

        def _get_service(self) -> EdgeCachingStreamingLatencyOptimizationService:
            return self.service if self.service is not None else get_default_service()

        def _authenticate(self, request: Request) -> Principal:
            auth_header = request.META.get("HTTP_AUTHORIZATION")
            if not auth_header and hasattr(request, "headers"):
                auth_header = request.headers.get("Authorization")
            return self._get_service().authenticator.authenticate_authorization_header(auth_header)

        @staticmethod
        def _idempotency_key(request: Request) -> str | None:
            key = request.META.get("HTTP_IDEMPOTENCY_KEY")
            if not key and hasattr(request, "headers"):
                key = request.headers.get("Idempotency-Key")
            return str(key) if key else None

        @staticmethod
        def _error_response(exc: Exception) -> Response:
            if isinstance(exc, PerfDomainError):
                return Response(exc.to_dict(), status=exc.status_code)
            if isinstance(exc, ValidationError):
                return Response(
                    {"error": "validation_error", "detail": exc.errors(), "feature_id": FEATURE_ID},
                    status=status.HTTP_422_UNPROCESSABLE_ENTITY,
                )
            return Response(
                {"error": "internal_error", "detail": str(exc), "feature_id": FEATURE_ID},
                status=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )

        @_schema_decorator(
            operation_id="r07_f21_list_benchmark_runs",
            parameters=[p for p in [_query_param("tenant_id", "Tenant scope")] if p is not None],
            responses={200: BenchmarkRunRecordSerializer(many=True)},
        )
        def list(self, request: Request) -> Response:
            try:
                principal = self._authenticate(request)
                tenant_id = str(request.query_params.get("tenant_id") or principal.tenant_id)
                limit = int(request.query_params.get("limit", 50))
                records = self._get_service().list_benchmark_runs(
                    principal=principal,
                    tenant_id=tenant_id,
                    limit=limit,
                )
                return Response([r.model_dump(mode="json") for r in records], status=status.HTTP_200_OK)
            except Exception as exc:
                return self._error_response(exc)

        @_schema_decorator(
            operation_id="r07_f21_create_benchmark_run",
            request=BenchmarkRunRequestSerializer,
            responses={201: BenchmarkRunRecordSerializer},
        )
        def create(self, request: Request) -> Response:
            try:
                principal = self._authenticate(request)
                payload = dict(request.data) if isinstance(request.data, dict) else {}
                payload.setdefault("tenant_id", principal.tenant_id)
                bench_req = BenchmarkRunRequest.model_validate(payload)
                record = self._get_service().run_benchmark(
                    principal=principal,
                    request=bench_req,
                    idempotency_key=self._idempotency_key(request),
                )
                return Response(record.model_dump(mode="json"), status=status.HTTP_201_CREATED)
            except Exception as exc:
                return self._error_response(exc)

        @_schema_decorator(
            operation_id="r07_f21_retrieve_benchmark_run",
            responses={200: BenchmarkRunRecordSerializer},
        )
        def retrieve(self, request: Request, run_id: str | None = None) -> Response:
            try:
                principal = self._authenticate(request)
                record = self._get_service().get_benchmark_run(principal=principal, run_id=str(run_id or ""))
                return Response(record.model_dump(mode="json"), status=status.HTTP_200_OK)
            except Exception as exc:
                return self._error_response(exc)

        @_schema_decorator(
            operation_id="r07_f21_cache_fetch",
            request=CacheFetchRequestSerializer,
            responses={200: CacheFetchResponseSerializer},
        )
        @action(detail=False, methods=["post"], url_path="cache/fetch")
        def cache_fetch(self, request: Request) -> Response:
            try:
                principal = self._authenticate(request)
                payload = dict(request.data) if isinstance(request.data, dict) else {}
                payload.setdefault("tenant_id", principal.tenant_id)
                fetch_req = CacheFetchRequest.model_validate(payload)
                result = self._get_service().fetch_with_coalescing(
                    principal=principal,
                    request=fetch_req,
                    idempotency_key=self._idempotency_key(request),
                )
                return Response(result.model_dump(mode="json"), status=status.HTTP_200_OK)
            except Exception as exc:
                return self._error_response(exc)

        @_schema_decorator(
            operation_id="r07_f21_cache_invalidate",
            request=CacheInvalidateRequestSerializer,
            responses={200: serializers.DictField()},
        )
        @action(detail=False, methods=["post"], url_path="cache/invalidate")
        def cache_invalidate(self, request: Request) -> Response:
            try:
                principal = self._authenticate(request)
                payload = dict(request.data) if isinstance(request.data, dict) else {}
                payload.setdefault("tenant_id", principal.tenant_id)
                inv_req = CacheInvalidateRequest.model_validate(payload)
                result = self._get_service().invalidate_cache(
                    principal=principal,
                    tenant_id=inv_req.tenant_id,
                    cache_key=inv_req.cache_key,
                )
                return Response(result, status=status.HTTP_200_OK)
            except Exception as exc:
                return self._error_response(exc)

        @_schema_decorator(
            operation_id="r07_f21_audit_verify",
            parameters=[p for p in [_query_param("tenant_id", "Tenant scope")] if p is not None],
            responses={200: AuditIntegrityReportSerializer},
        )
        @action(detail=False, methods=["get"], url_path="audit/verify")
        def audit_verify(self, request: Request) -> Response:
            try:
                principal = self._authenticate(request)
                tenant_id = str(request.query_params.get("tenant_id") or principal.tenant_id)
                report = self._get_service().verify_audit_integrity(principal=principal, tenant_id=tenant_id)
                return Response(report.model_dump(mode="json"), status=status.HTTP_200_OK)
            except Exception as exc:
                return self._error_response(exc)

        @_schema_decorator(
            operation_id="r07_f21_metrics_snapshot",
            responses={200: OtelMetricsSnapshotSerializer},
        )
        @action(detail=False, methods=["get"], url_path="metrics")
        def metrics(self, request: Request) -> Response:
            try:
                principal = self._authenticate(request)
                snapshot = self._get_service().get_metrics_snapshot(principal=principal)
                return Response(snapshot.model_dump(mode="json"), status=status.HTTP_200_OK)
            except Exception as exc:
                return self._error_response(exc)

        @_schema_decorator(
            operation_id="r07_f21_stream_sse",
            parameters=[p for p in [_query_param("tenant_id", "Tenant scope")] if p is not None],
            responses={200: serializers.CharField()},
        )
        @action(
            detail=False,
            methods=["get"],
            url_path="stream",
            renderer_classes=[ServerSentEventRenderer],
        )
        def stream(self, request: Request) -> Response:
            try:
                principal = self._authenticate(request)
                tenant_id = str(request.query_params.get("tenant_id") or principal.tenant_id)
                limit = int(request.query_params.get("limit", 20))
                body = "".join(
                    self._get_service().stream_benchmark_sse(
                        principal=principal,
                        tenant_id=tenant_id,
                        limit=limit,
                    )
                )
                return Response(
                    body,
                    status=status.HTTP_200_OK,
                    content_type="text/event-stream",
                    headers={"Cache-Control": "no-cache"},
                )
            except Exception as exc:
                return self._error_response(exc)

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
            if isinstance(data, bytes):
                return data
            if isinstance(data, str):
                return data.encode(self.charset)
            return json.dumps(data, sort_keys=True, default=str).encode(self.charset)

    EdgeCachingStreamingLatencyOptimizationViewSet = None  # type: ignore[assignment,misc]


ASGIReceive = Callable[[], Awaitable[dict[str, Any]]]
ASGISend = Callable[[dict[str, Any]], Awaitable[None]]
ASGIApp = Callable[[dict[str, Any], ASGIReceive, ASGISend], Awaitable[None]]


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
    extra_headers: list[tuple[bytes, bytes]] | None = None,
) -> None:
    headers: list[tuple[bytes, bytes]] = [(b"content-type", content_type.encode("ascii"))]
    if extra_headers:
        headers.extend(extra_headers)
    await send({"type": "http.response.start", "status": status_code, "headers": headers})
    await send({"type": "http.response.body", "body": body, "more_body": False})


async def _send_json(send: ASGISend, status_code: int, payload: Any) -> None:
    raw = json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    await _send_asgi_response(send, status_code=status_code, body=raw, content_type="application/json")


def create_standalone_asgi_app(
    service: EdgeCachingStreamingLatencyOptimizationService | None = None,
) -> ASGIApp:
    """Create a zero-framework standalone ASGI 3.0 application for R07-F21."""
    svc = service if service is not None else get_default_service()
    base_prefix = ENDPOINT_PATH.rstrip("/")

    async def app(scope: dict[str, Any], receive: ASGIReceive, send: ASGISend) -> None:
        if scope.get("type") != "http":
            return

        method = str(scope.get("method", "GET")).upper()
        raw_path = str(scope.get("path", "")).rstrip("/")
        query_raw = scope.get("query_string", b"")
        query_str = query_raw.decode("utf-8") if isinstance(query_raw, bytes) else str(query_raw)
        query_params = parse_qs(query_str)

        headers_map: dict[str, str] = {}
        for raw_key, raw_val in scope.get("headers", []):
            key_str = raw_key.decode("latin-1").lower() if isinstance(raw_key, bytes) else str(raw_key).lower()
            val_str = raw_val.decode("latin-1") if isinstance(raw_val, bytes) else str(raw_val)
            headers_map[key_str] = val_str

        if raw_path == f"{base_prefix}/health" and method == "GET":
            await _send_json(
                send,
                200,
                {
                    "feature_id": FEATURE_ID,
                    "schema_namespace": SCHEMA_NAMESPACE,
                    "backend_mode": str(svc.cache.backend_mode),
                    "degraded_mode": svc.cache.degraded_mode,
                    "status": "degraded" if svc.cache.degraded_mode else "healthy",
                },
            )
            return

        if raw_path != base_prefix and not raw_path.startswith(f"{base_prefix}/"):
            await _send_json(send, 404, {"error": "not_found", "detail": f"Unknown path: {raw_path}"})
            return

        rel_path = raw_path[len(base_prefix) :].lstrip("/")
        try:
            principal = svc.authenticator.authenticate_authorization_header(headers_map.get("authorization"))
            idem_key = headers_map.get("idempotency-key")

            if rel_path == "" and method == "GET":
                tenant_id = query_params.get("tenant_id", [principal.tenant_id])[0]
                limit = int(query_params.get("limit", ["50"])[0])
                records = svc.list_benchmark_runs(principal=principal, tenant_id=tenant_id, limit=limit)
                await _send_json(send, 200, [r.model_dump(mode="json") for r in records])
                return

            if rel_path == "" and method == "POST":
                body_bytes = await _read_asgi_body(receive)
                payload = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
                if not isinstance(payload, dict):
                    await _send_json(send, 422, {"error": "validation_error", "detail": "JSON object expected"})
                    return
                payload.setdefault("tenant_id", principal.tenant_id)
                bench_req = BenchmarkRunRequest.model_validate(payload)
                record = svc.run_benchmark(principal=principal, request=bench_req, idempotency_key=idem_key)
                await _send_json(send, 201, record.model_dump(mode="json"))
                return

            if rel_path == "cache/fetch" and method == "POST":
                body_bytes = await _read_asgi_body(receive)
                payload = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
                if not isinstance(payload, dict):
                    await _send_json(send, 422, {"error": "validation_error", "detail": "JSON object expected"})
                    return
                payload.setdefault("tenant_id", principal.tenant_id)
                fetch_req = CacheFetchRequest.model_validate(payload)
                result = svc.fetch_with_coalescing(principal=principal, request=fetch_req, idempotency_key=idem_key)
                await _send_json(send, 200, result.model_dump(mode="json"))
                return

            if rel_path == "cache/invalidate" and method == "POST":
                body_bytes = await _read_asgi_body(receive)
                payload = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
                if not isinstance(payload, dict):
                    await _send_json(send, 422, {"error": "validation_error", "detail": "JSON object expected"})
                    return
                payload.setdefault("tenant_id", principal.tenant_id)
                inv_req = CacheInvalidateRequest.model_validate(payload)
                inv_result = svc.invalidate_cache(
                    principal=principal,
                    tenant_id=inv_req.tenant_id,
                    cache_key=inv_req.cache_key,
                )
                await _send_json(send, 200, inv_result)
                return

            if rel_path == "audit/verify" and method == "GET":
                tenant_id = query_params.get("tenant_id", [principal.tenant_id])[0]
                report = svc.verify_audit_integrity(principal=principal, tenant_id=tenant_id)
                await _send_json(send, 200, report.model_dump(mode="json"))
                return

            if rel_path == "metrics" and method == "GET":
                snapshot = svc.get_metrics_snapshot(principal=principal)
                await _send_json(send, 200, snapshot.model_dump(mode="json"))
                return

            if rel_path == "stream" and method == "GET":
                tenant_id = query_params.get("tenant_id", [principal.tenant_id])[0]
                limit = int(query_params.get("limit", ["20"])[0])
                sse_body = "".join(
                    svc.stream_benchmark_sse(principal=principal, tenant_id=tenant_id, limit=limit)
                ).encode("utf-8")
                await _send_asgi_response(
                    send,
                    status_code=200,
                    body=sse_body,
                    content_type="text/event-stream",
                    extra_headers=[(b"cache-control", b"no-cache")],
                )
                return

            if "/" not in rel_path and method == "GET":
                record = svc.get_benchmark_run(principal=principal, run_id=rel_path)
                await _send_json(send, 200, record.model_dump(mode="json"))
                return

            await _send_json(send, 405, {"error": "method_not_allowed", "detail": f"{method} /{rel_path} not allowed"})
        except PerfDomainError as exc:
            await _send_json(send, exc.status_code, exc.to_dict())
        except ValidationError as exc:
            await _send_json(send, 422, {"error": "validation_error", "detail": exc.errors(), "feature_id": FEATURE_ID})
        except (ValueError, json.JSONDecodeError) as exc:
            await _send_json(send, 422, {"error": "invalid_payload", "detail": str(exc), "feature_id": FEATURE_ID})

    return app
