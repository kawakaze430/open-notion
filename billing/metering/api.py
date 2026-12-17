"""DRF ViewSet (drf-spectacular compatible), SSE renderer, and standalone ASGI app for R07-F20."""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import parse_qs

from pydantic import ValidationError

from .auth import AuthError, AuthPrincipal
from .contracts import (
    API_ENDPOINT,
    CANONICAL_OWNER,
    CLOUDEVENT_TYPE,
    FEATURE_ID,
    OTEL_CONTRACT,
    BillingRole,
    CloudEventEnvelope,
)
from .stripe_usage_metering_self_serve_billing_schema import (
    EntitlementCheckRequest,
    PlanChangeRequest,
    UsageRecordInput,
)
from .stripe_usage_metering_self_serve_billing_service import (
    BillingServiceError,
    StripeUsageMeteringSelfServeBillingService,
)

try:
    from django.core.exceptions import ImproperlyConfigured as _DjangoImproperlyConfigured

    _DRF_IMPORT_ERRORS: tuple[type[BaseException], ...] = (
        ImportError,
        _DjangoImproperlyConfigured,
        RuntimeError,
    )
except ImportError:
    _DRF_IMPORT_ERRORS = (ImportError, RuntimeError)

DRF_AVAILABLE: bool = False
SPECTACULAR_AVAILABLE: bool = False

try:
    from django.conf import settings as _django_settings
    from django.core.exceptions import ImproperlyConfigured

    if not _django_settings.configured:
        raise ImproperlyConfigured("Django settings are not configured")

    from django.http import StreamingHttpResponse

    from rest_framework import serializers, status, viewsets
    from rest_framework.decorators import action
    from rest_framework.renderers import BaseRenderer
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

    from drf_spectacular.utils import OpenApiParameter, extend_schema, extend_schema_view

    SPECTACULAR_AVAILABLE = True
except _DRF_IMPORT_ERRORS:
    SPECTACULAR_AVAILABLE = False


ASGIReceive = Callable[[], Awaitable[dict[str, Any]]]
ASGISend = Callable[[dict[str, Any]], Awaitable[None]]
ASGIApp = Callable[[dict[str, Any], ASGIReceive, ASGISend], Awaitable[None]]


def format_sse_frame(event: CloudEventEnvelope) -> str:
    """Format a CloudEventEnvelope as an SSE wire frame."""
    return f"id: {event.id}\nevent: {event.type}\ndata: {event.model_dump_json()}\n\n"


def format_sse_stream(events: list[CloudEventEnvelope]) -> str:
    """Serialize a list of CloudEvents into an SSE text payload."""
    if not events:
        return f": keep-alive {FEATURE_ID}\n\n"
    return "".join(format_sse_frame(event) for event in events)


def _authenticate_and_authorize(
    service: StripeUsageMeteringSelfServeBillingService,
    authorization_header: str | None,
    *,
    target_tenant_id: str | None,
    required_role: BillingRole,
) -> tuple[AuthPrincipal, str]:
    principal = service.authenticator.authenticate_authorization_header(authorization_header)
    service.authenticator.enforce_role(principal, required_role)
    resolved_tenant = target_tenant_id or principal.tenant_id
    service.authenticator.enforce_tenant_isolation(principal, resolved_tenant)
    return principal, resolved_tenant


if DRF_AVAILABLE:

    class ServerSentEventRenderer(BaseRenderer):
        """DRF renderer for text/event-stream CloudEvents responses."""

        media_type = "text/event-stream"
        format = "sse"
        charset = "utf-8"

        def render(
            self,
            data: Any,
            accepted_media_type: str | None = None,
            renderer_context: dict[str, Any] | None = None,
        ) -> bytes:
            """Render SSE string or bytes payloads."""
            _ = accepted_media_type
            _ = renderer_context
            if data is None:
                return b""
            if isinstance(data, bytes):
                return data
            if isinstance(data, str):
                return data.encode("utf-8")
            return json.dumps(data, sort_keys=True).encode("utf-8")

    class UsageRecordSerializer(serializers.Serializer):
        """DRF serializer for usage ingestion requests."""

        tenant_id = serializers.CharField(required=False, allow_blank=False, max_length=128)
        dimension = serializers.CharField(max_length=64)
        quantity = serializers.FloatField(min_value=0.0)
        window_granularity = serializers.CharField(required=False, default="hourly")
        timestamp = serializers.DateTimeField(required=False, allow_null=True)
        subscription_item_id = serializers.CharField(required=False, allow_null=True)
        metadata = serializers.DictField(required=False, default=dict)

    class PlanChangeSerializer(serializers.Serializer):
        """DRF serializer for self-serve plan change requests."""

        tenant_id = serializers.CharField(required=False, allow_blank=False, max_length=128)
        target_tier = serializers.CharField(max_length=32)
        stripe_customer_id = serializers.CharField(required=False, allow_null=True)
        payment_method_id = serializers.CharField(required=False, allow_null=True)
        prorate = serializers.BooleanField(required=False, default=True)
        reason = serializers.CharField(required=False, default="self_serve_upgrade")

    class EntitlementCheckSerializer(serializers.Serializer):
        """DRF serializer for cached entitlement check requests."""

        tenant_id = serializers.CharField(required=False, allow_blank=False, max_length=128)
        dimension = serializers.CharField(required=False, allow_null=True)
        requested_quantity = serializers.FloatField(required=False, default=0.0, min_value=0.0)
        feature_flag = serializers.CharField(required=False, allow_null=True)
        window_granularity = serializers.CharField(required=False, default="monthly")

    class BillingResponseSerializer(serializers.Serializer):
        """Generic OpenAPI response serializer for R07-F20 endpoints."""

        feature_id = serializers.CharField(default=FEATURE_ID)
        canonical_owner = serializers.CharField(default=CANONICAL_OWNER)
        data = serializers.DictField(required=False)

    _DEFAULT_SERVICE = StripeUsageMeteringSelfServeBillingService()

    class StripeUsageMeteringBillingViewSet(viewsets.ViewSet):
        """DRF ViewSet exposing R07-F20 Stripe/Usage Metering & Self-Serve Billing endpoints."""

        serializer_class = BillingResponseSerializer
        service: StripeUsageMeteringSelfServeBillingService = _DEFAULT_SERVICE

        def _get_service(self) -> StripeUsageMeteringSelfServeBillingService:
            return self.service

        @staticmethod
        def _auth_header(request: Request) -> str | None:
            header = request.META.get("HTTP_AUTHORIZATION")
            return str(header) if isinstance(header, str) else None

        @staticmethod
        def _idempotency_key(request: Request) -> str | None:
            header = request.META.get("HTTP_IDEMPOTENCY_KEY")
            return str(header).strip() if isinstance(header, str) and header.strip() else None

        @staticmethod
        def _error_response(exc: AuthError | BillingServiceError) -> Response:
            return Response(
                {"error": exc.code, "detail": exc.detail, "feature_id": FEATURE_ID},
                status=exc.status_code,
            )

        def list(self, request: Request) -> Response:
            """Return tenant billing summary, entitlements, usage windows, and OTel metrics."""
            svc = self._get_service()
            target_tenant = request.query_params.get("tenant_id")
            try:
                _, tenant_id = _authenticate_and_authorize(
                    svc,
                    self._auth_header(request),
                    target_tenant_id=str(target_tenant) if target_tenant else None,
                    required_role=BillingRole.VIEWER,
                )
            except AuthError as exc:
                return self._error_response(exc)
            summary = svc.get_summary(tenant_id)
            return Response(summary.model_dump(mode="json"), status=status.HTTP_200_OK)

        def create(self, request: Request) -> Response:
            """Ingest a billable usage record with windowed aggregation and idempotency."""
            svc = self._get_service()
            payload = dict(request.data) if isinstance(request.data, dict) else {}
            raw_tenant = payload.get("tenant_id")
            try:
                principal, tenant_id = _authenticate_and_authorize(
                    svc,
                    self._auth_header(request),
                    target_tenant_id=str(raw_tenant) if raw_tenant else None,
                    required_role=BillingRole.OPERATOR,
                )
                payload["tenant_id"] = tenant_id
                validated = UsageRecordInput.model_validate(payload)
                result = svc.record_usage(
                    validated,
                    actor=principal.subject,
                    idempotency_key=self._idempotency_key(request),
                )
            except (AuthError, BillingServiceError) as exc:
                return self._error_response(exc)
            except ValidationError as exc:
                return Response(
                    {"error": "validation_error", "detail": exc.errors()},
                    status=status.HTTP_400_BAD_REQUEST,
                )
            http_status = status.HTTP_200_OK if result.replayed else status.HTTP_201_CREATED
            return Response(result.model_dump(mode="json"), status=http_status)

        @action(detail=False, methods=["post"], url_path="plan")
        def change_plan(self, request: Request) -> Response:
            """Perform self-serve subscription plan tier upgrade or downgrade."""
            svc = self._get_service()
            payload = dict(request.data) if isinstance(request.data, dict) else {}
            raw_tenant = payload.get("tenant_id")
            try:
                principal, tenant_id = _authenticate_and_authorize(
                    svc,
                    self._auth_header(request),
                    target_tenant_id=str(raw_tenant) if raw_tenant else None,
                    required_role=BillingRole.OPERATOR,
                )
                payload["tenant_id"] = tenant_id
                validated = PlanChangeRequest.model_validate(payload)
                result = svc.change_plan(
                    validated,
                    actor=principal.subject,
                    idempotency_key=self._idempotency_key(request),
                )
            except (AuthError, BillingServiceError) as exc:
                return self._error_response(exc)
            except ValidationError as exc:
                return Response(
                    {"error": "validation_error", "detail": exc.errors()},
                    status=status.HTTP_400_BAD_REQUEST,
                )
            return Response(result.model_dump(mode="json"), status=status.HTTP_200_OK)

        @action(detail=False, methods=["post"], url_path="entitlements/check")
        def check_entitlement(self, request: Request) -> Response:
            """Evaluate tenant entitlement and quota using the <10ms cached fast path."""
            svc = self._get_service()
            payload = dict(request.data) if isinstance(request.data, dict) else {}
            raw_tenant = payload.get("tenant_id")
            try:
                _, tenant_id = _authenticate_and_authorize(
                    svc,
                    self._auth_header(request),
                    target_tenant_id=str(raw_tenant) if raw_tenant else None,
                    required_role=BillingRole.VIEWER,
                )
                payload["tenant_id"] = tenant_id
                validated = EntitlementCheckRequest.model_validate(payload)
                result = svc.check_entitlement(validated)
            except AuthError as exc:
                return self._error_response(exc)
            except ValidationError as exc:
                return Response(
                    {"error": "validation_error", "detail": exc.errors()},
                    status=status.HTTP_400_BAD_REQUEST,
                )
            return Response(result.model_dump(mode="json"), status=status.HTTP_200_OK)

        @action(detail=False, methods=["get"], url_path="audit/verify")
        def verify_audit(self, request: Request) -> Response:
            """Verify tamper-evident SHA-256 hash-chained audit trail for the tenant."""
            svc = self._get_service()
            target_tenant = request.query_params.get("tenant_id")
            try:
                _, tenant_id = _authenticate_and_authorize(
                    svc,
                    self._auth_header(request),
                    target_tenant_id=str(target_tenant) if target_tenant else None,
                    required_role=BillingRole.VIEWER,
                )
            except AuthError as exc:
                return self._error_response(exc)
            report = svc.verify_audit_integrity(tenant_id=tenant_id)
            return Response(report.model_dump(mode="json"), status=status.HTTP_200_OK)

        @action(detail=False, methods=["get"], url_path="metrics")
        def metrics(self, request: Request) -> Response:
            """Return OpenTelemetry-compatible metrics snapshot."""
            svc = self._get_service()
            try:
                _authenticate_and_authorize(
                    svc,
                    self._auth_header(request),
                    target_tenant_id=None,
                    required_role=BillingRole.VIEWER,
                )
            except AuthError as exc:
                return self._error_response(exc)
            snapshot = svc.get_metrics_snapshot()
            return Response(snapshot.model_dump(mode="json"), status=status.HTTP_200_OK)

        @action(detail=False, methods=["post"], url_path="sync")
        def replay_sync(self, request: Request) -> Response:
            """Replay queued SQLite fallback usage records to Stripe."""
            svc = self._get_service()
            payload = dict(request.data) if isinstance(request.data, dict) else {}
            raw_tenant = payload.get("tenant_id")
            try:
                principal, tenant_id = _authenticate_and_authorize(
                    svc,
                    self._auth_header(request),
                    target_tenant_id=str(raw_tenant) if raw_tenant else None,
                    required_role=BillingRole.OPERATOR,
                )
            except AuthError as exc:
                return self._error_response(exc)
            replayed_count = svc.replay_pending_stripe_syncs(tenant_id, actor=principal.subject)
            return Response(
                {
                    "tenant_id": tenant_id,
                    "replayed_count": replayed_count,
                    "pending_sync_count": svc.store.count_pending_sync_buckets(tenant_id),
                },
                status=status.HTTP_200_OK,
            )

        @action(
            detail=False,
            methods=["get"],
            url_path="events",
            renderer_classes=[ServerSentEventRenderer],
        )
        def stream_events(self, request: Request) -> Response | StreamingHttpResponse:
            """Stream CloudEvents 1.0 billing events over Server-Sent Events (SSE)."""
            svc = self._get_service()
            target_tenant = request.query_params.get("tenant_id")
            try:
                _, tenant_id = _authenticate_and_authorize(
                    svc,
                    self._auth_header(request),
                    target_tenant_id=str(target_tenant) if target_tenant else None,
                    required_role=BillingRole.VIEWER,
                )
            except AuthError as exc:
                return self._error_response(exc)
            events = svc.list_recent_cloud_events(tenant_id)
            sse_payload = format_sse_stream(events)
            response = StreamingHttpResponse(
                iter([sse_payload.encode("utf-8")]),
                content_type="text/event-stream; charset=utf-8",
            )
            response["Cache-Control"] = "no-cache"
            return response

    if SPECTACULAR_AVAILABLE:
        StripeUsageMeteringBillingViewSet = extend_schema_view(  # type: ignore[misc]
            list=extend_schema(
                summary="Get tenant billing summary and entitlements",
                parameters=[OpenApiParameter(name="tenant_id", type=str, required=False)],
                responses=BillingResponseSerializer,
            ),
            create=extend_schema(
                summary="Ingest metered usage record",
                request=UsageRecordSerializer,
                responses=BillingResponseSerializer,
            ),
            change_plan=extend_schema(
                summary="Self-serve plan tier upgrade or downgrade",
                request=PlanChangeSerializer,
                responses=BillingResponseSerializer,
            ),
            check_entitlement=extend_schema(
                summary="Fast cached entitlement check (<10ms SLA)",
                request=EntitlementCheckSerializer,
                responses=BillingResponseSerializer,
            ),
            verify_audit=extend_schema(
                summary="Verify SHA-256 hash-chained billing audit trail",
                responses=BillingResponseSerializer,
            ),
            metrics=extend_schema(
                summary="Get OTel metrics snapshot",
                responses=BillingResponseSerializer,
            ),
            replay_sync=extend_schema(
                summary="Replay pending Stripe fallback usage syncs",
                responses=BillingResponseSerializer,
            ),
            stream_events=extend_schema(
                summary="Stream CloudEvents 1.0 over SSE",
                responses={200: str},
            ),
        )(StripeUsageMeteringBillingViewSet)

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
            """Render SSE string or bytes payloads."""
            _ = accepted_media_type
            _ = renderer_context
            if data is None:
                return b""
            if isinstance(data, bytes):
                return data
            if isinstance(data, str):
                return data.encode("utf-8")
            return json.dumps(data, sort_keys=True).encode("utf-8")

    StripeUsageMeteringBillingViewSet = None  # type: ignore[assignment,misc]


def create_standalone_asgi_app(
    service: StripeUsageMeteringSelfServeBillingService | None = None,
) -> ASGIApp:
    """Create a zero-dependency standalone ASGI 3.0 application for R07-F20."""
    svc = service or StripeUsageMeteringSelfServeBillingService()
    base_path = API_ENDPOINT.rstrip("/")

    async def _read_body(receive: ASGIReceive) -> bytes:
        chunks: list[bytes] = []
        while True:
            message = await receive()
            body_part = message.get("body", b"")
            if isinstance(body_part, bytes):
                chunks.append(body_part)
            if not message.get("more_body", False):
                break
        return b"".join(chunks)

    async def _send_json(send: ASGISend, status_code: int, payload: dict[str, Any]) -> None:
        encoded = json.dumps(payload, sort_keys=True).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": status_code,
                "headers": [
                    (b"content-type", b"application/json; charset=utf-8"),
                    (b"content-length", str(len(encoded)).encode("ascii")),
                    (b"x-feature-id", FEATURE_ID.encode("ascii")),
                    (b"x-canonical-owner", CANONICAL_OWNER.encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": encoded, "more_body": False})

    async def _send_sse(send: ASGISend, body_text: str) -> None:
        encoded = body_text.encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [
                    (b"content-type", b"text/event-stream; charset=utf-8"),
                    (b"cache-control", b"no-cache"),
                    (b"x-feature-id", FEATURE_ID.encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": encoded, "more_body": False})

    async def _app(scope: dict[str, Any], receive: ASGIReceive, send: ASGISend) -> None:
        if scope.get("type") != "http":
            return

        method = str(scope.get("method", "GET")).upper()
        raw_path = str(scope.get("path", "/")).rstrip("/")
        raw_query = scope.get("query_string", b"")
        query_text = raw_query.decode("utf-8") if isinstance(raw_query, bytes) else str(raw_query)
        query_params = parse_qs(query_text)

        headers: dict[str, str] = {}
        for raw_key, raw_val in scope.get("headers", []):
            key_str = raw_key.decode("latin-1").lower() if isinstance(raw_key, bytes) else str(raw_key).lower()
            val_str = raw_val.decode("latin-1") if isinstance(raw_val, bytes) else str(raw_val)
            headers[key_str] = val_str

        auth_header = headers.get("authorization")
        idem_key = headers.get("idempotency-key")
        if idem_key is not None:
            idem_key = idem_key.strip() or None

        if raw_path != base_path and not raw_path.startswith(f"{base_path}/"):
            await _send_json(
                send,
                404,
                {"error": "not_found", "detail": f"Unknown path '{raw_path}'."},
            )
            return

        subpath = raw_path[len(base_path) :].lstrip("/")

        if method == "GET" and subpath == "health":
            await _send_json(
                send,
                200,
                {
                    "status": "ok" if svc.stripe_client.health_check() else "degraded",
                    "feature_id": FEATURE_ID,
                    "canonical_owner": CANONICAL_OWNER,
                    "otel_contract": OTEL_CONTRACT,
                    "cloudevent_type": CLOUDEVENT_TYPE,
                    "stripe_available": svc.stripe_client.health_check(),
                },
            )
            return

        async def _parse_json_body() -> dict[str, Any]:
            raw_body = await _read_body(receive)
            if not raw_body:
                return {}
            parsed = json.loads(raw_body.decode("utf-8"))
            if not isinstance(parsed, dict):
                raise ValueError("JSON request body must be an object.")
            return parsed

        try:
            if method == "GET" and subpath == "":
                query_tenant = query_params.get("tenant_id", [None])[0]
                _, tenant_id = _authenticate_and_authorize(
                    svc,
                    auth_header,
                    target_tenant_id=query_tenant,
                    required_role=BillingRole.VIEWER,
                )
                summary = svc.get_summary(tenant_id)
                await _send_json(send, 200, summary.model_dump(mode="json"))
                return

            if method == "POST" and subpath == "":
                payload = await _parse_json_body()
                raw_tenant = payload.get("tenant_id")
                principal, tenant_id = _authenticate_and_authorize(
                    svc,
                    auth_header,
                    target_tenant_id=str(raw_tenant) if raw_tenant else None,
                    required_role=BillingRole.OPERATOR,
                )
                payload["tenant_id"] = tenant_id
                validated_usage = UsageRecordInput.model_validate(payload)
                usage_result = svc.record_usage(
                    validated_usage,
                    actor=principal.subject,
                    idempotency_key=idem_key,
                )
                await _send_json(
                    send,
                    200 if usage_result.replayed else 201,
                    usage_result.model_dump(mode="json"),
                )
                return

            if method == "POST" and subpath == "plan":
                payload = await _parse_json_body()
                raw_tenant = payload.get("tenant_id")
                principal, tenant_id = _authenticate_and_authorize(
                    svc,
                    auth_header,
                    target_tenant_id=str(raw_tenant) if raw_tenant else None,
                    required_role=BillingRole.OPERATOR,
                )
                payload["tenant_id"] = tenant_id
                validated_plan = PlanChangeRequest.model_validate(payload)
                plan_result = svc.change_plan(
                    validated_plan,
                    actor=principal.subject,
                    idempotency_key=idem_key,
                )
                await _send_json(send, 200, plan_result.model_dump(mode="json"))
                return

            if method == "POST" and subpath == "entitlements/check":
                payload = await _parse_json_body()
                raw_tenant = payload.get("tenant_id")
                _, tenant_id = _authenticate_and_authorize(
                    svc,
                    auth_header,
                    target_tenant_id=str(raw_tenant) if raw_tenant else None,
                    required_role=BillingRole.VIEWER,
                )
                payload["tenant_id"] = tenant_id
                validated_check = EntitlementCheckRequest.model_validate(payload)
                check_result = svc.check_entitlement(validated_check)
                await _send_json(send, 200, check_result.model_dump(mode="json"))
                return

            if method == "GET" and subpath == "audit/verify":
                query_tenant = query_params.get("tenant_id", [None])[0]
                _, tenant_id = _authenticate_and_authorize(
                    svc,
                    auth_header,
                    target_tenant_id=query_tenant,
                    required_role=BillingRole.VIEWER,
                )
                report = svc.verify_audit_integrity(tenant_id=tenant_id)
                await _send_json(send, 200, report.model_dump(mode="json"))
                return

            if method == "GET" and subpath == "metrics":
                _authenticate_and_authorize(
                    svc,
                    auth_header,
                    target_tenant_id=None,
                    required_role=BillingRole.VIEWER,
                )
                snapshot = svc.get_metrics_snapshot()
                await _send_json(send, 200, snapshot.model_dump(mode="json"))
                return

            if method == "POST" and subpath == "sync":
                payload = await _parse_json_body()
                raw_tenant = payload.get("tenant_id")
                principal, tenant_id = _authenticate_and_authorize(
                    svc,
                    auth_header,
                    target_tenant_id=str(raw_tenant) if raw_tenant else None,
                    required_role=BillingRole.OPERATOR,
                )
                replayed_count = svc.replay_pending_stripe_syncs(tenant_id, actor=principal.subject)
                await _send_json(
                    send,
                    200,
                    {
                        "tenant_id": tenant_id,
                        "replayed_count": replayed_count,
                        "pending_sync_count": svc.store.count_pending_sync_buckets(tenant_id),
                    },
                )
                return

            if method == "GET" and subpath == "events":
                query_tenant = query_params.get("tenant_id", [None])[0]
                _, tenant_id = _authenticate_and_authorize(
                    svc,
                    auth_header,
                    target_tenant_id=query_tenant,
                    required_role=BillingRole.VIEWER,
                )
                events = svc.list_recent_cloud_events(tenant_id)
                await _send_sse(send, format_sse_stream(events))
                return

            await _send_json(
                send,
                404,
                {"error": "not_found", "detail": f"Unsupported route {method} {raw_path}."},
            )
        except (AuthError, BillingServiceError) as exc:
            await _send_json(
                send,
                exc.status_code,
                {"error": exc.code, "detail": exc.detail, "feature_id": FEATURE_ID},
            )
        except (ValidationError, ValueError, json.JSONDecodeError) as exc:
            await _send_json(
                send,
                400,
                {"error": "validation_error", "detail": str(exc), "feature_id": FEATURE_ID},
            )

    return _app
