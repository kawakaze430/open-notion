from __future__ import annotations

import json
from collections.abc import Awaitable, Callable, Mapping
from typing import Any, TypeVar, cast
from urllib.parse import parse_qs

from pydantic import ValidationError

from .contracts import (
    API_ENDPOINT,
    AUDIT_LEDGER_TABLE,
    CLOUDEVENT_TYPE,
    CONTRACT_ID,
    FEATURE_ID,
    RebacCheckRequest,
    VaultDomainError,
    ZeroKnowledgeViolationError,
)
from .r08_zero_knowledge_e2ee_sensitive_vault_mode_schema import VaultRotateKeyRequest, VaultSealRequest
from .r08_zero_knowledge_e2ee_sensitive_vault_mode_service import ZeroKnowledgeVaultService

try:
    from django.core.exceptions import ImproperlyConfigured as _DjangoImproperlyConfigured

    _DRF_IMPORT_ERRORS: tuple[type[BaseException], ...] = (ImportError, _DjangoImproperlyConfigured)
except ImportError:
    _DRF_IMPORT_ERRORS = (ImportError,)

try:
    from django.conf import settings as _django_settings
    from django.core.exceptions import ImproperlyConfigured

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

_drf_extend_schema: Any = None
_drf_openapi_parameter: Any = None
_drf_openapi_types: Any = None

try:
    from django.conf import settings as _django_settings_spec
    from django.core.exceptions import ImproperlyConfigured as _ImproperlyConfiguredSpec

    if not _django_settings_spec.configured:
        raise _ImproperlyConfiguredSpec("Django settings are not configured")

    from drf_spectacular.utils import OpenApiParameter, OpenApiTypes, extend_schema

    _drf_extend_schema = extend_schema
    _drf_openapi_parameter = OpenApiParameter
    _drf_openapi_types = OpenApiTypes
    SPECTACULAR_AVAILABLE = True
except _DRF_IMPORT_ERRORS:
    SPECTACULAR_AVAILABLE = False

_F = TypeVar("_F", bound=Callable[..., Any])
_DEFAULT_SERVICE: ZeroKnowledgeVaultService | None = None


def get_default_vault_service() -> ZeroKnowledgeVaultService:
    """Return the process-wide default ZeroKnowledgeVaultService instance."""
    global _DEFAULT_SERVICE  # noqa: PLW0603
    if _DEFAULT_SERVICE is None:
        _DEFAULT_SERVICE = ZeroKnowledgeVaultService()
    return _DEFAULT_SERVICE


def _schema_decorator(*args: Any, **kwargs: Any) -> Callable[[_F], _F]:
    if SPECTACULAR_AVAILABLE and _drf_extend_schema is not None:
        return cast(Callable[[_F], _F], _drf_extend_schema(*args, **kwargs))

    def _identity(fn: _F) -> _F:
        return fn

    return _identity


def _render_sse_payload(data: Any) -> bytes:
    if isinstance(data, bytes):
        return data
    if isinstance(data, str):
        return data.encode("utf-8")
    if isinstance(data, list):
        return "".join(str(item) for item in data).encode("utf-8")
    return f"data: {json.dumps(data, sort_keys=True)}\n\n".encode()


class _StandaloneServerSentEventRenderer:
    """Standalone SSE renderer compatible with DRF BaseRenderer interface."""

    media_type = "text/event-stream"
    format = "sse"
    charset = "utf-8"

    def render(
        self,
        data: Any,
        accepted_media_type: str | None = None,
        renderer_context: Mapping[str, Any] | None = None,
    ) -> bytes:
        _ = (accepted_media_type, renderer_context)
        return _render_sse_payload(data)


ServerSentEventRenderer: Any
ZeroKnowledgeE2EEVaultViewSet: Any

if DRF_AVAILABLE:

    class _DrfServerSentEventRenderer(BaseRenderer):
        media_type = "text/event-stream"
        format = "sse"
        charset = "utf-8"

        def render(
            self,
            data: Any,
            accepted_media_type: str | None = None,
            renderer_context: Mapping[str, Any] | None = None,
        ) -> bytes:
            _ = (accepted_media_type, renderer_context)
            return _render_sse_payload(data)

    _DrfServerSentEventRenderer.__name__ = "ServerSentEventRenderer"
    ServerSentEventRenderer = _DrfServerSentEventRenderer

    class WrappedDekSerializer(serializers.Serializer[Any]):
        key_id = serializers.CharField(max_length=128)
        key_version = serializers.IntegerField(min_value=1)
        wrap_algorithm = serializers.CharField(max_length=64)
        wrapped_dek_b64 = serializers.CharField()
        kdf_salt_b64 = serializers.CharField(required=False, allow_null=True)
        ephemeral_public_key_b64 = serializers.CharField(required=False, allow_null=True)

    class VaultSealRequestSerializer(serializers.Serializer[Any]):
        tenant_id = serializers.CharField(max_length=128)
        vault_id = serializers.CharField(max_length=128)
        resource_id = serializers.CharField(max_length=128)
        cipher_algorithm = serializers.CharField(default="AES-256-GCM")
        ciphertext_b64 = serializers.CharField()
        iv_nonce_b64 = serializers.CharField()
        aad_sha256 = serializers.CharField(max_length=64)
        ciphertext_sha256 = serializers.CharField(required=False, allow_null=True, max_length=64)
        wrapped_dek = WrappedDekSerializer()
        client_side_encrypted = serializers.BooleanField(default=True)
        server_key_custody = serializers.BooleanField(default=False)
        classification_tag = serializers.CharField(default="sensitive_e2ee", max_length=64)
        metadata_labels = serializers.DictField(child=serializers.CharField(), required=False)

    class VaultRotateKeyRequestSerializer(serializers.Serializer[Any]):
        tenant_id = serializers.CharField(max_length=128)
        wrapped_dek = WrappedDekSerializer()
        new_ciphertext_b64 = serializers.CharField(required=False, allow_null=True)
        new_iv_nonce_b64 = serializers.CharField(required=False, allow_null=True)
        new_aad_sha256 = serializers.CharField(required=False, allow_null=True, max_length=64)
        rotation_reason = serializers.CharField(default="scheduled_client_rekey", max_length=128)

    class VaultEnvelopeRecordSerializer(serializers.Serializer[Any]):
        entry_id = serializers.CharField()
        tenant_id = serializers.CharField()
        vault_id = serializers.CharField()
        resource_id = serializers.CharField()
        status = serializers.CharField()
        cipher_algorithm = serializers.CharField()
        ciphertext_b64 = serializers.CharField()
        iv_nonce_b64 = serializers.CharField()
        aad_sha256 = serializers.CharField()
        ciphertext_sha256 = serializers.CharField()
        wrapped_dek = WrappedDekSerializer()
        zero_knowledge_verified = serializers.BooleanField()
        server_key_custody = serializers.BooleanField()
        classification_tag = serializers.CharField()
        metadata_labels = serializers.DictField(child=serializers.CharField())
        created_by = serializers.CharField()
        created_at = serializers.CharField()
        updated_at = serializers.CharField()
        idempotency_key = serializers.CharField(allow_null=True)
        audit_chain_hash = serializers.CharField()
        replayed = serializers.BooleanField()

    class RebacCheckRequestSerializer(serializers.Serializer[Any]):
        tenant_id = serializers.CharField(max_length=128)
        subject_id = serializers.CharField(max_length=128)
        object_type = serializers.CharField(default="e2ee_vault", max_length=64)
        object_id = serializers.CharField(max_length=128)
        permission = serializers.CharField(max_length=64)
        consistency_token = serializers.CharField(required=False, allow_null=True)

    class AuditVerificationReportSerializer(serializers.Serializer[Any]):
        table_name = serializers.CharField()
        tenant_id = serializers.CharField()
        total_entries = serializers.IntegerField()
        valid = serializers.BooleanField()
        first_corrupted_seq_id = serializers.IntegerField(allow_null=True)
        failure_reason = serializers.CharField(allow_null=True)
        head_hash = serializers.CharField()
        verified_at = serializers.CharField()

    class OtelMetricsSnapshotSerializer(serializers.Serializer[Any]):
        feature_id = serializers.CharField()
        contract_id = serializers.CharField()
        service_name = serializers.CharField()
        vault_entries_sealed = serializers.IntegerField()
        vault_entries_accessed = serializers.IntegerField()
        plaintext_rejections = serializers.IntegerField()
        idempotency_replays = serializers.IntegerField()
        idempotency_conflicts = serializers.IntegerField()
        tenant_idor_blocks = serializers.IntegerField()
        rebac_checks_total = serializers.IntegerField()
        rebac_cache_hits = serializers.IntegerField()
        rebac_cache_misses = serializers.IntegerField()
        rebac_fail_closed_denials = serializers.IntegerField()
        rebac_cached_p50_ms = serializers.FloatField()
        rebac_cached_p99_ms = serializers.FloatField()
        rebac_sla_target_ms = serializers.FloatField()
        rebac_sla_compliant = serializers.BooleanField()
        audit_entries_total = serializers.IntegerField()
        backend_state = serializers.CharField()

    class _ZeroKnowledgeE2EEVaultViewSet(viewsets.ViewSet):
        """DRF ViewSet for R07-F18 Zero-Knowledge E2EE Sensitive Vault Mode."""

        serializer_class = VaultEnvelopeRecordSerializer
        renderer_classes = [JSONRenderer, ServerSentEventRenderer]
        vault_service: ZeroKnowledgeVaultService | None = None

        def _service(self) -> ZeroKnowledgeVaultService:
            return self.vault_service or get_default_vault_service()

        @staticmethod
        def _extract_headers(request: Request) -> dict[str, str]:
            headers: dict[str, str] = {}
            for key, value in request.headers.items():
                headers[key.lower()] = str(value)
            if "authorization" not in headers and "HTTP_AUTHORIZATION" in request.META:
                headers["authorization"] = str(request.META["HTTP_AUTHORIZATION"])
            if "idempotency-key" not in headers and "HTTP_IDEMPOTENCY_KEY" in request.META:
                headers["idempotency-key"] = str(request.META["HTTP_IDEMPOTENCY_KEY"])
            return headers

        def _handle_error(
            self,
            exc: Exception,
            *,
            tenant_id: str | None = None,
            actor_id: str | None = None,
        ) -> Response:
            if isinstance(exc, ZeroKnowledgeViolationError):
                if tenant_id and actor_id:
                    self._service().record_plaintext_rejection(
                        tenant_id=tenant_id, actor_id=actor_id, reason=exc.detail
                    )
                return Response(exc.to_payload(), status=exc.status_code)
            if isinstance(exc, VaultDomainError):
                return Response(exc.to_payload(), status=exc.status_code)
            if isinstance(exc, ValidationError):
                if tenant_id and actor_id:
                    self._service().record_plaintext_rejection(
                        tenant_id=tenant_id, actor_id=actor_id, reason="schema_validation_failed"
                    )
                return Response(
                    {
                        "error_code": "validation_error",
                        "detail": str(exc),
                        "feature_id": FEATURE_ID,
                    },
                    status=status.HTTP_422_UNPROCESSABLE_ENTITY,
                )
            return Response(
                {"error_code": "internal_error", "detail": str(exc), "feature_id": FEATURE_ID},
                status=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )

        @_schema_decorator(
            summary="List tenant-scoped zero-knowledge E2EE vault envelopes",
            responses={200: VaultEnvelopeRecordSerializer(many=True)},
            tags=[FEATURE_ID],
        )
        def list(self, request: Request) -> Response:
            svc = self._service()
            try:
                principal = svc.authenticator.authenticate_headers(self._extract_headers(request))
                vault_id_param = request.query_params.get("vault_id")
                entries = svc.list_vault_entries(principal, vault_id=vault_id_param)
                return Response(
                    {"items": [item.model_dump(mode="json") for item in entries], "count": len(entries)},
                    status=status.HTTP_200_OK,
                )
            except Exception as exc:  # noqa: BLE001
                return self._handle_error(exc)

        @_schema_decorator(
            summary="Seal a client-encrypted zero-knowledge vault envelope",
            request=VaultSealRequestSerializer,
            responses={201: VaultEnvelopeRecordSerializer, 200: VaultEnvelopeRecordSerializer},
            tags=[FEATURE_ID],
        )
        def create(self, request: Request) -> Response:
            svc = self._service()
            tenant_id: str | None = None
            actor_id: str | None = None
            try:
                headers = self._extract_headers(request)
                principal = svc.authenticator.authenticate_headers(headers)
                tenant_id = principal.tenant_id
                actor_id = principal.subject_id
                seal_req = VaultSealRequest.model_validate(request.data)
                record, event = svc.seal_vault_entry(
                    principal,
                    seal_req,
                    idempotency_key=headers.get("idempotency-key"),
                )
                http_status = status.HTTP_200_OK if record.replayed else status.HTTP_201_CREATED
                resp = Response(
                    {"record": record.model_dump(mode="json"), "cloudevent": event.model_dump(mode="json")},
                    status=http_status,
                )
                resp["X-CloudEvent-Id"] = event.id
                resp["X-CloudEvent-Type"] = event.type
                return resp
            except Exception as exc:  # noqa: BLE001
                return self._handle_error(exc, tenant_id=tenant_id, actor_id=actor_id)

        @_schema_decorator(
            summary="Retrieve a single ciphertext-only E2EE vault envelope",
            responses={200: VaultEnvelopeRecordSerializer},
            tags=[FEATURE_ID],
        )
        def retrieve(self, request: Request, pk: str | None = None) -> Response:
            svc = self._service()
            try:
                principal = svc.authenticator.authenticate_headers(self._extract_headers(request))
                record = svc.get_vault_entry(principal, str(pk or ""))
                return Response(record.model_dump(mode="json"), status=status.HTTP_200_OK)
            except Exception as exc:  # noqa: BLE001
                return self._handle_error(exc)

        @_schema_decorator(
            summary="Revoke a zero-knowledge vault envelope",
            responses={200: VaultEnvelopeRecordSerializer},
            tags=[FEATURE_ID],
        )
        def destroy(self, request: Request, pk: str | None = None) -> Response:
            svc = self._service()
            try:
                principal = svc.authenticator.authenticate_headers(self._extract_headers(request))
                record, event = svc.revoke_vault_entry(principal, str(pk or ""))
                return Response(
                    {"record": record.model_dump(mode="json"), "cloudevent": event.model_dump(mode="json")},
                    status=status.HTTP_200_OK,
                )
            except Exception as exc:  # noqa: BLE001
                return self._handle_error(exc)

        @_schema_decorator(
            summary="Rotate client-wrapped DEK for an E2EE vault envelope",
            request=VaultRotateKeyRequestSerializer,
            responses={200: VaultEnvelopeRecordSerializer},
            tags=[FEATURE_ID],
        )
        @action(detail=True, methods=["post"], url_path="rotate-key")
        def rotate_key(self, request: Request, pk: str | None = None) -> Response:
            svc = self._service()
            tenant_id: str | None = None
            actor_id: str | None = None
            try:
                principal = svc.authenticator.authenticate_headers(self._extract_headers(request))
                tenant_id = principal.tenant_id
                actor_id = principal.subject_id
                rot_req = VaultRotateKeyRequest.model_validate(request.data)
                record, event = svc.rotate_vault_key(principal, str(pk or ""), rot_req)
                return Response(
                    {"record": record.model_dump(mode="json"), "cloudevent": event.model_dump(mode="json")},
                    status=status.HTTP_200_OK,
                )
            except Exception as exc:  # noqa: BLE001
                return self._handle_error(exc, tenant_id=tenant_id, actor_id=actor_id)

        @_schema_decorator(
            summary="Evaluate Zanzibar ReBAC permission via contracts.auth.rebac.grpc.v1",
            request=RebacCheckRequestSerializer,
            responses={200: RebacCheckRequestSerializer},
            tags=[FEATURE_ID],
        )
        @action(detail=False, methods=["post"], url_path="rebac-check")
        def rebac_check(self, request: Request) -> Response:
            svc = self._service()
            try:
                principal = svc.authenticator.authenticate_headers(self._extract_headers(request))
                check_req = RebacCheckRequest.model_validate(request.data)
                result = svc.check_rebac(principal, check_req)
                return Response(result.model_dump(mode="json"), status=status.HTTP_200_OK)
            except Exception as exc:  # noqa: BLE001
                return self._handle_error(exc)

        @_schema_decorator(
            summary="Verify tamper-evident SHA-256 hash chain for audit ledger",
            responses={200: AuditVerificationReportSerializer},
            tags=[FEATURE_ID],
        )
        @action(detail=False, methods=["get"], url_path="audit/verify")
        def audit_verify(self, request: Request) -> Response:
            svc = self._service()
            try:
                principal = svc.authenticator.authenticate_headers(self._extract_headers(request))
                report = svc.verify_audit_ledger(principal)
                return Response(report.model_dump(mode="json"), status=status.HTTP_200_OK)
            except Exception as exc:  # noqa: BLE001
                return self._handle_error(exc)

        @_schema_decorator(
            summary="Return OTel-compatible metrics snapshot for R07-F18",
            responses={200: OtelMetricsSnapshotSerializer},
            tags=[FEATURE_ID],
        )
        @action(detail=False, methods=["get"], url_path="metrics")
        def metrics(self, request: Request) -> Response:
            svc = self._service()
            try:
                svc.authenticator.authenticate_headers(self._extract_headers(request))
                snapshot = svc.get_metrics_snapshot()
                return Response(snapshot.model_dump(mode="json"), status=status.HTTP_200_OK)
            except Exception as exc:  # noqa: BLE001
                return self._handle_error(exc)

        @_schema_decorator(
            summary="Stream tenant-scoped CloudEvents 1.0 over Server-Sent Events",
            tags=[FEATURE_ID],
        )
        @action(detail=False, methods=["get"], url_path="events", renderer_classes=[ServerSentEventRenderer])
        def events(self, request: Request) -> Response:
            svc = self._service()
            try:
                principal = svc.authenticator.authenticate_headers(self._extract_headers(request))
                frames = svc.iter_sse_events(principal)
                return Response(frames, status=status.HTTP_200_OK, content_type="text/event-stream")
            except Exception as exc:  # noqa: BLE001
                return self._handle_error(exc)

    _ZeroKnowledgeE2EEVaultViewSet.__name__ = "ZeroKnowledgeE2EEVaultViewSet"
    ZeroKnowledgeE2EEVaultViewSet = _ZeroKnowledgeE2EEVaultViewSet
else:
    ServerSentEventRenderer = _StandaloneServerSentEventRenderer
    ZeroKnowledgeE2EEVaultViewSet = None


ASGIApp = Callable[
    [
        dict[str, Any],
        Callable[[], Awaitable[dict[str, Any]]],
        Callable[[dict[str, Any]], Awaitable[None]],
    ],
    Awaitable[None],
]


async def _read_asgi_body(receive: Callable[[], Awaitable[dict[str, Any]]]) -> bytes:
    chunks: list[bytes] = []
    while True:
        message = await receive()
        body = message.get("body", b"")
        if isinstance(body, bytes):
            chunks.append(body)
        if not message.get("more_body", False):
            break
    return b"".join(chunks)


async def _send_asgi_json(
    send: Callable[[dict[str, Any]], Awaitable[None]],
    status_code: int,
    payload: Any,
    extra_headers: list[tuple[bytes, bytes]] | None = None,
) -> None:
    body = json.dumps(payload, sort_keys=True).encode("utf-8")
    headers: list[tuple[bytes, bytes]] = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode("ascii")),
    ]
    if extra_headers:
        headers.extend(extra_headers)
    await send({"type": "http.response.start", "status": status_code, "headers": headers})
    await send({"type": "http.response.body", "body": body, "more_body": False})


def create_standalone_asgi_app(service: ZeroKnowledgeVaultService | None = None) -> ASGIApp:
    """Create a zero-dependency standalone ASGI 3.0 app for R07-F18."""
    svc = service or ZeroKnowledgeVaultService()
    base_prefix = API_ENDPOINT.rstrip("/")

    async def app(
        scope: dict[str, Any],
        receive: Callable[[], Awaitable[dict[str, Any]]],
        send: Callable[[dict[str, Any]], Awaitable[None]],
    ) -> None:
        if scope.get("type") != "http":
            return

        method = str(scope.get("method", "GET")).upper()
        raw_path = str(scope.get("path", "/")).rstrip("/")
        raw_query = scope.get("query_string", b"")
        query_params = parse_qs(raw_query.decode("utf-8") if isinstance(raw_query, bytes) else str(raw_query))
        raw_headers = scope.get("headers", [])
        headers: dict[str, str] = {
            k.decode("latin-1").lower(): v.decode("latin-1")
            for k, v in raw_headers
            if isinstance(k, bytes) and isinstance(v, bytes)
        }

        if raw_path != base_prefix and not raw_path.startswith(f"{base_prefix}/"):
            await _send_asgi_json(
                send,
                404,
                {"error_code": "route_not_found", "detail": f"Unknown path '{raw_path}'", "feature_id": FEATURE_ID},
            )
            return

        subpath = raw_path[len(base_prefix) :].lstrip("/")

        if method == "GET" and subpath == "health":
            await _send_asgi_json(
                send,
                200,
                {
                    "feature_id": FEATURE_ID,
                    "contract_id": CONTRACT_ID,
                    "status": svc.rebac_adapter.backend_state.value,
                    "audit_table": AUDIT_LEDGER_TABLE,
                    "cloudevent_type": CLOUDEVENT_TYPE,
                },
            )
            return

        tenant_id: str | None = None
        actor_id: str | None = None
        try:
            principal = svc.authenticator.authenticate_headers(headers)
            tenant_id = principal.tenant_id
            actor_id = principal.subject_id

            if method == "GET" and subpath == "":
                vault_filter = query_params.get("vault_id", [None])[0]
                entries = svc.list_vault_entries(principal, vault_id=vault_filter)
                await _send_asgi_json(
                    send,
                    200,
                    {"items": [item.model_dump(mode="json") for item in entries], "count": len(entries)},
                )
                return

            if method == "POST" and subpath == "":
                body_bytes = await _read_asgi_body(receive)
                try:
                    raw_payload = json.loads(body_bytes.decode("utf-8") or "{}")
                except ValueError:
                    await _send_asgi_json(
                        send,
                        400,
                        {"error_code": "invalid_json", "detail": "Request body must be valid JSON"},
                    )
                    return
                seal_req = VaultSealRequest.model_validate(raw_payload)
                record, event = svc.seal_vault_entry(
                    principal,
                    seal_req,
                    idempotency_key=headers.get("idempotency-key"),
                )
                status_code = 200 if record.replayed else 201
                await _send_asgi_json(
                    send,
                    status_code,
                    {"record": record.model_dump(mode="json"), "cloudevent": event.model_dump(mode="json")},
                    extra_headers=[
                        (b"x-cloudevent-id", event.id.encode("utf-8")),
                        (b"x-cloudevent-type", event.type.encode("utf-8")),
                    ],
                )
                return

            if method == "POST" and subpath == "rebac-check":
                body_bytes = await _read_asgi_body(receive)
                raw_payload = json.loads(body_bytes.decode("utf-8") or "{}")
                check_req = RebacCheckRequest.model_validate(raw_payload)
                result = svc.check_rebac(principal, check_req)
                await _send_asgi_json(send, 200, result.model_dump(mode="json"))
                return

            if method == "GET" and subpath == "audit/verify":
                report = svc.verify_audit_ledger(principal)
                await _send_asgi_json(send, 200, report.model_dump(mode="json"))
                return

            if method == "GET" and subpath == "metrics":
                snapshot = svc.get_metrics_snapshot()
                await _send_asgi_json(send, 200, snapshot.model_dump(mode="json"))
                return

            if method == "GET" and subpath == "events":
                frames = svc.iter_sse_events(principal)
                sse_body = _render_sse_payload(frames)
                await send(
                    {
                        "type": "http.response.start",
                        "status": 200,
                        "headers": [
                            (b"content-type", b"text/event-stream; charset=utf-8"),
                            (b"cache-control", b"no-cache"),
                            (b"content-length", str(len(sse_body)).encode("ascii")),
                        ],
                    }
                )
                await send({"type": "http.response.body", "body": sse_body, "more_body": False})
                return

            parts = subpath.split("/")
            if len(parts) == 2 and parts[1] == "rotate-key" and method == "POST":
                body_bytes = await _read_asgi_body(receive)
                raw_payload = json.loads(body_bytes.decode("utf-8") or "{}")
                rot_req = VaultRotateKeyRequest.model_validate(raw_payload)
                record, event = svc.rotate_vault_key(principal, parts[0], rot_req)
                await _send_asgi_json(
                    send,
                    200,
                    {"record": record.model_dump(mode="json"), "cloudevent": event.model_dump(mode="json")},
                )
                return

            if len(parts) == 1 and parts[0]:
                if method == "GET":
                    record = svc.get_vault_entry(principal, parts[0])
                    await _send_asgi_json(send, 200, record.model_dump(mode="json"))
                    return
                if method == "DELETE":
                    record, event = svc.revoke_vault_entry(principal, parts[0])
                    await _send_asgi_json(
                        send,
                        200,
                        {"record": record.model_dump(mode="json"), "cloudevent": event.model_dump(mode="json")},
                    )
                    return

            await _send_asgi_json(
                send,
                405,
                {"error_code": "method_not_allowed", "detail": f"{method} not allowed on '{raw_path}'"},
            )
        except ZeroKnowledgeViolationError as exc:
            if tenant_id and actor_id:
                svc.record_plaintext_rejection(tenant_id=tenant_id, actor_id=actor_id, reason=exc.detail)
            await _send_asgi_json(send, exc.status_code, exc.to_payload())
        except VaultDomainError as exc:
            await _send_asgi_json(send, exc.status_code, exc.to_payload())
        except ValidationError as exc:
            if tenant_id and actor_id:
                svc.record_plaintext_rejection(
                    tenant_id=tenant_id, actor_id=actor_id, reason="schema_validation_failed"
                )
            await _send_asgi_json(
                send,
                422,
                {"error_code": "validation_error", "detail": str(exc), "feature_id": FEATURE_ID},
            )
        except ValueError as exc:
            await _send_asgi_json(
                send,
                400,
                {"error_code": "invalid_json", "detail": str(exc), "feature_id": FEATURE_ID},
            )

    return app
