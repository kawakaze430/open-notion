from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import parse_qs

from pydantic import ValidationError

from .auth import AuthPrincipal, HMACTokenAuth
from .contracts import (
    CLOUDEVENT_TYPE,
    ENDPOINT_PATH,
    FEATURE_ID,
    CloudEventEnvelope,
    CRDTError,
    get_contract_descriptor,
)
from .r11_crdt_multiplayer_co_editing_presence_schema import (
    CRDTCompactRequest,
    CRDTDeltaRequest,
    CRDTDeltaSyncRequest,
    PresenceUpdateRequest,
    PropagationBenchmarkRequest,
)
from .r11_crdt_multiplayer_co_editing_presence_service import R11CRDTService

try:
    from django.core.exceptions import ImproperlyConfigured as _DjangoImproperlyConfigured

    _DRF_IMPORT_ERRORS: tuple[type[BaseException], ...] = (ImportError, _DjangoImproperlyConfigured)
except ImportError:
    _DRF_IMPORT_ERRORS = (ImportError,)


def _noop_decorator(*args: Any, **kwargs: Any) -> Callable[[Any], Any]:
    _ = (args, kwargs)

    def _wrap(obj: Any) -> Any:
        return obj

    return _wrap


DRF_AVAILABLE = False
SPECTACULAR_AVAILABLE = False
_RendererBase: Any = object
_ViewSetBase: Any = object
_drf_action: Any = _noop_decorator
_DRFResponse: Any = None
_extend_schema: Any = _noop_decorator
_extend_schema_view: Any = _noop_decorator

try:
    from django.conf import settings as _django_settings
    from django.core.exceptions import ImproperlyConfigured

    if not _django_settings.configured:
        raise ImproperlyConfigured("Django settings are not configured")
    from rest_framework import (
        renderers as _drf_renderers,
        viewsets as _drf_viewsets,
    )
    from rest_framework.decorators import action as _imported_action
    from rest_framework.response import Response as _ImportedDRFResponse

    _RendererBase = _drf_renderers.BaseRenderer
    _ViewSetBase = _drf_viewsets.ViewSet
    _drf_action = _imported_action
    _DRFResponse = _ImportedDRFResponse
    DRF_AVAILABLE = True
except _DRF_IMPORT_ERRORS:
    DRF_AVAILABLE = False

try:
    from django.conf import settings as _django_settings
    from django.core.exceptions import ImproperlyConfigured

    if not _django_settings.configured:
        raise ImproperlyConfigured("Django settings are not configured")
    from drf_spectacular.utils import (
        extend_schema as _imported_extend_schema,
        extend_schema_view as _imported_extend_schema_view,
    )

    _extend_schema = _imported_extend_schema
    _extend_schema_view = _imported_extend_schema_view
    SPECTACULAR_AVAILABLE = True
except _DRF_IMPORT_ERRORS:
    SPECTACULAR_AVAILABLE = False


def format_sse_events(events: list[CloudEventEnvelope]) -> str:
    frames: list[str] = []
    for event in events:
        payload = event.model_dump_json()
        frames.append(f"id: {event.id}\nevent: {event.type}\ndata: {payload}\n\n")
    if not frames:
        frames.append(f": heartbeat {FEATURE_ID} {CLOUDEVENT_TYPE}\n\n")
    return "".join(frames)


class ServerSentEventRenderer(_RendererBase):
    """DRF-compatible Server-Sent Events (SSE) renderer for CloudEvents 1.0 streams."""

    media_type = "text/event-stream"
    format = "sse"
    charset = "utf-8"
    render_style = "binary"

    def render(
        self,
        data: Any,
        accepted_media_type: str | None = None,
        renderer_context: dict[str, Any] | None = None,
    ) -> bytes:
        _ = (accepted_media_type, renderer_context)
        if isinstance(data, bytes):
            return data
        if isinstance(data, str):
            return data.encode("utf-8")
        if isinstance(data, list):
            events: list[CloudEventEnvelope] = []
            for item in data:
                if isinstance(item, CloudEventEnvelope):
                    events.append(item)
                elif isinstance(item, dict):
                    events.append(CloudEventEnvelope.model_validate(item))
            return format_sse_events(events).encode("utf-8")
        return f"data: {json.dumps(data, default=str)}\n\n".encode()


_DEFAULT_AUTH = HMACTokenAuth()
_DEFAULT_SERVICE = R11CRDTService()


def _make_response(payload: Any, *, status_code: int = 200) -> Any:
    if DRF_AVAILABLE and _DRFResponse is not None:
        return _DRFResponse(payload, status=status_code)
    return {"status": status_code, "data": payload}


def _extract_auth_header_drf(request: Any) -> str | None:
    headers = getattr(request, "headers", None)
    if headers is not None and "Authorization" in headers:
        return str(headers["Authorization"])
    meta = getattr(request, "META", None)
    if isinstance(meta, dict) and "HTTP_AUTHORIZATION" in meta:
        return str(meta["HTTP_AUTHORIZATION"])
    return None


def _extract_idempotency_key_drf(request: Any) -> str | None:
    headers = getattr(request, "headers", None)
    if headers is not None and "Idempotency-Key" in headers:
        return str(headers["Idempotency-Key"])
    meta = getattr(request, "META", None)
    if isinstance(meta, dict) and "HTTP_IDEMPOTENCY_KEY" in meta:
        return str(meta["HTTP_IDEMPOTENCY_KEY"])
    return None


def _handle_drf_error(exc: Exception) -> Any:
    if isinstance(exc, CRDTError):
        return _make_response(
            {"error": exc.error_code, "detail": exc.message, "feature_id": FEATURE_ID},
            status_code=exc.status_code,
        )
    if isinstance(exc, ValidationError):
        return _make_response(
            {"error": "validation_error", "detail": exc.errors(), "feature_id": FEATURE_ID},
            status_code=422,
        )
    return _make_response(
        {"error": "internal_error", "detail": str(exc), "feature_id": FEATURE_ID},
        status_code=500,
    )


@_extend_schema_view(
    list=_extend_schema(summary="List CRDT document snapshots for tenant", tags=[FEATURE_ID]),
    retrieve=_extend_schema(summary="Retrieve a single CRDT document snapshot", tags=[FEATURE_ID]),
)
class R11CRDTMultiplayerViewSet(_ViewSetBase):
    """DRF ViewSet exposing R07-F22 R11 CRDT Multiplayer Co-Editing & Presence endpoints."""

    service: R11CRDTService = _DEFAULT_SERVICE
    auth_handler: HMACTokenAuth = _DEFAULT_AUTH

    def _authenticate(self, request: Any) -> AuthPrincipal:
        return self.auth_handler.authenticate_header(_extract_auth_header_drf(request))

    def list(self, request: Any) -> Any:
        try:
            principal = self._authenticate(request)
            tenant_id = str(request.query_params.get("tenant_id", principal.tenant_id))
            snapshots = self.service.list_snapshots(principal, tenant_id)
            return _make_response({"snapshots": [s.model_dump(mode="json") for s in snapshots]}, status_code=200)
        except Exception as exc:
            return _handle_drf_error(exc)

    def retrieve(self, request: Any, pk: str | None = None) -> Any:
        try:
            principal = self._authenticate(request)
            tenant_id = str(request.query_params.get("tenant_id", principal.tenant_id))
            snapshot = self.service.get_snapshot(principal, tenant_id, str(pk or ""))
            return _make_response(snapshot.model_dump(mode="json"), status_code=200)
        except Exception as exc:
            return _handle_drf_error(exc)

    @_extend_schema(summary="Apply Yjs-compatible CRDT delta operations", tags=[FEATURE_ID])
    @_drf_action(detail=False, methods=["post"], url_path="delta")
    def apply_delta(self, request: Any) -> Any:
        try:
            principal = self._authenticate(request)
            body = dict(request.data) if isinstance(request.data, dict) else {}
            if not body.get("idempotency_key"):
                idem = _extract_idempotency_key_drf(request)
                if idem:
                    body["idempotency_key"] = idem
            delta_req = CRDTDeltaRequest.model_validate(body)
            snapshot = self.service.apply_delta(principal, delta_req)
            return _make_response(snapshot.model_dump(mode="json"), status_code=200)
        except Exception as exc:
            return _handle_drf_error(exc)

    @_extend_schema(summary="Compute missing CRDT delta from client state vector", tags=[FEATURE_ID])
    @_drf_action(detail=False, methods=["post"], url_path="sync")
    def sync_delta(self, request: Any) -> Any:
        try:
            principal = self._authenticate(request)
            body = dict(request.data) if isinstance(request.data, dict) else {}
            sync_req = CRDTDeltaSyncRequest.model_validate(body)
            result = self.service.compute_missing_delta(principal, sync_req)
            return _make_response(result.model_dump(mode="json"), status_code=200)
        except Exception as exc:
            return _handle_drf_error(exc)

    @_extend_schema(summary="Compact CRDT operation log into a snapshot", tags=[FEATURE_ID])
    @_drf_action(detail=False, methods=["post"], url_path="compact")
    def compact(self, request: Any) -> Any:
        try:
            principal = self._authenticate(request)
            body = dict(request.data) if isinstance(request.data, dict) else {}
            if not body.get("idempotency_key"):
                idem = _extract_idempotency_key_drf(request)
                if idem:
                    body["idempotency_key"] = idem
            compact_req = CRDTCompactRequest.model_validate(body)
            snapshot = self.service.compact_snapshot(principal, compact_req)
            return _make_response(snapshot.model_dump(mode="json"), status_code=200)
        except Exception as exc:
            return _handle_drf_error(exc)

    @_extend_schema(summary="Manage live multiplayer presence and cursors", tags=[FEATURE_ID])
    @_drf_action(detail=False, methods=["get", "post", "delete"], url_path="presence")
    def presence(self, request: Any) -> Any:
        try:
            principal = self._authenticate(request)
            method = str(getattr(request, "method", "GET")).upper()
            if method == "POST":
                body = dict(request.data) if isinstance(request.data, dict) else {}
                pres_req = PresenceUpdateRequest.model_validate(body)
                result = self.service.update_presence(principal, pres_req)
                return _make_response(result.model_dump(mode="json"), status_code=200)
            tenant_id = str(request.query_params.get("tenant_id", principal.tenant_id))
            document_id = str(request.query_params.get("document_id", ""))
            if method == "DELETE":
                client_id = str(request.query_params.get("client_id", ""))
                result = self.service.remove_presence(principal, tenant_id, document_id, client_id)
                return _make_response(result.model_dump(mode="json"), status_code=200)
            result = self.service.get_presence(principal, tenant_id, document_id)
            return _make_response(result.model_dump(mode="json"), status_code=200)
        except Exception as exc:
            return _handle_drf_error(exc)

    @_extend_schema(summary="Run 25-editor CRDT fan-out propagation latency benchmark", tags=[FEATURE_ID])
    @_drf_action(detail=False, methods=["post"], url_path="benchmark")
    def benchmark(self, request: Any) -> Any:
        try:
            principal = self._authenticate(request)
            body = dict(request.data) if isinstance(request.data, dict) else {}
            bench_req = PropagationBenchmarkRequest.model_validate(body)
            result = self.service.run_propagation_benchmark(principal, bench_req)
            return _make_response(result.model_dump(mode="json"), status_code=200)
        except Exception as exc:
            return _handle_drf_error(exc)

    @_extend_schema(summary="List tamper-evident SHA-256 audit entries", tags=[FEATURE_ID])
    @_drf_action(detail=False, methods=["get"], url_path="audit")
    def audit(self, request: Any) -> Any:
        try:
            principal = self._authenticate(request)
            tenant_id = str(request.query_params.get("tenant_id", principal.tenant_id))
            entries = self.service.list_audit_entries(principal, tenant_id)
            return _make_response({"entries": [e.model_dump(mode="json") for e in entries]}, status_code=200)
        except Exception as exc:
            return _handle_drf_error(exc)

    @_extend_schema(summary="Verify SHA-256 hash-chained audit trail integrity", tags=[FEATURE_ID])
    @_drf_action(detail=False, methods=["get"], url_path="audit/verify")
    def audit_verify(self, request: Any) -> Any:
        try:
            principal = self._authenticate(request)
            tenant_id = str(request.query_params.get("tenant_id", principal.tenant_id))
            result = self.service.verify_audit_chain(principal, tenant_id)
            return _make_response(result.model_dump(mode="json"), status_code=200)
        except Exception as exc:
            return _handle_drf_error(exc)

    @_extend_schema(summary="Return OTel-compatible CRDT metrics snapshot", tags=[FEATURE_ID])
    @_drf_action(detail=False, methods=["get"], url_path="metrics")
    def metrics(self, request: Any) -> Any:
        try:
            principal = self._authenticate(request)
            snap = self.service.get_metrics(principal)
            return _make_response(snap.model_dump(mode="json"), status_code=200)
        except Exception as exc:
            return _handle_drf_error(exc)

    @_extend_schema(summary="Stream CloudEvents 1.0 via Server-Sent Events (SSE)", tags=[FEATURE_ID])
    @_drf_action(detail=False, methods=["get"], url_path="events", renderer_classes=[ServerSentEventRenderer])
    def events(self, request: Any) -> Any:
        try:
            principal = self._authenticate(request)
            tenant_id = str(request.query_params.get("tenant_id", principal.tenant_id))
            document_id = request.query_params.get("document_id")
            ev_list = self.service.stream_events(
                principal,
                tenant_id,
                document_id=str(document_id) if document_id else None,
            )
            return _make_response(format_sse_events(ev_list), status_code=200)
        except Exception as exc:
            return _handle_drf_error(exc)

    @_extend_schema(summary="Return R07-F22 contract metadata", tags=[FEATURE_ID])
    @_drf_action(detail=False, methods=["get"], url_path="contract")
    def contract(self, request: Any) -> Any:
        _ = request
        return _make_response(get_contract_descriptor().model_dump(mode="json"), status_code=200)

    @_extend_schema(summary="Return CRDT service health and relay mode", tags=[FEATURE_ID])
    @_drf_action(detail=False, methods=["get"], url_path="health")
    def health(self, request: Any) -> Any:
        _ = request
        return _make_response(
            {
                "status": "ok",
                "feature_id": FEATURE_ID,
                "relay_mode": self.service.relay_mode.value,
                "relay_available": self.service.relay.available,
            },
            status_code=200,
        )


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
) -> None:
    headers = [
        (b"content-type", content_type.encode("ascii")),
        (b"content-length", str(len(body)).encode("ascii")),
        (b"x-feature-id", FEATURE_ID.encode("ascii")),
    ]
    await send({"type": "http.response.start", "status": status_code, "headers": headers})
    await send({"type": "http.response.body", "body": body, "more_body": False})


def _parse_headers(scope: dict[str, Any]) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for raw_k, raw_v in scope.get("headers", []):
        key = raw_k.decode("latin-1").lower() if isinstance(raw_k, bytes) else str(raw_k).lower()
        val = raw_v.decode("latin-1") if isinstance(raw_v, bytes) else str(raw_v)
        parsed[key] = val
    return parsed


def _parse_query(scope: dict[str, Any]) -> dict[str, str]:
    raw_qs = scope.get("query_string", b"")
    qs_str = raw_qs.decode("utf-8") if isinstance(raw_qs, bytes) else str(raw_qs)
    parsed = parse_qs(qs_str, keep_blank_values=False)
    return {k: v[0] for k, v in parsed.items() if v}


def _strip_endpoint_prefix(path: str) -> str:
    normalized = path.rstrip("/") or "/"
    prefix = ENDPOINT_PATH.rstrip("/")
    if normalized == prefix:
        return "/"
    if normalized.startswith(f"{prefix}/"):
        return normalized[len(prefix) :]
    return normalized


def create_standalone_asgi_app(
    *,
    service: R11CRDTService | None = None,
    auth: HMACTokenAuth | None = None,
) -> ASGIApp:
    """Create a zero-dependency standalone ASGI 3.0 application for R07-F22."""
    active_service = service if service is not None else R11CRDTService()
    active_auth = auth if auth is not None else HMACTokenAuth()

    async def _app(scope: dict[str, Any], receive: ASGIReceive, send: ASGISend) -> None:
        if scope.get("type") != "http":
            return
        method = str(scope.get("method", "GET")).upper()
        subpath = _strip_endpoint_prefix(str(scope.get("path", "/")))
        headers = _parse_headers(scope)
        query = _parse_query(scope)

        if method == "GET" and subpath == "/health":
            payload = {
                "status": "ok",
                "feature_id": FEATURE_ID,
                "relay_mode": active_service.relay_mode.value,
                "relay_available": active_service.relay.available,
            }
            await _send_asgi_response(send, status_code=200, body=json.dumps(payload).encode("utf-8"))
            return

        if method == "GET" and subpath == "/contract":
            payload = get_contract_descriptor().model_dump(mode="json")
            await _send_asgi_response(send, status_code=200, body=json.dumps(payload).encode("utf-8"))
            return

        try:
            principal = active_auth.authenticate_header(headers.get("authorization"))
            raw_body = await _read_asgi_body(receive)
            body_dict: dict[str, Any] = {}
            if raw_body:
                parsed_json = json.loads(raw_body.decode("utf-8"))
                if not isinstance(parsed_json, dict):
                    raise ValueError("JSON request body must be an object")
                body_dict = parsed_json

            if method == "POST" and subpath == "/delta":
                if not body_dict.get("idempotency_key") and headers.get("idempotency-key"):
                    body_dict["idempotency_key"] = headers["idempotency-key"]
                delta_req = CRDTDeltaRequest.model_validate(body_dict)
                snap = active_service.apply_delta(principal, delta_req)
                await _send_asgi_response(send, status_code=200, body=snap.model_dump_json().encode("utf-8"))
                return

            if method == "POST" and subpath == "/sync":
                sync_req = CRDTDeltaSyncRequest.model_validate(body_dict)
                res = active_service.compute_missing_delta(principal, sync_req)
                await _send_asgi_response(send, status_code=200, body=res.model_dump_json().encode("utf-8"))
                return

            if method == "POST" and subpath == "/compact":
                if not body_dict.get("idempotency_key") and headers.get("idempotency-key"):
                    body_dict["idempotency_key"] = headers["idempotency-key"]
                compact_req = CRDTCompactRequest.model_validate(body_dict)
                snap = active_service.compact_snapshot(principal, compact_req)
                await _send_asgi_response(send, status_code=200, body=snap.model_dump_json().encode("utf-8"))
                return

            if subpath == "/presence":
                if method == "POST":
                    pres_req = PresenceUpdateRequest.model_validate(body_dict)
                    pres_res = active_service.update_presence(principal, pres_req)
                    await _send_asgi_response(send, status_code=200, body=pres_res.model_dump_json().encode("utf-8"))
                    return
                tenant_id = query.get("tenant_id", principal.tenant_id)
                document_id = query.get("document_id", "")
                if method == "DELETE":
                    client_id = query.get("client_id", "")
                    pres_res = active_service.remove_presence(principal, tenant_id, document_id, client_id)
                    await _send_asgi_response(send, status_code=200, body=pres_res.model_dump_json().encode("utf-8"))
                    return
                if method == "GET":
                    pres_res = active_service.get_presence(principal, tenant_id, document_id)
                    await _send_asgi_response(send, status_code=200, body=pres_res.model_dump_json().encode("utf-8"))
                    return

            if method == "POST" and subpath == "/benchmark":
                bench_req = PropagationBenchmarkRequest.model_validate(body_dict)
                bench_res = active_service.run_propagation_benchmark(principal, bench_req)
                await _send_asgi_response(send, status_code=200, body=bench_res.model_dump_json().encode("utf-8"))
                return

            if method == "GET" and subpath == "/audit":
                tenant_id = query.get("tenant_id", principal.tenant_id)
                entries = active_service.list_audit_entries(principal, tenant_id)
                audit_payload = {"entries": [e.model_dump(mode="json") for e in entries]}
                await _send_asgi_response(send, status_code=200, body=json.dumps(audit_payload).encode("utf-8"))
                return

            if method == "GET" and subpath == "/audit/verify":
                tenant_id = query.get("tenant_id", principal.tenant_id)
                verify_res = active_service.verify_audit_chain(principal, tenant_id)
                await _send_asgi_response(send, status_code=200, body=verify_res.model_dump_json().encode("utf-8"))
                return

            if method == "GET" and subpath == "/metrics":
                metrics_snap = active_service.get_metrics(principal)
                await _send_asgi_response(send, status_code=200, body=metrics_snap.model_dump_json().encode("utf-8"))
                return

            if method == "GET" and subpath == "/events":
                tenant_id = query.get("tenant_id", principal.tenant_id)
                event_doc_id = query.get("document_id")
                events = active_service.stream_events(principal, tenant_id, document_id=event_doc_id)
                sse_body = format_sse_events(events).encode("utf-8")
                await _send_asgi_response(send, status_code=200, body=sse_body, content_type="text/event-stream")
                return

            if method == "GET" and subpath in ("/", "/snapshots"):
                tenant_id = query.get("tenant_id", principal.tenant_id)
                snaps = active_service.list_snapshots(principal, tenant_id)
                snaps_payload = {"snapshots": [s.model_dump(mode="json") for s in snaps]}
                await _send_asgi_response(send, status_code=200, body=json.dumps(snaps_payload).encode("utf-8"))
                return

            if method == "GET" and subpath.startswith("/snapshots/"):
                doc_id = subpath.removeprefix("/snapshots/")
                tenant_id = query.get("tenant_id", principal.tenant_id)
                snap = active_service.get_snapshot(principal, tenant_id, doc_id)
                await _send_asgi_response(send, status_code=200, body=snap.model_dump_json().encode("utf-8"))
                return

            await _send_asgi_response(
                send,
                status_code=404,
                body=json.dumps({"error": "not_found", "path": subpath}).encode("utf-8"),
            )
        except CRDTError as exc:
            err_body = json.dumps({"error": exc.error_code, "detail": exc.message, "feature_id": FEATURE_ID})
            await _send_asgi_response(send, status_code=exc.status_code, body=err_body.encode("utf-8"))
        except (ValidationError, ValueError) as exc:
            detail: Any = exc.errors() if isinstance(exc, ValidationError) else str(exc)
            err_body = json.dumps({"error": "validation_error", "detail": detail, "feature_id": FEATURE_ID})
            await _send_asgi_response(send, status_code=422, body=err_body.encode("utf-8"))

    return _app
