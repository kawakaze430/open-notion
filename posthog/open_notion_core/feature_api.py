"""Shared request, transaction and replay rules for the R07 feature endpoints."""

from __future__ import annotations

import json
import time
import uuid
from abc import ABC, abstractmethod
from collections.abc import Iterator
from typing import Any, Protocol, cast

from django.db import transaction
from django.http import Http404
from django.http.response import HttpResponseBase
from django.middleware.csrf import get_token
from django.utils.module_loading import import_string

from rest_framework import serializers
from rest_framework.exceptions import APIException
from rest_framework.parsers import JSONParser
from rest_framework.permissions import BasePermission
from rest_framework.renderers import JSONRenderer
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from posthog.open_notion_core.auth_guard import (
    PERMISSION_ALIASES,
    AuthenticatedPrincipal,
    AuthGuardError,
    append_usage_ledger,
    check_circuit_breaker,
    check_idempotency,
    enforce_rate_limit,
    error_response,
    no_store_response,
    save_idempotency,
    sha256_hex,
)
from posthog.open_notion_core.batch1_repository import Batch1Repository, VersionConflictError
from posthog.open_notion_core.feature_results import MutationResult, Result, Row
from posthog.open_notion_core.usage_views import (
    OpenNotionAuthentication,
    PageInput,
    ServerSentEventRenderer,
    wants_stream,
)

__all__ = ["FeatureView", "Result", "Row", "frame"]


class StreamFactory(Protocol):
    def __call__(self, stream: Iterator[str], *, endpoint: str) -> HttpResponseBase: ...


# Keep the isolated app independent of the project-wide DRF router and its plugin type graph.
sse_streaming_response: StreamFactory = import_string("posthog.api.streaming.sse_streaming_response")


def frame(name: str, data: Row, event_id: str = "") -> str:
    prefix = f"id: {event_id}\n" if event_id else ""
    return f"{prefix}event: {name}\ndata: {json.dumps(data, allow_nan=False)}\n\n"


def record_key(value: str | None) -> str | None:
    if value is None:
        return None
    try:
        return str(uuid.UUID(value))
    except ValueError as exc:
        raise Http404 from exc


class FeatureAccess(BasePermission):
    def has_permission(self, request: Request, view: APIView) -> bool:
        principal = request.auth
        project = request.query_params.get("project_id")
        return isinstance(principal, AuthenticatedPrincipal) and project in (None, principal.tenant_id)


class FeatureView(APIView, ABC):
    # The authenticator validates tenant membership, operation grant and session CSRF before any replay.
    authentication_classes = [OpenNotionAuthentication]
    permission_classes = [FeatureAccess]
    parser_classes = [JSONParser]
    renderer_classes = [JSONRenderer, ServerSentEventRenderer]
    feature: str
    repo: Batch1Repository[Any]
    fields: frozenset[str]
    service: str

    @abstractmethod
    def compute(self, who: AuthenticatedPrincipal, key: str, data: Row, degraded: bool) -> Result:
        """Compute a tenant-scoped feature result inside the reserved write transaction."""

    def handle_exception(self, exc: Exception) -> Response:
        if isinstance(exc, AuthGuardError):
            return error_response(exc)
        if isinstance(exc, VersionConflictError):
            return error_response(AuthGuardError(409, "version_conflict", "Reload the latest record."))
        if isinstance(exc, Http404):
            return error_response(AuthGuardError(404, "not_found", "Record not found."))
        if isinstance(exc, APIException):
            return error_response(AuthGuardError(exc.status_code, exc.default_code, str(exc.detail)))
        return super().handle_exception(exc)

    def finalize_response(self, request: Request, response: Response, *args: Any, **kwargs: Any) -> Response:
        result = super().finalize_response(request, response, *args, **kwargs)
        result["Cache-Control"] = "no-store"
        return result

    def progress(self, row: Row, cursor: str) -> Iterator[str]:
        if cursor:
            raise serializers.ValidationError("Unknown event ID.")
        yield frame("completed", {"record_id": row["id"], "status": row["status"], "version": row["version"]})

    def get(self, request: Request, record_id: str | None = None) -> HttpResponseBase:
        principal = cast(AuthenticatedPrincipal, request.auth)
        tenant = principal.tenant_id
        enforce_rate_limit(tenant, f"{self.feature}:read")
        params = request.query_params
        ids = [value for value in (record_id, params.get("id"), params.get("record_id")) if value is not None]
        if len(set(ids)) > 1:
            raise serializers.ValidationError("Conflicting record identifiers.")
        target = record_key(ids[0]) if ids else None
        data: Row = {"feature_id": self.feature}
        if target:
            row = self.repo.get_for_tenant(tenant, target)
            if row is None:
                raise Http404
            rows = [row]
            data["record"] = row
        else:
            page = PageInput(data=params)
            page.is_valid(raise_exception=True)
            try:
                rows, cursor = self.repo.list_for_tenant_cursor(tenant, **page.validated_data)
            except ValueError as exc:
                raise serializers.ValidationError("Invalid cursor.") from exc
            data.update(results=rows, count=len(rows), next_cursor=cursor)
        response: HttpResponseBase
        if wants_stream(request):
            last = request.headers.get("Last-Event-ID", "")
            if last and not target:
                raise serializers.ValidationError("Resume a single record.")
            events = (event for item in rows for event in self.progress(item, last))
            first = next(events, frame("empty", {}))

            def stream() -> Iterator[str]:
                yield first
                yield from events

            response = sse_streaming_response(stream(), endpoint=self.feature)
        else:
            data["can_write"] = bool(principal.permissions & (PERMISSION_ALIASES["open_notion:write"] | {"*"}))
            response = no_store_response(data)
        if principal.auth_method == "django_session":
            response["X-CSRFToken"] = get_token(request._request)
        return response

    def post(self, request: Request, record_id: str | None = None) -> Response:
        if record_id is not None:
            raise Http404
        return self._write(request, None)

    def patch(self, request: Request, record_id: str | None = None) -> Response:
        if record_id is None:
            raise Http404
        return self._write(request, record_key(record_id))

    def delete(self, request: Request, record_id: str | None = None) -> Response:
        target = record_id or request.query_params.get("id") or request.query_params.get("record_id")
        if target is None or any(request.query_params.get(k, target) != target for k in ("id", "record_id")):
            raise serializers.ValidationError("Supply one record identifier.")
        return self._write(request, record_key(target))

    def _write(self, request: Request, target: str | None) -> Response:
        who = cast(AuthenticatedPrincipal, request.auth)
        tenant, actor = who.tenant_id, who.actor_id
        key = request.headers.get("Idempotency-Key", "")
        route = f"{self.feature}:{request.method}:{target or 'collection'}"
        enforce_rate_limit(tenant, f"{self.feature}:write")
        data = request.data
        if not isinstance(data, dict) or not data:
            raise serializers.ValidationError("Expected a non-empty JSON object.")
        if target:
            version = data.get("expected_version")
            if type(version) is not int or not 1 <= version < 2**31:
                raise serializers.ValidationError("Supply the current integer expected_version.")
            if request.method == "DELETE" and set(data) != {"expected_version"}:
                raise serializers.ValidationError("Delete accepts only expected_version.")
        elif data.keys() - self.fields - {"schema_version"} or data.get("schema_version", 1) != 1:
            raise serializers.ValidationError("Invalid fields or schema version.")
        try:
            if type(data.get("schema_version", 1)) is not int or len(json.dumps(data, allow_nan=False)) > 2**21:
                raise ValueError
            with transaction.atomic():
                replay = check_idempotency(tenant, actor, route, key, data)
                if replay is not None:
                    status, body = replay
                    return no_store_response(body, status)
                result = self._mutate(who, target, key, data, str(request.method))
                append_usage_ledger(
                    tenant_id=tenant,
                    actor_id=actor,
                    feature_id=self.feature,
                    resource_id=target or result.body["record"]["id"],
                    units_consumed=result.units,
                    cost_usd_micros=result.cost,
                )
                save_idempotency(tenant, actor, route, key, data, result.status, result.body)
                return no_store_response(result.body, result.status)
        except (ValueError, OverflowError, RecursionError) as exc:
            raise serializers.ValidationError("Invalid or out-of-bounds feature payload.") from exc

    def _mutate(
        self, who: AuthenticatedPrincipal, target: str | None, key: str, data: Row, method: str
    ) -> MutationResult:
        tenant = who.tenant_id
        started = time.perf_counter()
        if method == "DELETE" and target:
            if not self.repo.soft_delete(tenant, target, expected_version=data["expected_version"]):
                raise Http404
            return MutationResult(200, {"feature_id": self.feature, "id": target, "deleted": True}, 0, 0)

        if target:
            row = self.repo.get_for_tenant(tenant, target)
            if row is None:
                raise Http404
            status, payload = self.edit(row, data)
            checksum = sha256_hex(json.dumps([tenant, self.feature, target, status, payload], sort_keys=True))
            units = cost = 0
        else:
            service = self.service_key(data)
            degraded = False
            try:
                check_circuit_breaker(tenant, service)
            except AuthGuardError as exc:
                if exc.code != "circuit_breaker_open":
                    raise
                degraded = True
            payload, checksum, units, cost = self.compute(who, key, data, degraded)
            status = "degraded_fallback" if degraded else "completed"
        fields: Row = {
            "tenant_id": tenant,
            "payload_json": payload,
            "status": status,
            "audit_checksum": checksum,
            "latency_ms": (time.perf_counter() - started) * 1000,
            "extra_fields": {"actor_id": who.actor_id, "domain_ref": payload.get("period", self.feature)},
        }
        if target:
            try:
                saved = self.repo.update_record(record_id=target, expected_version=data["expected_version"], **fields)
            except KeyError as exc:
                raise Http404 from exc
        else:
            saved = self.repo.create_record(idempotency_key=key, **fields)
        return MutationResult(200 if target else 201, {"feature_id": self.feature, "record": saved}, units, cost)

    def service_key(self, data: Row) -> str:
        return self.service

    def edit(self, row: Row, data: Row) -> tuple[str, Row]:
        if set(data) - {"expected_version", "status", "annotations"} or len(data) == 1:
            raise serializers.ValidationError("Supply status or annotations.")
        status = data.get("status", row["status"])
        if status not in ("completed", "degraded_fallback", "archived", "reviewed"):
            raise serializers.ValidationError("Invalid record status.")
        payload = dict(row["payload_json"])
        if "annotations" in data:
            if not isinstance(data["annotations"], dict):
                raise serializers.ValidationError("Invalid annotations.")
            payload["annotations"] = data["annotations"]
        return status, payload
