"""Saved project usage reports. No record IDs or tenancy are accepted from the body."""

from __future__ import annotations

import json
import uuid
from collections.abc import Mapping
from typing import Any, cast

from django.db import transaction
from django.db.models import Sum
from django.http import Http404, HttpResponse
from django.middleware.csrf import get_token

from rest_framework import serializers
from rest_framework.authentication import BaseAuthentication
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
    authenticate_request,
    check_idempotency,
    enforce_rate_limit,
    error_response,
    no_store_response,
    save_idempotency,
    sha256_hex,
    sse_event_response,
)
from posthog.open_notion_core.batch1_repository import Batch1Repository, VersionConflictError
from posthog.open_notion_core.models import OpenNotionUsageLedger, OpenNotionUsageView


class OpenNotionAuthentication(BaseAuthentication):
    def authenticate(self, request: Request) -> tuple[Any, AuthenticatedPrincipal]:
        principal = authenticate_request(
            request,
            required_permission="open_notion:read"
            if request.method in ("GET", "HEAD", "OPTIONS")
            else "open_notion:write",
        )
        return getattr(request._request, "user", None), principal


class HasProjectAccess(BasePermission):
    def has_permission(self, request: Request, view: APIView) -> bool:
        return isinstance(request.auth, AuthenticatedPrincipal) and request.auth.tenant_id == str(
            view.kwargs["project_id"]
        )


class ServerSentEventRenderer(JSONRenderer):
    media_type = "text/event-stream"
    format = "sse"

    def render(
        self, data: Any, accepted_media_type: str | None = None, renderer_context: Mapping[str, Any] | None = None
    ) -> bytes:
        body = super().render(data, accepted_media_type, renderer_context)
        return b"event: message\ndata: " + body + b"\n\n"


def wants_stream(request: Request) -> bool:
    flag = request.query_params.get("stream", "").lower()
    if flag not in ("", "true", "1", "false", "0"):
        raise serializers.ValidationError({"stream": "Expected true, false, 1 or 0."})
    return flag in ("1", "true") or request.accepted_renderer.format == "sse"


class ViewInput(serializers.Serializer):
    name = serializers.CharField(max_length=100)
    feature_id = serializers.RegexField(r"^(?:R07-F(?:0[1-9]|[1-7][0-9]|80)|control-plane)$")
    expected_version = serializers.IntegerField(min_value=1, max_value=2147483646, required=False)

    def to_internal_value(self, data: Any) -> dict[str, Any]:
        if not isinstance(data, dict) or data.keys() - self.fields.keys():
            raise serializers.ValidationError(
                {"non_field_errors": ["Expected a JSON object with only the documented fields."]}
            )
        for field, value in data.items():
            expected = int if field == "expected_version" else str
            if type(value) is not expected:
                raise serializers.ValidationError({field: "Incorrect value type."})
        return super().to_internal_value(data)


class PageInput(serializers.Serializer):
    limit = serializers.IntegerField(min_value=1, max_value=100, default=25)
    cursor = serializers.CharField(max_length=512, required=False)


def _public(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": row["id"],
        "version": row["version"],
        "name": row["payload_json"]["name"],
        "feature_id": row["domain_ref"],
    }


def _totals(tenant: str, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    groups = (
        OpenNotionUsageLedger.objects.filter(tenant_id=tenant, feature_id__in={r["domain_ref"] for r in rows})
        .values("feature_id")
        .annotate(units=Sum("units_consumed"), cost=Sum("cost_usd_micros"))
    )
    totals: dict[str, Mapping[str, Any]] = {g["feature_id"]: g for g in groups}
    return [
        {
            **_public(row),
            "units": str(totals.get(row["domain_ref"], {}).get("units", 0)),
            "cost_usd_micros": str(totals.get(row["domain_ref"], {}).get("cost", 0)),
        }
        for row in rows
    ]


class UsageViews(APIView):
    authentication_classes = [OpenNotionAuthentication]
    permission_classes = [HasProjectAccess]
    parser_classes = [JSONParser]
    renderer_classes = [JSONRenderer, ServerSentEventRenderer]
    repo = Batch1Repository(OpenNotionUsageView)

    def handle_exception(self, exc: Exception) -> Response:
        if isinstance(exc, AuthGuardError):
            return error_response(exc)
        if isinstance(exc, VersionConflictError):
            return error_response(
                AuthGuardError(409, "version_conflict", "This view changed. Reload to see the latest version.")
            )
        if isinstance(exc, Http404):
            return error_response(AuthGuardError(404, "not_found", "View not found."))
        if isinstance(exc, APIException):
            return error_response(AuthGuardError(exc.status_code, exc.default_code, str(exc.detail)))
        return super().handle_exception(exc)

    def finalize_response(self, request: Request, response: Response, *args: Any, **kwargs: Any) -> Response:
        result = super().finalize_response(request, response, *args, **kwargs)
        result["Cache-Control"] = "no-store"
        return result

    def get(self, request: Request, project_id: int, record_id: uuid.UUID | None = None) -> HttpResponse:
        principal = cast(AuthenticatedPrincipal, request.auth)
        tenant = principal.tenant_id
        enforce_rate_limit(tenant, "usage-views:read")
        stream = wants_stream(request)
        cursor = None
        if record_id is not None:
            row = self.repo.get_for_tenant(tenant, str(record_id))
            if row is None:
                raise Http404
            rows = [row]
        else:
            page = PageInput(data=request.query_params)
            page.is_valid(raise_exception=True)
            try:
                rows, cursor = self.repo.list_for_tenant_cursor(tenant, **page.validated_data)
            except ValueError as exc:
                raise serializers.ValidationError({"cursor": "Invalid cursor."}) from exc
        data = {
            "items": _totals(tenant, rows),
            "next_cursor": cursor,
            "can_write": bool(principal.permissions & (PERMISSION_ALIASES["open_notion:write"] | {"*"})),
        }
        response = sse_event_response("usage.snapshot", data) if stream else no_store_response(data)
        if principal.auth_method == "django_session":
            response["X-CSRFToken"] = get_token(request._request)
        return response

    def post(self, request: Request, project_id: int, record_id: uuid.UUID | None = None) -> Response:
        if record_id is not None:
            raise Http404
        return self._write(request, None)

    def patch(self, request: Request, project_id: int, record_id: uuid.UUID | None = None) -> Response:
        if record_id is None:
            raise Http404
        return self._write(request, str(record_id))

    def delete(self, request: Request, project_id: int, record_id: uuid.UUID | None = None) -> Response:
        if record_id is None:
            raise Http404
        return self._write(request, str(record_id))

    def _write(self, request: Request, record_id: str | None) -> Response:
        principal = cast(AuthenticatedPrincipal, request.auth)
        tenant = principal.tenant_id
        actor = principal.actor_id
        enforce_rate_limit(tenant, "usage-views:write")
        serializer = ViewInput(data=request.data, partial=request.method == "DELETE")
        serializer.is_valid(raise_exception=True)
        data = dict(serializer.validated_data)
        if (record_id is not None) != ("expected_version" in data) or (request.method == "DELETE" and len(data) != 1):
            raise serializers.ValidationError(
                "Supply expected_version only on edit and delete. Delete accepts no other fields."
            )
        key = request.headers.get("Idempotency-Key", "")
        route = f"usage-views:{request.method}:{record_id or 'collection'}"
        with transaction.atomic():
            replay = check_idempotency(tenant, actor, route, key, data)
            if replay:
                status, body = replay
                return no_store_response(body, status)
            status, body = self._mutate(principal, record_id, key, data, str(request.method))
            append_usage_ledger(
                tenant_id=tenant,
                actor_id=actor,
                feature_id="control-plane",
                resource_id=body["id"],
                units_consumed=1,
                cost_usd_micros=0,
            )
            save_idempotency(tenant, actor, route, key, data, status, body)
            return no_store_response(body, status)

    def _mutate(
        self, principal: AuthenticatedPrincipal, record_id: str | None, key: str, data: dict[str, Any], method: str
    ) -> tuple[int, dict[str, Any]]:
        tenant = principal.tenant_id
        if method == "DELETE" and record_id:
            if not self.repo.soft_delete(tenant, record_id, expected_version=data["expected_version"]):
                raise Http404
            return 200, {"deleted": True, "id": record_id}
        payload = {"name": data["name"], "feature_id": data["feature_id"]}
        checksum = sha256_hex(json.dumps([tenant, record_id, data], sort_keys=True))
        fields: dict[str, Any] = {
            "tenant_id": tenant,
            "status": "active",
            "payload_json": payload,
            "audit_checksum": checksum,
            "latency_ms": 0.0,
            "extra_fields": {"actor_id": principal.actor_id},
        }
        if record_id is None:
            return 201, _public(self.repo.create_record(idempotency_key=key, **fields))
        try:
            return 200, _public(
                self.repo.update_record(record_id=record_id, expected_version=data["expected_version"], **fields)
            )
        except KeyError as exc:
            raise Http404 from exc
