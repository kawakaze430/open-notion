"""R07-F38: Standalone Web Application (`contracts.ui.webshell.npm.v1`).

Provides the deterministic web bootstrap planner and DRF API view for
managing standalone web workspace sessions with auth guarding, rate limiting,
circuit breaking, idempotency, optimistic concurrency control, soft-deletion,
and usage ledger accounting.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any

from django.http import HttpResponse

from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from posthog.open_notion_core.auth_guard import (
    AuthGuardError,
    append_usage_ledger,
    authenticate_request,
    check_circuit_breaker,
    check_idempotency,
    enforce_rate_limit,
    error_response,
    no_store_response,
    save_idempotency,
    sha256_hex,
    sse_event_response,
)
from posthog.open_notion_core.batch1_repository import Batch1Repository, VersionConflictError
from posthog.open_notion_core.feature_models.f38_models import OpenNotionF38WebWorkspaceSession

FEATURE_ID = "R07-F38"
CONTRACT_ID = "contracts.ui.webshell.npm.v1"
EVENT_TYPE = "com.strataiq.r07.standalone_web_application.v1"
FEATURE_KEY = "f38_standalone_web_app"
PRIMARY_WEB_ROUTES: tuple[str, ...] = (
    "/insights",
    "/llm-observability",
    "/replay",
    "/flags",
    "/data-pipeline",
    "/settings",
)

ALLOWED_THEMES: frozenset[str] = frozenset({"system", "light", "dark"})
COMMAND_PALETTE_SHORTCUT = "Cmd/Ctrl+K"
WCAG_LEVEL = "2.2-AA"
VITALS_BUDGET: dict[str, int | float] = {
    "lcp_ms": 1200,
    "cls": 0.05,
    "inp_ms": 100,
}
DEFAULT_UNITS_CONSUMED = 1
DEFAULT_COST_USD_MICROS = 100

repo = Batch1Repository(OpenNotionF38WebWorkspaceSession)


def _canonical_json(data: dict[str, Any]) -> str:
    """Serialize a dictionary into canonical, deterministic JSON."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), default=str)


def _utc_now_iso() -> str:
    """Return the current UTC timestamp in ISO-8601 format."""
    return datetime.now(UTC).isoformat()


def _normalize_feature_flags(feature_flags: dict[str, bool] | None) -> dict[str, bool]:
    """Return a deterministically ordered dict of boolean feature flags."""
    if not feature_flags:
        return {}
    return {str(k): bool(v) for k, v in sorted(feature_flags.items())}


def _serialize_session(record: Any) -> dict[str, Any]:
    """Convert a model instance or dict record into a JSON-serializable dict."""
    if isinstance(record, dict):
        return dict(record)
    if hasattr(record, "to_dict") and callable(record.to_dict):
        return dict(record.to_dict())

    created_at = getattr(record, "created_at", None)
    updated_at = getattr(record, "updated_at", None)
    deleted_at = getattr(record, "deleted_at", None)

    return {
        "id": str(getattr(record, "id", "")),
        "tenant_id": str(getattr(record, "tenant_id", "")),
        "user_id": str(getattr(record, "user_id", "")),
        "title": getattr(record, "title", ""),
        "status": getattr(record, "status", "active"),
        "version": int(getattr(record, "version", 1)),
        "contract_id": getattr(record, "contract_id", CONTRACT_ID),
        "result_json": getattr(record, "result_json", None),
        "checksum_sha256": getattr(record, "checksum_sha256", None),
        "created_at": created_at.isoformat() if isinstance(created_at, datetime) else created_at,
        "updated_at": updated_at.isoformat() if isinstance(updated_at, datetime) else updated_at,
        "deleted_at": deleted_at.isoformat() if isinstance(deleted_at, datetime) else deleted_at,
    }


def _build_event(
    *,
    action: str,
    tenant_id: str,
    actor_id: str,
    resource_id: str,
    checksum_sha256: str | None = None,
    version: int | None = None,
) -> dict[str, Any]:
    """Build a CloudEvents-compatible domain event envelope."""
    data: dict[str, Any] = {
        "feature_id": FEATURE_ID,
        "contract_id": CONTRACT_ID,
        "action": action,
        "tenant_id": tenant_id,
        "actor_id": actor_id,
        "resource_id": resource_id,
    }
    if checksum_sha256 is not None:
        data["checksum_sha256"] = checksum_sha256
    if version is not None:
        data["version"] = version

    return {
        "specversion": "1.0",
        "id": str(uuid.uuid4()),
        "type": EVENT_TYPE,
        "source": f"/tenants/{tenant_id}/{FEATURE_ID.lower()}",
        "time": _utc_now_iso(),
        "datacontenttype": "application/json",
        "data": data,
    }


def build_web_bootstrap_plan(
    *,
    tenant_id: str,
    user_id: str,
    theme: str = "system",
    feature_flags: dict[str, bool] | None = None,
    standalone_mode: bool = True,
    fallback_used: bool = False,
) -> tuple[dict[str, Any], str]:
    """Build the deterministic standalone web application bootstrap plan.

    Returns a tuple of ``(plan_payload, checksum_sha256)``.
    """
    normalized_tenant = tenant_id.strip()
    normalized_user = user_id.strip()
    if not normalized_tenant:
        raise ValueError("tenant_id must be a non-empty string.")
    if not normalized_user:
        raise ValueError("user_id must be a non-empty string.")

    normalized_theme = theme.strip().lower() if theme else "system"
    if normalized_theme not in ALLOWED_THEMES:
        raise ValueError(f"theme must be one of {sorted(ALLOWED_THEMES)}.")

    normalized_flags = _normalize_feature_flags(feature_flags)
    prefs_payload = {
        "tenant_id": normalized_tenant,
        "user_id": normalized_user,
        "theme": normalized_theme,
        "standalone_mode": bool(standalone_mode),
        "feature_flags": normalized_flags,
    }
    prefs_sha256 = sha256_hex(_canonical_json(prefs_payload))

    plan: dict[str, Any] = {
        "contract_id": CONTRACT_ID,
        "user_id": normalized_user,
        "routes": list(PRIMARY_WEB_ROUTES),
        "command_palette_shortcut": COMMAND_PALETTE_SHORTCUT,
        "wcag_level": WCAG_LEVEL,
        "vitals_budget": dict(VITALS_BUDGET),
        "standalone_mode": bool(standalone_mode),
        "feature_flags": normalized_flags,
        "prefs_sha256": prefs_sha256,
        "fallback_used": bool(fallback_used),
    }
    checksum_sha256 = sha256_hex(_canonical_json(plan))
    return plan, checksum_sha256


class StandaloneWebApplicationView(APIView):
    """DRF API view for R07-F38 standalone web workspace sessions."""

    def _guard(self, request: Request) -> tuple[str, str, str]:
        """Authenticate and enforce rate limit and circuit breaker guards.

        Returns ``(tenant_id, actor_id, circuit_state)``.
        """
        auth_ctx = authenticate_request(
            request,
            required_permission=(
                "open_notion:read" if request.method in ("GET", "HEAD", "OPTIONS") else "open_notion:write"
            ),
        )
        tenant_id = auth_ctx.tenant_id
        actor_id = auth_ctx.actor_id
        enforce_rate_limit(tenant_id, FEATURE_KEY)
        circuit_state = check_circuit_breaker(tenant_id, FEATURE_KEY)
        return tenant_id, actor_id, circuit_state

    def _extract_payload(self, request: Request) -> dict[str, Any]:
        """Return request body as a plain dict."""
        raw = request.data
        if isinstance(raw, dict):
            return dict(raw)
        if hasattr(raw, "dict"):
            return dict(raw.dict())
        return {}

    def _extract_idempotency_key(self, request: Request, payload: dict[str, Any]) -> str | None:
        """Extract an optional idempotency key from headers or payload."""
        header_key = request.headers.get("Idempotency-Key") or request.headers.get("X-Idempotency-Key")
        if header_key and header_key.strip():
            return header_key.strip()
        body_key = payload.get("idempotency_key")
        if isinstance(body_key, str) and body_key.strip():
            return body_key.strip()
        return None

    def get(self, request: Request, record_id: str | None = None) -> Response | HttpResponse:
        """Retrieve a single workspace session or list sessions for the tenant."""
        try:
            tenant_id, _actor_id, circuit_state = self._guard(request)
        except AuthGuardError as exc:
            return error_response(exc)

        target_id = record_id or request.query_params.get("id")
        if target_id:
            record = repo.get_for_tenant(tenant_id, target_id)
            if record is None:
                return no_store_response(
                    {"error": "not_found", "detail": f"Session {target_id!r} not found."},
                    status=404,
                )
            return no_store_response(
                {
                    "item": _serialize_session(record),
                    "circuit_state": circuit_state,
                    "contract_id": CONTRACT_ID,
                },
                status=200,
            )

        items, _next_cursor = repo.list_for_tenant_cursor(tenant_id)
        serialized_items = [_serialize_session(row) for row in items]
        if request.query_params.get("stream") == "true" or "text/event-stream" in request.headers.get("Accept", ""):
            return sse_event_response(FEATURE_KEY, {"feature_id": FEATURE_ID, "items": serialized_items})
        return no_store_response(
            {
                "items": serialized_items,
                "circuit_state": circuit_state,
                "contract_id": CONTRACT_ID,
            },
            status=200,
        )

    def post(self, request: Request) -> Response:
        """Create a standalone web workspace session and emit its bootstrap plan."""
        try:
            tenant_id, actor_id, circuit_state = self._guard(request)
        except AuthGuardError as exc:
            return error_response(exc)

        payload = self._extract_payload(request)
        idempotency_key = self._extract_idempotency_key(request, payload)
        if idempotency_key:
            try:
                cached = check_idempotency(tenant_id, FEATURE_KEY, idempotency_key, payload)
            except AuthGuardError as exc:
                return error_response(exc)
            if cached is not None:
                cached_status, cached_body = cached
                return no_store_response(cached_body, status=cached_status)

        user_id = str(payload.get("user_id") or actor_id).strip()
        theme = str(payload.get("theme", "system"))
        raw_flags = payload.get("feature_flags")
        if raw_flags is not None and not isinstance(raw_flags, dict):
            return no_store_response(
                {"error": "validation_error", "detail": "feature_flags must be an object."},
                status=400,
            )
        standalone_mode = bool(payload.get("standalone_mode", True))
        fallback_used = bool(payload.get("fallback_used", False)) or circuit_state == "half_open"

        try:
            result, checksum = build_web_bootstrap_plan(
                tenant_id=tenant_id,
                user_id=user_id,
                theme=theme,
                feature_flags=raw_flags,
                standalone_mode=standalone_mode,
                fallback_used=fallback_used,
            )
        except ValueError as exc:
            return no_store_response(
                {"error": "validation_error", "detail": str(exc)},
                status=400,
            )

        record = repo.create_record(
            tenant_id=tenant_id,
            idempotency_key=idempotency_key or "",
            status="active",
            payload_json={
                "user_id": user_id,
                "contract_id": CONTRACT_ID,
                "theme": theme.strip().lower(),
                "standalone_mode": standalone_mode,
                "feature_flags": result["feature_flags"],
                "result_json": result,
                "checksum_sha256": checksum,
            },
            audit_checksum=checksum,
            latency_ms=1.0,
        )
        serialized = _serialize_session(record)
        resource_id = str(serialized.get("id") or "")

        append_usage_ledger(
            tenant_id=tenant_id,
            feature_id=FEATURE_ID,
            actor_id=actor_id,
            resource_id=resource_id,
            units_consumed=DEFAULT_UNITS_CONSUMED,
            cost_usd_micros=DEFAULT_COST_USD_MICROS,
        )

        evt = _build_event(
            action="created",
            tenant_id=tenant_id,
            actor_id=actor_id,
            resource_id=resource_id,
            checksum_sha256=checksum,
            version=int(serialized.get("version", 1)),
        )
        response_body: dict[str, Any] = {
            "item": {
                **serialized,
                "result_json": result,
                "checksum_sha256": checksum,
            },
            "event": evt,
        }

        if idempotency_key:
            save_idempotency(
                tenant_id,
                FEATURE_KEY,
                idempotency_key,
                payload,
                201,
                response_body,
            )

        return no_store_response(response_body, status=201)

    def patch(self, request: Request, record_id: str | None = None) -> Response:
        """Update a workspace session with optimistic locking (409 on conflict)."""
        try:
            tenant_id, actor_id, circuit_state = self._guard(request)
        except AuthGuardError as exc:
            return error_response(exc)

        payload = self._extract_payload(request)
        target_id = record_id or str(payload.get("id") or request.query_params.get("id") or "").strip()
        if not target_id:
            return no_store_response(
                {"error": "validation_error", "detail": "Session id is required."},
                status=400,
            )

        raw_version = payload.get("version")
        if raw_version is None:
            raw_version = payload.get("expected_version")
        if raw_version is None:
            return no_store_response(
                {"error": "validation_error", "detail": "version is required for optimistic locking."},
                status=400,
            )
        try:
            expected_version = int(raw_version)
        except (TypeError, ValueError):
            return no_store_response(
                {"error": "validation_error", "detail": "version must be an integer."},
                status=400,
            )

        existing = repo.get_for_tenant(tenant_id, target_id)
        if existing is None:
            return no_store_response(
                {"error": "not_found", "detail": f"Session {target_id!r} not found."},
                status=404,
            )

        existing_data = _serialize_session(existing)
        user_id = str(payload.get("user_id") or existing_data.get("user_id") or actor_id).strip()
        theme = str(payload.get("theme") or "system")
        raw_flags = payload.get("feature_flags")
        if raw_flags is not None and not isinstance(raw_flags, dict):
            return no_store_response(
                {"error": "validation_error", "detail": "feature_flags must be an object."},
                status=400,
            )
        if raw_flags is None and isinstance(existing_data.get("result_json"), dict):
            raw_flags = existing_data["result_json"].get("feature_flags")

        standalone_mode = bool(
            payload.get(
                "standalone_mode",
                (existing_data.get("result_json") or {}).get("standalone_mode", True)
                if isinstance(existing_data.get("result_json"), dict)
                else True,
            )
        )
        fallback_used = bool(payload.get("fallback_used", False)) or circuit_state == "half_open"

        try:
            result, checksum = build_web_bootstrap_plan(
                tenant_id=tenant_id,
                user_id=user_id,
                theme=theme,
                feature_flags=raw_flags,
                standalone_mode=standalone_mode,
                fallback_used=fallback_used,
            )
        except ValueError as exc:
            return no_store_response(
                {"error": "validation_error", "detail": str(exc)},
                status=400,
            )

        try:
            updated = repo.update_record(
                tenant_id=tenant_id,
                record_id=target_id,
                expected_version=expected_version,
                status="active",
                payload_json={
                    "user_id": user_id,
                    "theme": theme.strip().lower(),
                    "standalone_mode": standalone_mode,
                    "feature_flags": result["feature_flags"],
                    "result_json": result,
                    "checksum_sha256": checksum,
                },
                audit_checksum=checksum,
                latency_ms=1.0,
            )
        except VersionConflictError as exc:
            return no_store_response(
                {
                    "error": "version_conflict",
                    "detail": str(exc) or "Session version mismatch.",
                },
                status=409,
            )

        serialized = _serialize_session(updated)
        evt = _build_event(
            action="updated",
            tenant_id=tenant_id,
            actor_id=actor_id,
            resource_id=target_id,
            checksum_sha256=checksum,
            version=int(serialized.get("version", expected_version + 1)),
        )
        return no_store_response(
            {
                "item": {
                    **serialized,
                    "result_json": result,
                    "checksum_sha256": checksum,
                },
                "event": evt,
            },
            status=200,
        )

    def delete(self, request: Request, record_id: str | None = None) -> Response:
        """Soft-delete a workspace session without refunding ledger usage."""
        try:
            tenant_id, actor_id, _circuit_state = self._guard(request)
        except AuthGuardError as exc:
            return error_response(exc)

        payload = self._extract_payload(request)
        target_id = record_id or str(payload.get("id") or request.query_params.get("id") or "").strip()
        if not target_id:
            return no_store_response(
                {"error": "validation_error", "detail": "Session id is required."},
                status=400,
            )

        deleted = repo.soft_delete(tenant_id, target_id)
        if deleted is None or deleted is False:
            return no_store_response(
                {"error": "not_found", "detail": f"Session {target_id!r} not found."},
                status=404,
            )

        serialized = (
            _serialize_session(deleted) if not isinstance(deleted, bool) else {"id": target_id, "status": "deleted"}
        )
        evt = _build_event(
            action="deleted",
            tenant_id=tenant_id,
            actor_id=actor_id,
            resource_id=target_id,
            version=int(serialized.get("version", 1)) if isinstance(serialized.get("version"), int) else None,
        )
        return no_store_response(
            {
                "item": serialized,
                "deleted": True,
                "ledger_refunded": False,
                "event": evt,
            },
            status=200,
        )


__all__ = [
    "FEATURE_ID",
    "CONTRACT_ID",
    "EVENT_TYPE",
    "PRIMARY_WEB_ROUTES",
    "repo",
    "build_web_bootstrap_plan",
    "StandaloneWebApplicationView",
]
