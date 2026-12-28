"""R07-F32: Sandboxed Plugin & Marketplace Hook Runtime (`internal.core.v1`).

Provides HMAC-SHA256 manifest signing/verification, deny-by-default capability
sandboxing, deterministic runtime plan generation, and a DRF APIView backed by
``Batch1Repository(OpenNotionF32InstalledExtension)``.
"""

from __future__ import annotations

import hmac
import json
import time
import uuid
import hashlib
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

from django.http import HttpResponse, StreamingHttpResponse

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
    get_validated_signing_secret,
    no_store_response,
    save_idempotency,
    sha256_hex,
    sse_event_response,
)
from posthog.open_notion_core.batch1_repository import Batch1Repository, VersionConflictError
from posthog.open_notion_core.feature_models.f32_models import OpenNotionF32InstalledExtension

CONTRACT_ID: str = "internal.core.v1"
FEATURE_ID: str = "R07-F32"
EVENT_TYPE: str = "com.strataiq.r07.sandboxed_plugin_marketplace_hook_runtime.v1"
SANDBOX_COLD_START_BUDGET_MS: int = 20

DEFAULT_ALLOWED_CAPABILITIES: frozenset[str] = frozenset(
    {
        "document.read",
        "document.annotate",
        "hook.marketplace.subscribe",
        "storage.kv.read",
        "storage.kv.write",
        "ui.command.register",
        "ui.panel.render",
        "webhook.subscribe",
    }
)

_FORBIDDEN_CAPABILITY_TOKENS: frozenset[str] = frozenset(
    {
        "*",
        "all",
        "admin",
        "root",
        "shell",
        "exec",
        "fs.host",
        "net.raw",
        "env.secret",
    }
)


def _canonical_json(data: Any) -> str:
    """Serialize data deterministically for hashing and HMAC signing."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _normalize_capabilities(capabilities: list[str]) -> list[str]:
    """Strip whitespace and return sorted unique capability strings."""
    cleaned: set[str] = set()
    for cap in capabilities:
        if isinstance(cap, str):
            item = cap.strip()
            if item:
                cleaned.add(item)
    return sorted(cleaned)


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _canonical_manifest_bytes(
    plugin_id: str,
    version: str,
    capabilities: list[str],
) -> bytes:
    payload = {
        "capabilities": _normalize_capabilities(capabilities),
        "plugin_id": plugin_id.strip(),
        "version": version.strip(),
    }
    return _canonical_json(payload).encode("utf-8")


def sign_plugin_manifest(
    plugin_id: str,
    version: str,
    capabilities: list[str],
) -> str:
    """Sign a plugin manifest with HMAC-SHA256 using the validated signing secret."""
    if not isinstance(plugin_id, str) or not plugin_id.strip():
        raise ValueError("plugin_id must be a non-empty string")
    if not isinstance(version, str) or not version.strip():
        raise ValueError("version must be a non-empty string")

    secret: bytes = get_validated_signing_secret()
    message: bytes = _canonical_manifest_bytes(plugin_id, version, capabilities)
    return hmac.new(secret, message, hashlib.sha256).hexdigest()


def verify_plugin_manifest(
    plugin_id: str,
    version: str,
    capabilities: list[str],
    signature_hex: str,
) -> bool:
    """Verify an HMAC-SHA256 plugin manifest signature using constant-time compare."""
    if not isinstance(signature_hex, str) or not signature_hex.strip():
        return False
    try:
        expected_hex = sign_plugin_manifest(plugin_id, version, capabilities)
    except ValueError:
        return False
    return hmac.compare_digest(expected_hex, signature_hex.strip().lower())


def validate_capability_sandbox(
    capabilities: list[str],
    allowed_capabilities: list[str] | None = None,
) -> tuple[bool, list[str]]:
    """Evaluate requested capabilities under a deny-by-default sandbox policy.

    Rejects dangerous wildcards, path-traversal tokens, empty entries, known
    privileged tokens, and any capability not present in the effective allowlist.
    """
    allowlist: frozenset[str] = (
        frozenset(_normalize_capabilities(allowed_capabilities))
        if allowed_capabilities is not None
        else DEFAULT_ALLOWED_CAPABILITIES
    )

    denied: list[str] = []
    seen_denied: set[str] = set()

    for raw_cap in capabilities:
        if not isinstance(raw_cap, str):
            marker = repr(raw_cap)
            if marker not in seen_denied:
                denied.append(marker)
                seen_denied.add(marker)
            continue

        cap = raw_cap.strip()
        is_dangerous = (
            not cap
            or "*" in cap
            or ".." in cap
            or cap.startswith((":", "/"))
            or cap.endswith((":", "/"))
            or cap.lower() in _FORBIDDEN_CAPABILITY_TOKENS
        )
        if is_dangerous or cap not in allowlist:
            label = cap if cap else "<empty>"
            if label not in seen_denied:
                denied.append(label)
                seen_denied.add(label)

    return len(denied) == 0, denied


def build_plugin_runtime_plan(
    plugin_id: str,
    version: str,
    capabilities: list[str],
    *,
    allowed_capabilities: list[str] | None = None,
    marketplace_hooks: list[str] | None = None,
    manifest_signature: str | None = None,
) -> tuple[dict[str, Any], str]:
    """Construct a deterministic sandboxed runtime plan and its SHA-256 checksum."""
    clean_plugin_id = plugin_id.strip()
    clean_version = version.strip()
    normalized_caps = _normalize_capabilities(capabilities)
    normalized_hooks = (
        sorted({h.strip() for h in marketplace_hooks if isinstance(h, str) and h.strip()}) if marketplace_hooks else []
    )

    is_allowed, denied_caps = validate_capability_sandbox(
        capabilities,
        allowed_capabilities=allowed_capabilities,
    )
    computed_signature = sign_plugin_manifest(
        clean_plugin_id,
        clean_version,
        normalized_caps,
    )
    signature_verified = (
        verify_plugin_manifest(
            clean_plugin_id,
            clean_version,
            normalized_caps,
            manifest_signature,
        )
        if manifest_signature is not None
        else True
    )

    plan: dict[str, Any] = {
        "contract_id": CONTRACT_ID,
        "feature_id": FEATURE_ID,
        "plugin_id": clean_plugin_id,
        "version": clean_version,
        "sandbox_cold_start_budget_ms": SANDBOX_COLD_START_BUDGET_MS,
        "manifest_signature": computed_signature,
        "signature_verified": signature_verified,
        "capabilities": normalized_caps,
        "denied_capabilities": denied_caps,
        "marketplace_hooks": normalized_hooks,
        "isolated": True,
        "sandbox_mode": "deny_by_default",
        "sandbox_approved": is_allowed and signature_verified,
    }
    checksum = sha256_hex(_canonical_json(plan))
    return plan, checksum


def _build_cloud_event(
    *,
    tenant_id: str,
    record_id: str,
    action: str,
    checksum: str,
    plan: dict[str, Any],
) -> dict[str, Any]:
    return {
        "specversion": "1.0",
        "id": str(uuid.uuid4()),
        "type": EVENT_TYPE,
        "source": f"/tenants/{tenant_id}/features/{FEATURE_ID}",
        "subject": record_id,
        "time": _now_iso(),
        "datacontenttype": "application/json",
        "data": {
            "contract_id": CONTRACT_ID,
            "feature_id": FEATURE_ID,
            "action": action,
            "tenant_id": tenant_id,
            "record_id": record_id,
            "plugin_id": plan["plugin_id"],
            "version": plan["version"],
            "isolated": True,
            "sandbox_cold_start_budget_ms": SANDBOX_COLD_START_BUDGET_MS,
            "checksum_sha256": checksum,
        },
    }


def _sse_stream(events: list[dict[str, Any]]) -> Iterator[str]:
    for idx, payload in enumerate(events, start=1):
        yield f"id: {idx}\nevent: {EVENT_TYPE}\ndata: {_canonical_json(payload)}\n\n"


def _extract_capabilities(data: dict[str, Any]) -> list[str]:
    raw = data.get("capabilities", [])
    if not isinstance(raw, list):
        raise ValueError("capabilities must be a list of strings")
    return raw


def _extract_allowed_capabilities(data: dict[str, Any]) -> list[str] | None:
    raw = data.get("allowed_capabilities")
    if raw is None:
        return None
    if not isinstance(raw, list):
        raise ValueError("allowed_capabilities must be a list of strings")
    return raw


def _extract_hooks(data: dict[str, Any]) -> list[str]:
    raw = data.get("marketplace_hooks", [])
    if not isinstance(raw, list):
        raise ValueError("marketplace_hooks must be a list of strings")
    return [item for item in raw if isinstance(item, str)]


def _elapsed_ms(started: float) -> int:
    return max(1, int((time.monotonic() - started) * 1000))


class SandboxedPluginRuntimeView(APIView):
    """CRUD + SSE DRF endpoint for R07-F32 Sandboxed Plugin & Marketplace Hook Runtime."""

    repo = Batch1Repository(OpenNotionF32InstalledExtension)

    def get(self, request: Request, record_id: str | None = None) -> Response | HttpResponse | StreamingHttpResponse:
        try:
            principal = authenticate_request(request, required_permission="open_notion:read")
            enforce_rate_limit(principal.tenant_id, "f32_sandboxed_plugin_runtime")
            cb_state = check_circuit_breaker(principal.tenant_id, "f32_sandboxed_plugin_runtime")
        except AuthGuardError as exc:
            return error_response(exc)
        if record_id is not None:
            data = self.repo.get_for_tenant(principal.tenant_id, record_id)
            if data is None:
                return no_store_response({"error": "not_found", "record_id": record_id}, status=404)
            evt = {"specversion": "1.0", "id": record_id, "type": EVENT_TYPE, "data": data}
            if request.query_params.get("stream") == "1":

                def _gen() -> Iterator[str]:
                    yield f"event: plugin_runtime\ndata: {json.dumps(evt, sort_keys=True, default=str)}\n\n"

                resp = StreamingHttpResponse(_gen(), content_type="text/event-stream")
                resp["Cache-Control"] = "no-store"
                return resp
            return no_store_response({"item": data, "event": evt, "circuit_breaker_state": cb_state})
        raw_limit = request.query_params.get("limit", "50")
        limit = min(max(int(raw_limit) if raw_limit.isdigit() else 50, 1), 100)
        items, next_cursor = self.repo.list_for_tenant_cursor(
            principal.tenant_id, limit=limit, cursor=request.query_params.get("cursor")
        )
        if request.query_params.get("stream") == "true" or "text/event-stream" in request.headers.get("Accept", ""):
            return sse_event_response(
                "f32_sandboxed_plugin_runtime", {"feature_id": "R07-F32", "items": items, "next_cursor": next_cursor}
            )
        return no_store_response({"items": items, "next_cursor": next_cursor, "circuit_breaker_state": cb_state})

    def post(self, request: Request) -> Response:
        started = time.perf_counter()
        try:
            principal = authenticate_request(request, required_permission="open_notion:write")
            enforce_rate_limit(principal.tenant_id, "f32_sandboxed_plugin_runtime")
            cb_state = check_circuit_breaker(principal.tenant_id, "f32_sandboxed_plugin_runtime")
        except AuthGuardError as exc:
            return error_response(exc)
        if not isinstance(request.data, dict):
            return no_store_response({"error": "validation_error"}, status=400)
        body = dict(request.data)
        idem_key = (request.headers.get("Idempotency-Key") or "").strip()
        if idem_key:
            try:
                cached = check_idempotency(principal.tenant_id, "f32_sandboxed_plugin_runtime", idem_key, body)
            except AuthGuardError as exc:
                return error_response(exc)
            if cached is not None:
                return no_store_response(cached[1], status=cached[0])
        try:
            result, checksum = build_plugin_runtime_plan(
                str(body.get("plugin_id", "")),
                str(body.get("version", "")),
                [str(c) for c in (body.get("capabilities") or [])],
            )
        except ValueError as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)
        stored = {**body, "result_json": result, "contract_id": CONTRACT_ID, "checksum_sha256": checksum}
        serialized = self.repo.create_record(
            tenant_id=principal.tenant_id,
            idempotency_key=idem_key,
            status="active",
            payload_json=stored,
            audit_checksum=checksum,
            latency_ms=round((time.perf_counter() - started) * 1000.0, 3),
        )
        rec_id = str(serialized["id"])
        append_usage_ledger(
            tenant_id=principal.tenant_id,
            feature_id=FEATURE_ID,
            actor_id=principal.actor_id,
            resource_id=rec_id,
            units_consumed=1,
            cost_usd_micros=100,
        )
        item_out = {**serialized, "result_json": result, "checksum_sha256": checksum}
        evt = {"specversion": "1.0", "id": rec_id, "type": EVENT_TYPE, "data": item_out}
        resp_body = {"item": item_out, "event": evt, "circuit_breaker_state": cb_state}
        if idem_key:
            save_idempotency(principal.tenant_id, "f32_sandboxed_plugin_runtime", idem_key, body, 201, resp_body)
        return no_store_response(resp_body, status=201)

    def patch(self, request: Request, record_id: str | None = None) -> Response:
        started = time.perf_counter()
        try:
            principal = authenticate_request(request, required_permission="open_notion:write")
            enforce_rate_limit(principal.tenant_id, "f32_sandboxed_plugin_runtime")
            cb_state = check_circuit_breaker(principal.tenant_id, "f32_sandboxed_plugin_runtime")
        except AuthGuardError as exc:
            return error_response(exc)
        if record_id is None or not isinstance(request.data, dict):
            return no_store_response({"error": "validation_error"}, status=400)
        body = dict(request.data)
        expected_version = body.get("expected_version")
        if not isinstance(expected_version, int) or isinstance(expected_version, bool):
            return no_store_response({"error": "validation_error"}, status=400)
        existing = self.repo.get_for_tenant(principal.tenant_id, record_id)
        if existing is None:
            return no_store_response({"error": "not_found", "record_id": record_id}, status=404)
        merged = {**(existing.get("payload_json") or {}), **body}
        result, checksum = build_plugin_runtime_plan(
            str(merged.get("plugin_id", "plugin")),
            str(merged.get("version", "1.0.0")),
            [str(c) for c in (merged.get("capabilities") or [])],
        )
        try:
            updated = self.repo.update_record(
                tenant_id=principal.tenant_id,
                record_id=record_id,
                expected_version=expected_version,
                status="active",
                payload_json={**merged, "result_json": result, "checksum_sha256": checksum},
                audit_checksum=checksum,
                latency_ms=round((time.perf_counter() - started) * 1000.0, 3),
            )
        except VersionConflictError as exc:
            return no_store_response(
                {
                    "error": "version_conflict",
                    "expected_version": exc.expected_version,
                    "actual_version": exc.actual_version,
                },
                status=409,
            )
        return no_store_response(
            {"item": {**updated, "result_json": result, "checksum_sha256": checksum}, "circuit_breaker_state": cb_state}
        )

    def delete(self, request: Request, record_id: str | None = None) -> Response:
        try:
            principal = authenticate_request(request, required_permission="open_notion:write")
            enforce_rate_limit(principal.tenant_id, "f32_sandboxed_plugin_runtime")
        except AuthGuardError as exc:
            return error_response(exc)
        if record_id is None:
            return no_store_response({"error": "validation_error"}, status=400)
        if not self.repo.soft_delete(principal.tenant_id, record_id):
            return no_store_response({"error": "not_found", "record_id": record_id}, status=404)
        return no_store_response(
            {"deleted": True, "soft_deleted": True, "record_id": record_id, "ledger_refunded": False}
        )
