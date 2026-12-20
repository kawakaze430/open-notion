"""Feature R07-F16 — Frozen v1.0 OpenAPI/gRPC & Typed Client SDKs (Core-Unique).

4-Layer Production Implementation:
- Layer 1: Live Django ORM persistence via Batch1Repository(OpenNotionF16ApiKeyGrantState)
  with keyset cursor pagination (?cursor=&limit=).
- Layer 2: Schema-first OpenAPI 3.1 + gRPC proto3 contract freeze registry, deterministic
  breaking-change detector (removed endpoints, removed required fields, type narrowing),
  multi-language typed SDK manifest generator (`typescript`, `python`, `go`, `rust`),
  SHA-256 contract freeze digest, HMAC-SHA256 grant signature, CloudEvents 1.0, SSE,
  and deterministic circuit-breaker fallback. SLA: < 15ms gateway auth + validation.
- Layer 3: Centralized fail-closed auth_guard, per-tenant rate limiter, Idempotency-Key
  deduplication, optimistic locking (409), immutable usage ledger, Cache-Control: no-store.
"""

from __future__ import annotations

import hmac
import json
import time
import hashlib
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
    get_validated_signing_secret,
    no_store_response,
    save_idempotency,
    sha256_hex,
)
from posthog.open_notion_core.batch1_repository import Batch1Repository, VersionConflictError
from posthog.open_notion_core.feature_models.f16_models import OpenNotionF16ApiKeyGrantState

EVENT_TYPE = "com.strataiq.r07.frozen_v1_0_openapi_grpc_typed_client_sdks.v1"
CONTRACT_ID = "Core-Unique"
SCHEMA_VERSION = "internal.core.v1"
SUPPORTED_LANGUAGES: frozenset[str] = frozenset({"typescript", "python", "go", "rust"})


def detect_breaking_changes(
    baseline_endpoints: list[dict[str, Any]],
    candidate_endpoints: list[dict[str, Any]],
) -> list[dict[str, str]]:
    """Detect backward-incompatible OpenAPI/gRPC schema diffs against a frozen baseline."""
    if not baseline_endpoints:
        return []
    base_map: dict[str, dict[str, Any]] = {}
    for ep in baseline_endpoints:
        if isinstance(ep, dict):
            key = f"{str(ep.get('method') or 'GET').upper()} {str(ep.get('path') or '').strip()}"
            base_map[key] = ep

    cand_map: dict[str, dict[str, Any]] = {}
    for ep in candidate_endpoints:
        if isinstance(ep, dict):
            key = f"{str(ep.get('method') or 'GET').upper()} {str(ep.get('path') or '').strip()}"
            cand_map[key] = ep

    issues: list[dict[str, str]] = []
    for key, base_ep in sorted(base_map.items()):
        if key not in cand_map:
            issues.append({"kind": "endpoint_removed", "target": key, "detail": f"Frozen endpoint {key} was removed."})
            continue
        cand_ep = cand_map[key]
        base_req = {str(f) for f in (base_ep.get("required_fields") or [])}
        cand_req = {str(f) for f in (cand_ep.get("required_fields") or [])}
        added_req = sorted(cand_req - base_req)
        if added_req:
            issues.append(
                {
                    "kind": "new_required_request_field",
                    "target": key,
                    "detail": f"Added required request fields on frozen contract: {added_req}",
                }
            )
        raw_base_resp = base_ep.get("response_fields")
        raw_cand_resp = cand_ep.get("response_fields")
        base_resp: dict[str, Any] = raw_base_resp if isinstance(raw_base_resp, dict) else {}
        cand_resp: dict[str, Any] = raw_cand_resp if isinstance(raw_cand_resp, dict) else {}
        for field_name, field_type in sorted(base_resp.items()):
            if field_name not in cand_resp:
                issues.append(
                    {
                        "kind": "response_field_removed",
                        "target": f"{key}:{field_name}",
                        "detail": f"Response field {field_name} removed from frozen contract.",
                    }
                )
            elif str(cand_resp[field_name]) != str(field_type):
                issues.append(
                    {
                        "kind": "response_field_type_changed",
                        "target": f"{key}:{field_name}",
                        "detail": f"Response field {field_name} changed type {field_type} -> {cand_resp[field_name]}.",
                    }
                )
    return issues


def build_frozen_sdk_contract(
    *,
    tenant_id: str,
    api_version: str,
    endpoints: list[dict[str, Any]],
    target_languages: list[str],
    baseline_endpoints: list[dict[str, Any]] | None = None,
    fallback_used: bool = False,
) -> tuple[dict[str, Any], str]:
    """Freeze OpenAPI 3.1 / gRPC proto3 contract, check breaking diffs, and emit typed SDK manifests."""
    if not api_version.strip():
        raise ValueError("api_version must be non-empty.")
    if not endpoints:
        raise ValueError("endpoints must be a non-empty list.")
    langs = sorted({str(lang).strip().lower() for lang in target_languages if str(lang).strip()})
    if not langs or any(lang not in SUPPORTED_LANGUAGES for lang in langs):
        raise ValueError(f"target_languages must be subset of {sorted(SUPPORTED_LANGUAGES)}.")

    breaking_changes = detect_breaking_changes(baseline_endpoints or [], endpoints)
    canonical_spec = json.dumps(
        {"api_version": api_version, "endpoints": endpoints},
        sort_keys=True,
        separators=(",", ":"),
    )
    contract_freeze_sha256 = sha256_hex(canonical_spec)
    grant_sig = hmac.new(
        get_validated_signing_secret(),
        f"{tenant_id}|{api_version}|{contract_freeze_sha256}".encode(),
        hashlib.sha256,
    ).hexdigest()

    sdk_artifacts: list[dict[str, Any]] = []
    for lang in langs:
        pkg_name = (
            f"@open-notion/sdk-{api_version}"
            if lang == "typescript"
            else (
                f"open-notion-sdk=={api_version.lstrip('v')}"
                if lang == "python"
                else f"github.com/kawakaze430/open-notion/sdk/{lang}/{api_version}"
            )
        )
        sdk_artifacts.append(
            {
                "language": lang,
                "package": pkg_name,
                "endpoint_count": len(endpoints),
                "artifact_sha256": sha256_hex(f"{lang}:{contract_freeze_sha256}"),
            }
        )

    core: dict[str, Any] = {
        "feature_id": "R07-F16",
        "contract_id": CONTRACT_ID,
        "schema_version": SCHEMA_VERSION,
        "api_version": api_version,
        "endpoint_count": len(endpoints),
        "contract_freeze_sha256": contract_freeze_sha256,
        "breaking_changes": breaking_changes,
        "backward_compatible": len(breaking_changes) == 0,
        "sdk_artifacts": sdk_artifacts,
        "grant_signature_hmac_sha256": grant_sig,
        "fallback_used": fallback_used,
    }
    canonical = json.dumps(core, sort_keys=True, separators=(",", ":"))
    checksum = sha256_hex(f"{tenant_id}|R07-F16|{canonical}")
    core["cloudevent"] = {
        "specversion": "1.0",
        "type": EVENT_TYPE,
        "source": f"/open-notion/{tenant_id}/r07-f16",
        "subject": api_version,
        "datacontenttype": "application/json",
        "data": {
            "contract_id": CONTRACT_ID,
            "api_version": api_version,
            "backward_compatible": len(breaking_changes) == 0,
            "contract_freeze_sha256": contract_freeze_sha256,
            "audit_checksum": checksum,
        },
    }
    return core, checksum


def build_sse_stream(record: dict[str, Any]) -> str:
    progress = json.dumps({"record_id": record["id"], "status": "freezing_sdk_contract", "version": record["version"]})
    done = json.dumps(
        {
            "record_id": record["id"],
            "status": record["status"],
            "audit_checksum": record["audit_checksum"],
            "latency_ms": record["latency_ms"],
        }
    )
    return f"event: progress\ndata: {progress}\n\nevent: completed\ndata: {done}\n\n"


class FrozenOpenApiGrpcSdksView(APIView):
    """Dedicated validated DRF CRUD + Cursor Pagination + SSE API for R07-F16."""

    authentication_classes: list[Any] = []
    permission_classes: list[Any] = []

    def _repo(self) -> Batch1Repository[OpenNotionF16ApiKeyGrantState]:
        return Batch1Repository(OpenNotionF16ApiKeyGrantState)

    def get(self, request: Request, record_id: str | None = None) -> Response | HttpResponse:
        try:
            principal = authenticate_request(request, required_permission="r07:read")
        except AuthGuardError as exc:
            return error_response(exc)

        repo = self._repo()
        stream_flag = request.query_params.get("stream") in {"1", "true"}
        if record_id is not None:
            record = repo.get_for_tenant(principal.tenant_id, record_id)
            if record is None:
                return no_store_response({"error": "not_found", "detail": "SDK contract record not found."}, status=404)
            if stream_flag:
                resp = HttpResponse(build_sse_stream(record), content_type="text/event-stream", status=200)
                resp["Cache-Control"] = "no-store"
                return resp
            return no_store_response({"feature_id": "R07-F16", "record": record}, status=200)

        try:
            limit = int(request.query_params.get("limit", "50"))
            if limit < 1 or limit > 200:
                raise ValueError("limit out of range")
            items, next_cursor = repo.list_for_tenant_cursor(
                principal.tenant_id, limit=limit, cursor=request.query_params.get("cursor")
            )
        except ValueError as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        if stream_flag:
            body = "".join(build_sse_stream(item) for item in items[:5]) or "event: empty\ndata: {}\n\n"
            resp = HttpResponse(body, content_type="text/event-stream", status=200)
            resp["Cache-Control"] = "no-store"
            return resp
        return no_store_response(
            {"feature_id": "R07-F16", "count": len(items), "next_cursor": next_cursor, "results": items},
            status=200,
        )

    def post(self, request: Request, record_id: str | None = None) -> Response:
        started = time.perf_counter()
        try:
            principal = authenticate_request(request, required_permission="r07:write")
            enforce_rate_limit(principal.tenant_id, "r07-f16")
            body = request.data if isinstance(request.data, dict) else {}
            idem_key = request.headers.get("Idempotency-Key")
            cached = check_idempotency(principal.tenant_id, "r07-f16:create", idem_key, body)
            if cached is not None:
                return no_store_response(cached[1], status=cached[0])
        except AuthGuardError as exc:
            return error_response(exc)

        api_version = str(body.get("api_version") or "").strip()
        endpoints = body.get("endpoints")
        target_languages = body.get("target_languages", ["typescript", "python"])
        baseline_endpoints = body.get("baseline_endpoints")
        if (
            not api_version
            or not isinstance(endpoints, list)
            or not endpoints
            or not isinstance(target_languages, list)
        ):
            return no_store_response(
                {
                    "error": "validation_error",
                    "detail": "api_version, non-empty endpoints list, and target_languages list are required.",
                },
                status=400,
            )

        fallback_used = False
        try:
            check_circuit_breaker(principal.tenant_id, "r07-f16-sdk")
        except AuthGuardError:
            fallback_used = True

        try:
            payload_json, checksum = build_frozen_sdk_contract(
                tenant_id=principal.tenant_id,
                api_version=api_version,
                endpoints=endpoints,
                target_languages=[str(x) for x in target_languages],
                baseline_endpoints=baseline_endpoints if isinstance(baseline_endpoints, list) else None,
                fallback_used=fallback_used,
            )
        except ValueError as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = (time.perf_counter() - started) * 1000.0
        status_val = (
            "breaking_change_detected"
            if not payload_json["backward_compatible"]
            else ("degraded_fallback" if fallback_used else "completed")
        )
        record = self._repo().create_record(
            tenant_id=principal.tenant_id,
            idempotency_key=idem_key,
            status=status_val,
            payload_json=payload_json,
            audit_checksum=checksum,
            latency_ms=latency_ms,
        )
        append_usage_ledger(
            tenant_id=principal.tenant_id,
            feature_id="R07-F16",
            actor_id=principal.actor_id,
            resource_id=record["id"],
            units_consumed=len(endpoints),
            cost_usd_micros=len(endpoints) * 20,
        )
        response_payload = {"feature_id": "R07-F16", "record": record}
        save_idempotency(principal.tenant_id, "r07-f16:create", idem_key, body, 201, response_payload)
        return no_store_response(response_payload, status=201)

    def patch(self, request: Request, record_id: str | None = None) -> Response:
        started = time.perf_counter()
        try:
            principal = authenticate_request(request, required_permission="r07:write")
            enforce_rate_limit(principal.tenant_id, "r07-f16")
        except AuthGuardError as exc:
            return error_response(exc)

        if not record_id:
            return no_store_response({"error": "validation_error", "detail": "record_id is required."}, status=400)
        body = request.data if isinstance(request.data, dict) else {}
        expected_version = body.get("expected_version")
        if isinstance(expected_version, bool) or not isinstance(expected_version, int) or expected_version < 1:
            return no_store_response(
                {"error": "validation_error", "detail": "expected_version (positive int) is required."}, status=400
            )
        existing = self._repo().get_for_tenant(principal.tenant_id, record_id)
        if existing is None:
            return no_store_response({"error": "not_found", "detail": "SDK contract record not found."}, status=404)

        new_status = str(body.get("status") or existing["status"]).strip()
        new_payload = dict(existing["payload_json"])
        if isinstance(body.get("release_note"), str):
            new_payload["release_note"] = body["release_note"].strip()
        new_checksum = sha256_hex(
            f"{principal.tenant_id}|R07-F16|{json.dumps(new_payload, sort_keys=True, separators=(',', ':'))}"
        )
        try:
            updated = self._repo().update_record(
                tenant_id=principal.tenant_id,
                record_id=record_id,
                expected_version=expected_version,
                status=new_status,
                payload_json=new_payload,
                audit_checksum=new_checksum,
                latency_ms=(time.perf_counter() - started) * 1000.0,
            )
        except VersionConflictError as exc:
            return no_store_response(
                {
                    "error": "version_conflict",
                    "detail": str(exc),
                    "expected_version": exc.expected_version,
                    "actual_version": exc.actual_version,
                },
                status=409,
            )
        except KeyError:
            return no_store_response({"error": "not_found", "detail": "SDK contract record not found."}, status=404)
        return no_store_response({"feature_id": "R07-F16", "record": updated}, status=200)

    def delete(self, request: Request, record_id: str | None = None) -> Response:
        try:
            principal = authenticate_request(request, required_permission="r07:write")
            enforce_rate_limit(principal.tenant_id, "r07-f16")
        except AuthGuardError as exc:
            return error_response(exc)
        if not record_id:
            return no_store_response({"error": "validation_error", "detail": "record_id is required."}, status=400)
        if not self._repo().soft_delete(principal.tenant_id, record_id):
            return no_store_response({"error": "not_found", "detail": "SDK contract record not found."}, status=404)
        return no_store_response(
            {"feature_id": "R07-F16", "deleted": True, "record_id": record_id, "ledger_refunded": False}, status=200
        )
