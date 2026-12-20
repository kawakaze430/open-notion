from __future__ import annotations

import re
import hmac
import json
import time
import uuid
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
    no_store_response,
    save_idempotency,
    sha256_hex,
    sse_event_response,
)
from posthog.open_notion_core.batch1_repository import Batch1Repository, VersionConflictError
from posthog.open_notion_core.feature_models.f31_models import OpenNotionF31DeploymentReleaseMeta

CONTRACT_ID = "internal.core.v1"
FEATURE_ID = "R07-F31"
EVENT_TYPE = "com.strataiq.r07.air_gapped_sovereign_docker_helm_bundle.v1"

COLD_BOOT_BUDGET_S = 90
USAGE_UNITS_PER_MUTATION = 1
USAGE_COST_USD_MICROS = 100
DEFAULT_LIST_LIMIT = 50
MAX_LIST_LIMIT = 200
MAX_REPLICAS = 1000
MAX_IMAGE_DIGESTS = 500

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_IMAGE_DIGEST_RE = re.compile(r"^(?:[A-Za-z0-9._:/-]+@)?sha256:[0-9a-fA-F]{64}$")

repo = Batch1Repository(OpenNotionF31DeploymentReleaseMeta)


def _canonical_json(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _is_valid_image_digest(digest: str) -> bool:
    return bool(_IMAGE_DIGEST_RE.match(digest.strip()))


def _extract_idempotency_key(request: Request, body: dict[str, Any] | None = None) -> str:
    header_key = (request.headers.get("Idempotency-Key") or request.headers.get("X-Idempotency-Key") or "").strip()
    if header_key:
        return header_key
    if body:
        body_key = str(body.get("idempotency_key") or "").strip()
        if body_key:
            return body_key
    return ""


def _parse_int(value: Any, *, field_name: str, minimum: int | None = None, maximum: int | None = None) -> int:
    if isinstance(value, bool):
        raise ValueError(f"{field_name} must be an integer")
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field_name} must be an integer") from exc
    if minimum is not None and parsed < minimum:
        raise ValueError(f"{field_name} must be >= {minimum}")
    if maximum is not None and parsed > maximum:
        raise ValueError(f"{field_name} must be <= {maximum}")
    return parsed


def _parse_bool(value: Any, *, field_name: str, default: bool | None = None) -> bool:
    if value is None and default is not None:
        return default
    if isinstance(value, bool):
        return value
    raise ValueError(f"{field_name} must be a boolean")


def _parse_image_digests(value: Any) -> list[str]:
    if not isinstance(value, list):
        raise ValueError("image_digests must be a list of strings")
    if len(value) > MAX_IMAGE_DIGESTS:
        raise ValueError(f"image_digests must contain at most {MAX_IMAGE_DIGESTS} entries")
    digests: list[str] = []
    for idx, entry in enumerate(value):
        if not isinstance(entry, str) or not entry.strip():
            raise ValueError(f"image_digests[{idx}] must be a non-empty string")
        digests.append(entry.strip())
    return digests


def _build_cloud_event(
    *,
    tenant_id: str,
    record_id: str,
    action: str,
    checksum_sha256: str,
    manifest_sha256: str,
    air_gapped: bool,
) -> dict[str, Any]:
    return {
        "specversion": "1.0",
        "id": str(uuid.uuid4()),
        "source": f"//strataiq/tenants/{tenant_id}/features/{FEATURE_ID}",
        "type": EVENT_TYPE,
        "time": _utc_now_iso(),
        "datacontenttype": "application/json",
        "subject": record_id,
        "data": {
            "contract_id": CONTRACT_ID,
            "feature_id": FEATURE_ID,
            "action": action,
            "record_id": record_id,
            "tenant_id": tenant_id,
            "manifest_sha256": manifest_sha256,
            "checksum_sha256": checksum_sha256,
            "air_gapped": air_gapped,
            "cold_boot_budget_s": COLD_BOOT_BUDGET_S,
        },
    }


def _sse_stream(events: list[dict[str, Any]]) -> Iterator[str]:
    for event_name, payload in ((e["event"], e["data"]) for e in events):
        yield f"event: {event_name}\ndata: {_canonical_json(payload)}\n\n"


def verify_bundle_manifest_digest(manifest: dict[str, Any], expected_sha256: str) -> bool:
    """Verify canonical JSON SHA-256 digest of a bundle manifest using constant-time comparison."""
    if not isinstance(manifest, dict) or not isinstance(expected_sha256, str):
        return False
    normalized = expected_sha256.strip().lower()
    if normalized.startswith("sha256:"):
        normalized = normalized[7:]
    if not _SHA256_HEX_RE.match(normalized):
        return False
    computed = sha256_hex(_canonical_json(manifest))
    return hmac.compare_digest(computed, normalized)


def build_sovereign_bundle_plan(
    *,
    tenant_id: str,
    release_tag: str,
    helm_chart_version: str,
    air_gapped: bool,
    replicas: int,
    image_digests: list[str],
) -> tuple[dict[str, Any], str]:
    """Build a deterministic GitOps reconciliation plan and its SHA-256 audit checksum."""
    clean_tenant_id = str(tenant_id or "").strip()
    clean_release_tag = str(release_tag or "").strip()
    clean_chart_version = str(helm_chart_version or "").strip()

    if not clean_tenant_id:
        raise ValueError("tenant_id must be a non-empty string")
    if not clean_release_tag:
        raise ValueError("release_tag must be a non-empty string")
    if not clean_chart_version:
        raise ValueError("helm_chart_version must be a non-empty string")
    if not isinstance(air_gapped, bool):
        raise ValueError("air_gapped must be a boolean")
    if isinstance(replicas, bool) or not isinstance(replicas, int) or replicas < 1 or replicas > MAX_REPLICAS:
        raise ValueError(f"replicas must be an integer between 1 and {MAX_REPLICAS}")

    normalized_digests = sorted({d.strip() for d in _parse_image_digests(image_digests)})
    sbom_verified = bool(normalized_digests) and all(_is_valid_image_digest(d) for d in normalized_digests)

    manifest: dict[str, Any] = {
        "contract_id": CONTRACT_ID,
        "feature_id": FEATURE_ID,
        "tenant_id": clean_tenant_id,
        "release_tag": clean_release_tag,
        "helm_chart_version": clean_chart_version,
        "air_gapped": air_gapped,
        "replicas": replicas,
        "image_digests": normalized_digests,
    }
    manifest_sha256 = sha256_hex(_canonical_json(manifest))

    plan: dict[str, Any] = {
        "contract_id": CONTRACT_ID,
        "manifest_sha256": manifest_sha256,
        "cold_boot_budget_s": COLD_BOOT_BUDGET_S,
        "sbom_verified": sbom_verified,
        "image_count": len(normalized_digests),
        "air_gapped": air_gapped,
        "fallback_used": not sbom_verified,
        "release_tag": clean_release_tag,
        "helm_chart_version": clean_chart_version,
        "replicas": replicas,
        "image_digests": normalized_digests,
        "reconciliation_mode": "air_gapped_offline" if air_gapped else "connected_gitops",
        "helm_flags": {
            "atomic": True,
            "wait": True,
            "timeout_seconds": COLD_BOOT_BUDGET_S,
            "offline": air_gapped,
            "skip_crds": False,
        },
        "docker_bundle": {
            "preload_images": air_gapped,
            "pull_policy": "Never" if air_gapped else "IfNotPresent",
            "verify_signatures": sbom_verified,
        },
    }
    checksum = sha256_hex(_canonical_json(plan))
    return plan, checksum


class SovereignDockerHelmBundleView(APIView):
    """CRUD + SSE DRF endpoint for R07-F31 Air-Gapped Sovereign Docker/Helm Bundle."""

    repo = Batch1Repository(OpenNotionF31DeploymentReleaseMeta)

    def get(self, request: Request, record_id: str | None = None) -> Response | HttpResponse | StreamingHttpResponse:
        try:
            principal = authenticate_request(request, required_permission="open_notion:read")
            enforce_rate_limit(principal.tenant_id, "f31_sovereign_docker_helm")
            cb_state = check_circuit_breaker(principal.tenant_id, "f31_sovereign_docker_helm")
        except AuthGuardError as exc:
            return error_response(exc)

        if record_id is not None:
            data = self.repo.get_for_tenant(principal.tenant_id, record_id)
            if data is None:
                return no_store_response({"error": "not_found", "record_id": record_id}, status=404)
            evt = {
                "specversion": "1.0",
                "id": record_id,
                "source": f"/open-notion/{principal.tenant_id}/r07-f31",
                "type": EVENT_TYPE,
                "datacontenttype": "application/json",
                "data": data,
            }
            if request.query_params.get("stream") == "1":

                def _gen() -> Iterator[str]:
                    yield f"event: sovereign_bundle\ndata: {json.dumps(evt, sort_keys=True, default=str)}\n\n"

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
                "f31_sovereign_docker_helm", {"feature_id": "R07-F31", "items": items, "next_cursor": next_cursor}
            )
        return no_store_response({"items": items, "next_cursor": next_cursor, "circuit_breaker_state": cb_state})

    def post(self, request: Request) -> Response:
        started = time.perf_counter()
        try:
            principal = authenticate_request(request, required_permission="open_notion:write")
            enforce_rate_limit(principal.tenant_id, "f31_sovereign_docker_helm")
            cb_state = check_circuit_breaker(principal.tenant_id, "f31_sovereign_docker_helm")
        except AuthGuardError as exc:
            return error_response(exc)

        if not isinstance(request.data, dict):
            return no_store_response({"error": "validation_error", "detail": "JSON object required."}, status=400)
        body = dict(request.data)
        idem_key = (request.headers.get("Idempotency-Key") or "").strip()
        if idem_key:
            try:
                cached = check_idempotency(principal.tenant_id, "f31_sovereign_docker_helm", idem_key, body)
            except AuthGuardError as exc:
                return error_response(exc)
            if cached is not None:
                return no_store_response(cached[1], status=cached[0])

        try:
            result, checksum = build_sovereign_bundle_plan(
                tenant_id=principal.tenant_id,
                release_tag=str(body.get("release_tag", "")),
                helm_chart_version=str(body.get("helm_chart_version", "")),
                air_gapped=bool(body.get("air_gapped", True)),
                replicas=int(body.get("replicas", 1)),
                image_digests=[str(x) for x in (body.get("image_digests") or [])],
            )
        except ValueError as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
        stored = {**body, "result_json": result, "contract_id": CONTRACT_ID, "checksum_sha256": checksum}
        serialized = self.repo.create_record(
            tenant_id=principal.tenant_id,
            idempotency_key=idem_key,
            status="active",
            payload_json=stored,
            audit_checksum=checksum,
            latency_ms=latency_ms,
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
        evt = {
            "specversion": "1.0",
            "id": rec_id,
            "source": f"/open-notion/{principal.tenant_id}/r07-f31",
            "type": EVENT_TYPE,
            "datacontenttype": "application/json",
            "data": item_out,
        }
        resp_body = {"item": item_out, "event": evt, "circuit_breaker_state": cb_state}
        if idem_key:
            save_idempotency(principal.tenant_id, "f31_sovereign_docker_helm", idem_key, body, 201, resp_body)
        return no_store_response(resp_body, status=201)

    def patch(self, request: Request, record_id: str | None = None) -> Response:
        started = time.perf_counter()
        try:
            principal = authenticate_request(request, required_permission="open_notion:write")
            enforce_rate_limit(principal.tenant_id, "f31_sovereign_docker_helm")
            cb_state = check_circuit_breaker(principal.tenant_id, "f31_sovereign_docker_helm")
        except AuthGuardError as exc:
            return error_response(exc)
        if record_id is None or not isinstance(request.data, dict):
            return no_store_response({"error": "validation_error"}, status=400)
        body = dict(request.data)
        expected_version = body.get("expected_version")
        if not isinstance(expected_version, int) or isinstance(expected_version, bool):
            return no_store_response({"error": "validation_error", "detail": "expected_version required."}, status=400)
        existing = self.repo.get_for_tenant(principal.tenant_id, record_id)
        if existing is None:
            return no_store_response({"error": "not_found", "record_id": record_id}, status=404)
        merged = {**(existing.get("payload_json") or {}), **body}
        result, checksum = build_sovereign_bundle_plan(
            tenant_id=principal.tenant_id,
            release_tag=str(merged.get("release_tag", "v1")),
            helm_chart_version=str(merged.get("helm_chart_version", "1.0.0")),
            air_gapped=bool(merged.get("air_gapped", True)),
            replicas=int(merged.get("replicas", 1)),
            image_digests=[str(x) for x in (merged.get("image_digests") or [])],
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
            enforce_rate_limit(principal.tenant_id, "f31_sovereign_docker_helm")
        except AuthGuardError as exc:
            return error_response(exc)
        if record_id is None:
            return no_store_response({"error": "validation_error"}, status=400)
        if not self.repo.soft_delete(principal.tenant_id, record_id):
            return no_store_response({"error": "not_found", "record_id": record_id}, status=404)
        return no_store_response(
            {"deleted": True, "soft_deleted": True, "record_id": record_id, "ledger_refunded": False}
        )
