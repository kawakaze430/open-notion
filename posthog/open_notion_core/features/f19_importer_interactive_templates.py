"""Feature R07-F19 — Zero-Friction Importer & Interactive Templates (Core-Unique).

4-Layer Production Implementation:
- Layer 1: Live Django ORM persistence via Batch1Repository(OpenNotionF19OnboardingProgressState)
  with keyset cursor pagination (?cursor=&limit=).
- Layer 2: Progressive disclosure onboarding state machine
  (`invited -> workspace_created -> source_imported -> template_applied -> activated`)
  enforcing legal forward/idempotent transitions, multi-format importer validator &
  deduplicator (`notion_zip`, `confluence_xml`, `markdown_bundle`, `csv_table`),
  interactive template catalog instantiation, SHA-256 checksum, CloudEvents 1.0, SSE,
  and deterministic circuit-breaker fallback. SLA: LCP < 1.2s.
- Layer 3: Centralized fail-closed auth_guard, per-tenant rate limiter, Idempotency-Key
  deduplication, optimistic locking (409), immutable usage ledger, Cache-Control: no-store.
"""

from __future__ import annotations

import json
import time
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
)
from posthog.open_notion_core.batch1_repository import Batch1Repository, VersionConflictError
from posthog.open_notion_core.feature_models.f19_models import OpenNotionF19OnboardingProgressState

EVENT_TYPE = "com.strataiq.r07.zero_friction_importer_interactive_templates.v1"
CONTRACT_ID = "Core-Unique"
SCHEMA_VERSION = "internal.core.v1"

ONBOARDING_STAGES: tuple[str, ...] = (
    "invited",
    "workspace_created",
    "source_imported",
    "template_applied",
    "activated",
)
STAGE_INDEX: dict[str, int] = {stage: idx for idx, stage in enumerate(ONBOARDING_STAGES)}
SUPPORTED_SOURCES: frozenset[str] = frozenset({"notion_zip", "confluence_xml", "markdown_bundle", "csv_table"})
TEMPLATE_CATALOG: dict[str, dict[str, Any]] = {
    "product_roadmap": {"blocks": 12, "views": ["board", "timeline", "table"]},
    "engineering_wiki": {"blocks": 18, "views": ["tree", "search", "changelog"]},
    "crm_pipeline": {"blocks": 10, "views": ["kanban", "table", "metrics"]},
    "sprint_tracker": {"blocks": 14, "views": ["board", "burndown"]},
}


def validate_stage_transition(current_stage: str, target_stage: str) -> None:
    """Enforce legal forward/idempotent progressive-disclosure transitions (no skipping >1 stage or regressions)."""
    if current_stage not in STAGE_INDEX or target_stage not in STAGE_INDEX:
        raise ValueError(f"Stages must be in {list(ONBOARDING_STAGES)}.")
    delta = STAGE_INDEX[target_stage] - STAGE_INDEX[current_stage]
    if delta < 0 or delta > 1:
        raise ValueError(
            f"Illegal onboarding transition {current_stage!r} -> {target_stage!r}; only +0 or +1 step allowed."
        )


def run_onboarding_import(
    *,
    tenant_id: str,
    workspace_name: str,
    source_format: str,
    documents: list[dict[str, Any]],
    template_id: str,
    current_stage: str = "workspace_created",
    target_stage: str = "source_imported",
    fallback_used: bool = False,
) -> tuple[dict[str, Any], str]:
    """Validate stage transition, deduplicate imported documents, and instantiate interactive template."""
    if not workspace_name.strip():
        raise ValueError("workspace_name must be non-empty.")
    if source_format not in SUPPORTED_SOURCES:
        raise ValueError(f"Unsupported source_format {source_format!r}; supported: {sorted(SUPPORTED_SOURCES)}.")
    if template_id not in TEMPLATE_CATALOG:
        raise ValueError(f"Unknown template_id {template_id!r}; supported: {sorted(TEMPLATE_CATALOG)}.")
    validate_stage_transition(current_stage, target_stage)

    seen_hashes: set[str] = set()
    imported_docs: list[dict[str, Any]] = []
    duplicates_skipped = 0
    for idx, doc in enumerate(documents):
        if not isinstance(doc, dict):
            continue
        title = str(doc.get("title") or f"Untitled {idx + 1}").strip()
        content = str(doc.get("content") or "")
        doc_hash = sha256_hex(f"{title}|{content}")
        if doc_hash in seen_hashes:
            duplicates_skipped += 1
            continue
        seen_hashes.add(doc_hash)
        imported_docs.append(
            {
                "title": title,
                "source_format": source_format,
                "content_sha256": doc_hash,
                "byte_length": len(content.encode("utf-8")),
            }
        )

    template_meta = TEMPLATE_CATALOG[template_id]
    progress_pct = int(((STAGE_INDEX[target_stage] + 1) * 100) // len(ONBOARDING_STAGES))

    core: dict[str, Any] = {
        "feature_id": "R07-F19",
        "contract_id": CONTRACT_ID,
        "schema_version": SCHEMA_VERSION,
        "workspace_name": workspace_name.strip(),
        "source_format": source_format,
        "previous_stage": current_stage,
        "current_stage": target_stage,
        "progress_pct": progress_pct,
        "template_id": template_id,
        "template_spec": template_meta,
        "imported_count": len(imported_docs),
        "duplicates_skipped": duplicates_skipped,
        "imported_documents": imported_docs,
        "fallback_used": fallback_used,
    }
    canonical = json.dumps(core, sort_keys=True, separators=(",", ":"))
    checksum = sha256_hex(f"{tenant_id}|R07-F19|{canonical}")
    core["cloudevent"] = {
        "specversion": "1.0",
        "type": EVENT_TYPE,
        "source": f"/open-notion/{tenant_id}/r07-f19",
        "subject": workspace_name.strip(),
        "datacontenttype": "application/json",
        "data": {
            "contract_id": CONTRACT_ID,
            "current_stage": target_stage,
            "imported_count": len(imported_docs),
            "template_id": template_id,
            "audit_checksum": checksum,
        },
    }
    return core, checksum


def build_sse_stream(record: dict[str, Any]) -> str:
    progress = json.dumps({"record_id": record["id"], "status": "importing_workspace", "version": record["version"]})
    done = json.dumps(
        {
            "record_id": record["id"],
            "status": record["status"],
            "audit_checksum": record["audit_checksum"],
            "latency_ms": record["latency_ms"],
        }
    )
    return f"event: progress\ndata: {progress}\n\nevent: completed\ndata: {done}\n\n"


class ImporterInteractiveTemplatesView(APIView):
    """Dedicated validated DRF CRUD + Cursor Pagination + SSE API for R07-F19."""

    authentication_classes: list[Any] = []
    permission_classes: list[Any] = []

    def _repo(self) -> Batch1Repository[OpenNotionF19OnboardingProgressState]:
        return Batch1Repository(OpenNotionF19OnboardingProgressState)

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
                return no_store_response(
                    {"error": "not_found", "detail": "Onboarding progress record not found."}, status=404
                )
            if stream_flag:
                resp = HttpResponse(build_sse_stream(record), content_type="text/event-stream", status=200)
                resp["Cache-Control"] = "no-store"
                return resp
            return no_store_response({"feature_id": "R07-F19", "record": record}, status=200)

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
            {"feature_id": "R07-F19", "count": len(items), "next_cursor": next_cursor, "results": items},
            status=200,
        )

    def post(self, request: Request, record_id: str | None = None) -> Response:
        started = time.perf_counter()
        try:
            principal = authenticate_request(request, required_permission="r07:write")
            enforce_rate_limit(principal.tenant_id, "r07-f19")
            body = request.data if isinstance(request.data, dict) else {}
            idem_key = request.headers.get("Idempotency-Key")
            cached = check_idempotency(principal.tenant_id, "r07-f19:create", idem_key, body)
            if cached is not None:
                return no_store_response(cached[1], status=cached[0])
        except AuthGuardError as exc:
            return error_response(exc)

        workspace_name = str(body.get("workspace_name") or "").strip()
        source_format = str(body.get("source_format") or "notion_zip").strip().lower()
        documents = body.get("documents")
        template_id = str(body.get("template_id") or "product_roadmap").strip().lower()
        current_stage = str(body.get("current_stage") or "workspace_created").strip().lower()
        target_stage = str(body.get("target_stage") or "source_imported").strip().lower()
        if not workspace_name or not isinstance(documents, list):
            return no_store_response(
                {"error": "validation_error", "detail": "workspace_name and documents list are required."}, status=400
            )

        fallback_used = False
        try:
            check_circuit_breaker(principal.tenant_id, "r07-f19-importer")
        except AuthGuardError:
            fallback_used = True

        try:
            payload_json, checksum = run_onboarding_import(
                tenant_id=principal.tenant_id,
                workspace_name=workspace_name,
                source_format=source_format,
                documents=documents,
                template_id=template_id,
                current_stage=current_stage,
                target_stage=target_stage,
                fallback_used=fallback_used,
            )
        except ValueError as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = (time.perf_counter() - started) * 1000.0
        status_val = "degraded_fallback" if fallback_used else "completed"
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
            feature_id="R07-F19",
            actor_id=principal.actor_id,
            resource_id=record["id"],
            units_consumed=max(1, int(payload_json["imported_count"])),
            cost_usd_micros=max(1, int(payload_json["imported_count"])) * 10,
        )
        response_payload = {"feature_id": "R07-F19", "record": record}
        save_idempotency(principal.tenant_id, "r07-f19:create", idem_key, body, 201, response_payload)
        return no_store_response(response_payload, status=201)

    def patch(self, request: Request, record_id: str | None = None) -> Response:
        started = time.perf_counter()
        try:
            principal = authenticate_request(request, required_permission="r07:write")
            enforce_rate_limit(principal.tenant_id, "r07-f19")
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
            return no_store_response(
                {"error": "not_found", "detail": "Onboarding progress record not found."}, status=404
            )

        new_payload = dict(existing["payload_json"])
        if isinstance(body.get("target_stage"), str) and body["target_stage"].strip():
            curr = str(new_payload.get("current_stage") or "workspace_created")
            nxt = body["target_stage"].strip().lower()
            try:
                validate_stage_transition(curr, nxt)
            except ValueError as exc:
                return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)
            new_payload["previous_stage"] = curr
            new_payload["current_stage"] = nxt
            new_payload["progress_pct"] = int(((STAGE_INDEX[nxt] + 1) * 100) // len(ONBOARDING_STAGES))

        new_status = str(body.get("status") or existing["status"]).strip()
        new_checksum = sha256_hex(
            f"{principal.tenant_id}|R07-F19|{json.dumps(new_payload, sort_keys=True, separators=(',', ':'))}"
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
            return no_store_response(
                {"error": "not_found", "detail": "Onboarding progress record not found."}, status=404
            )
        return no_store_response({"feature_id": "R07-F19", "record": updated}, status=200)

    def delete(self, request: Request, record_id: str | None = None) -> Response:
        try:
            principal = authenticate_request(request, required_permission="r07:write")
            enforce_rate_limit(principal.tenant_id, "r07-f19")
        except AuthGuardError as exc:
            return error_response(exc)
        if not record_id:
            return no_store_response({"error": "validation_error", "detail": "record_id is required."}, status=400)
        if not self._repo().soft_delete(principal.tenant_id, record_id):
            return no_store_response(
                {"error": "not_found", "detail": "Onboarding progress record not found."}, status=404
            )
        return no_store_response(
            {"feature_id": "R07-F19", "deleted": True, "record_id": record_id, "ledger_refunded": False}, status=200
        )
