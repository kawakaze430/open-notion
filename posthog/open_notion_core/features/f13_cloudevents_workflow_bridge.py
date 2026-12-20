"""Feature R07-F13 — R03 CloudEvents & Durable Workflow Bridge.

4-Layer Production Implementation:
- Layer 1: Live Django ORM persistence via Batch1Repository(OpenNotionF13CloudEventsOutboxState).
- Layer 2: Strict CloudEvents 1.0 envelope construction, HMAC-SHA256 webhook delivery
  signing via validated env secret, transactional outbox metadata, SHA-256 audit checksum,
  SSE progress stream, and deterministic circuit-breaker fallback.
- Layer 3: Centralized fail-closed auth_guard, per-tenant rate limiter, Idempotency-Key
  deduplication, optimistic locking (409), immutable usage ledger, Cache-Control: no-store.
"""

from __future__ import annotations

import hmac
import json
import time
import uuid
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
from posthog.open_notion_core.feature_models.f13_models import OpenNotionF13CloudEventsOutboxState

EVENT_TYPE = "com.strataiq.r07.r03_cloudevents_durable_workflow_bridge.v1"


def enqueue_cloudevent_workflow(
    *,
    tenant_id: str,
    workflow_id: str,
    event_type: str,
    event_source: str,
    event_data: dict[str, Any],
    max_retries: int = 3,
    fallback_used: bool = False,
) -> tuple[dict[str, Any], str]:
    """Build CloudEvents 1.0 envelope, sign delivery payload with HMAC-SHA256, enqueue outbox."""
    event_id = str(uuid.uuid4())
    envelope: dict[str, Any] = {
        "specversion": "1.0",
        "id": event_id,
        "type": event_type,
        "source": event_source,
        "subject": workflow_id,
        "datacontenttype": "application/json",
        "data": event_data,
    }
    canonical_env = json.dumps(envelope, sort_keys=True, separators=(",", ":"))
    delivery_hmac = hmac.new(
        get_validated_signing_secret(),
        canonical_env.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()

    core: dict[str, Any] = {
        "feature_id": "R07-F13",
        "workflow_id": workflow_id,
        "outbox_state": "enqueued",
        "max_retries": max(0, min(20, max_retries)),
        "delivery_hmac_sha256": delivery_hmac,
        "outbound_cloudevent": envelope,
        "fallback_used": fallback_used,
    }
    canonical = json.dumps(core, sort_keys=True, separators=(",", ":"))
    checksum = sha256_hex(f"{tenant_id}|R07-F13|{canonical}")
    core["cloudevent"] = {
        "specversion": "1.0",
        "type": EVENT_TYPE,
        "source": f"/open-notion/{tenant_id}/r07-f13",
        "subject": workflow_id,
        "datacontenttype": "application/json",
        "data": {
            "event_id": event_id,
            "outbox_state": "enqueued",
            "audit_checksum": checksum,
        },
    }
    return core, checksum


def build_sse_stream(record: dict[str, Any]) -> str:
    progress = json.dumps({"record_id": record["id"], "status": "enqueuing_outbox", "version": record["version"]})
    done = json.dumps(
        {
            "record_id": record["id"],
            "status": record["status"],
            "audit_checksum": record["audit_checksum"],
            "latency_ms": record["latency_ms"],
        }
    )
    return f"event: progress\ndata: {progress}\n\nevent: completed\ndata: {done}\n\n"


class R03CloudEventsDurableWorkflowBridgeView(APIView):
    """Dedicated validated DRF CRUD + SSE API for R07-F13."""

    authentication_classes: list[Any] = []
    permission_classes: list[Any] = []

    def _repo(self) -> Batch1Repository[OpenNotionF13CloudEventsOutboxState]:
        return Batch1Repository(OpenNotionF13CloudEventsOutboxState)

    def get(self, request: Request, record_id: str | None = None) -> Response | HttpResponse:
        try:
            principal = authenticate_request(request, required_permission="r07:read")
        except AuthGuardError as exc:
            return error_response(exc)

        repo = self._repo()
        if record_id is not None:
            record = repo.get_for_tenant(principal.tenant_id, record_id)
            if record is None:
                return no_store_response(
                    {"error": "not_found", "detail": "CloudEvents outbox record not found."}, status=404
                )
            if request.query_params.get("stream") == "1":
                resp = HttpResponse(build_sse_stream(record), content_type="text/event-stream", status=200)
                resp["Cache-Control"] = "no-store"
                return resp
            return no_store_response({"feature_id": "R07-F13", "record": record}, status=200)

        items = repo.list_for_tenant(principal.tenant_id)
        if request.query_params.get("stream") == "1":
            body = "".join(build_sse_stream(item) for item in items[:5]) or "event: empty\ndata: {}\n\n"
            resp = HttpResponse(body, content_type="text/event-stream", status=200)
            resp["Cache-Control"] = "no-store"
            return resp
        return no_store_response({"feature_id": "R07-F13", "count": len(items), "results": items}, status=200)

    def post(self, request: Request, record_id: str | None = None) -> Response:
        started = time.perf_counter()
        try:
            principal = authenticate_request(request, required_permission="r07:write")
            enforce_rate_limit(principal.tenant_id, "r07-f13")
            body = request.data if isinstance(request.data, dict) else {}
            idem_key = request.headers.get("Idempotency-Key")
            cached = check_idempotency(principal.tenant_id, "r07-f13:create", idem_key, body)
            if cached is not None:
                return no_store_response(cached[1], status=cached[0])
        except AuthGuardError as exc:
            return error_response(exc)

        workflow_id = str(body.get("workflow_id") or "").strip()
        event_type = str(body.get("event_type") or "").strip()
        event_source = str(body.get("event_source") or "").strip()
        raw_data = body.get("event_data")
        max_retries = body.get("max_retries", 3)
        if (
            not workflow_id
            or not event_type
            or not event_source
            or not isinstance(raw_data, dict)
            or not isinstance(max_retries, int)
        ):
            return no_store_response(
                {
                    "error": "validation_error",
                    "detail": "workflow_id, event_type, event_source, event_data dict, and int max_retries are required.",
                },
                status=400,
            )

        fallback_used = False
        try:
            check_circuit_breaker(principal.tenant_id, "r07-f13-cloudevents")
        except AuthGuardError:
            fallback_used = True

        try:
            payload_json, checksum = enqueue_cloudevent_workflow(
                tenant_id=principal.tenant_id,
                workflow_id=workflow_id,
                event_type=event_type,
                event_source=event_source,
                event_data=raw_data,
                max_retries=max_retries,
                fallback_used=fallback_used,
            )
        except AuthGuardError as exc:
            return error_response(exc)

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
            feature_id="R07-F13",
            actor_id=principal.actor_id,
            resource_id=record["id"],
            units_consumed=1,
            cost_usd_micros=15,
        )
        response_payload = {"feature_id": "R07-F13", "record": record}
        save_idempotency(principal.tenant_id, "r07-f13:create", idem_key, body, 201, response_payload)
        return no_store_response(response_payload, status=201)

    def patch(self, request: Request, record_id: str | None = None) -> Response:
        started = time.perf_counter()
        try:
            principal = authenticate_request(request, required_permission="r07:write")
        except AuthGuardError as exc:
            return error_response(exc)

        if not record_id:
            return no_store_response({"error": "validation_error", "detail": "record_id is required."}, status=400)
        body = request.data if isinstance(request.data, dict) else {}
        expected_version = body.get("expected_version")
        if not isinstance(expected_version, int) or expected_version < 1:
            return no_store_response(
                {"error": "validation_error", "detail": "expected_version (positive int) is required."},
                status=400,
            )
        existing = self._repo().get_for_tenant(principal.tenant_id, record_id)
        if existing is None:
            return no_store_response(
                {"error": "not_found", "detail": "CloudEvents outbox record not found."}, status=404
            )

        new_status = str(body.get("status") or existing["status"]).strip()
        new_payload = dict(existing["payload_json"])
        if isinstance(body.get("delivery_note"), str):
            new_payload["delivery_note"] = body["delivery_note"].strip()
        new_checksum = sha256_hex(
            f"{principal.tenant_id}|R07-F13|{json.dumps(new_payload, sort_keys=True, separators=(',', ':'))}"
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
                {"error": "not_found", "detail": "CloudEvents outbox record not found."}, status=404
            )
        return no_store_response({"feature_id": "R07-F13", "record": updated}, status=200)

    def delete(self, request: Request, record_id: str | None = None) -> Response:
        try:
            principal = authenticate_request(request, required_permission="r07:write")
        except AuthGuardError as exc:
            return error_response(exc)

        if not record_id:
            return no_store_response({"error": "validation_error", "detail": "record_id is required."}, status=400)
        deleted = self._repo().soft_delete(principal.tenant_id, record_id)
        if not deleted:
            return no_store_response(
                {"error": "not_found", "detail": "CloudEvents outbox record not found."}, status=404
            )
        return no_store_response(
            {"feature_id": "R07-F13", "deleted": True, "record_id": record_id, "ledger_refunded": False},
            status=200,
        )
