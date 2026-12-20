"""R07-F25: R16 Feature Flags & Controlled Rollout SDK (OWN-14).

Contract: contracts.telemetry.otel.v1
Table: open_notion_experiment_assignments_f25
Event Type: com.strataiq.r07.r16_feature_flags_controlled_rollout_sdk.v1
SLA: < 2ms local SDK flag evaluation.

Provides pure-Python deterministic MurmurHash3_32 sticky bucketing, percentage rollouts,
targeting attribute evaluation, OTel telemetry span generation, CloudEvents 1.0 envelopes,
and SSE streaming.
"""

from __future__ import annotations

import json
import time
import struct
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
from posthog.open_notion_core.feature_models.f25_models import OpenNotionF25ExperimentAssignmentState

EVENT_TYPE = "com.strataiq.r07.r16_feature_flags_controlled_rollout_sdk.v1"
CONTRACT_ID = "contracts.telemetry.otel.v1"
SCHEMA_VERSION = "1.0.0"
SLA_EVAL_MS = 2.0


def murmurhash3_32(key: str, seed: int = 0) -> int:
    """Deterministic unsigned 32-bit MurmurHash3 implementation for sticky bucketing."""
    data = key.encode()
    length = len(data)
    nblocks = length // 4
    h1 = seed & 0xFFFFFFFF
    c1 = 0xCC9E2D51
    c2 = 0x1B873593

    for block_start in range(0, nblocks * 4, 4):
        (k1,) = struct.unpack_from("<I", data, block_start)
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF

        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = (h1 * 5 + 0xE6546B64) & 0xFFFFFFFF

    tail_index = nblocks * 4
    tail_size = length & 3
    k1 = 0
    if tail_size == 3:
        k1 ^= data[tail_index + 2] << 16
    if tail_size >= 2:
        k1 ^= data[tail_index + 1] << 8
    if tail_size >= 1:
        k1 ^= data[tail_index]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1

    h1 ^= length
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= h1 >> 16
    return h1 & 0xFFFFFFFF


def evaluate_rollout_assignment(
    *,
    tenant_id: str,
    flag_key: str,
    subject_id: str,
    rollout_pct: float,
    variants: list[str] | None = None,
    attributes: dict[str, Any] | None = None,
    force_rules: dict[str, str] | None = None,
    seed: int = 42,
    fallback_used: bool = False,
) -> tuple[dict[str, Any], str]:
    """Evaluate sticky MurmurHash3_32 bucket assignment and emit OWN-14 OTel span."""
    t0 = time.perf_counter()
    clean_flag = flag_key.strip()
    clean_subject = subject_id.strip()
    if not clean_flag:
        raise ValueError("flag_key must be non-empty.")
    if not clean_subject:
        raise ValueError("subject_id must be non-empty.")
    if not (0.0 <= rollout_pct <= 100.0):
        raise ValueError("rollout_pct must be between 0 and 100.")

    variant_list = [str(v).strip() for v in (variants or ["control", "treatment"]) if str(v).strip()]
    if not variant_list:
        variant_list = ["control", "treatment"]

    bucket_input = f"{tenant_id}:{clean_flag}:{clean_subject}"
    hash_val = murmurhash3_32(bucket_input, seed=seed)
    bucket_0_100 = round((hash_val % 10000) / 100.0, 2)

    reason = "percentage_rollout"
    attrs = attributes or {}
    rules = force_rules or {}
    assigned_variant = variant_list[0]
    enabled = False

    if clean_subject in rules:
        assigned_variant = str(rules[clean_subject])
        enabled = assigned_variant != variant_list[0]
        reason = "forced_subject_rule"
    elif "plan" in attrs and f"plan:{attrs['plan']}" in rules:
        assigned_variant = str(rules[f"plan:{attrs['plan']}"])
        enabled = assigned_variant != variant_list[0]
        reason = "forced_attribute_rule"
    elif bucket_0_100 < rollout_pct:
        enabled = True
        if len(variant_list) > 1:
            non_control = variant_list[1:]
            assigned_variant = non_control[hash_val % len(non_control)]
        else:
            assigned_variant = variant_list[0]
    else:
        enabled = False
        assigned_variant = variant_list[0]

    eval_ms = round((time.perf_counter() - t0) * 1000.0, 4)
    trace_id = sha256_hex(f"otel:{bucket_input}:{seed}")[:32]
    span_id = sha256_hex(f"span:{bucket_input}:{hash_val}")[:16]

    result: dict[str, Any] = {
        "contract_id": CONTRACT_ID,
        "schema_version": SCHEMA_VERSION,
        "tenant_id": tenant_id,
        "flag_key": clean_flag,
        "subject_id": clean_subject,
        "hash_algorithm": "murmurhash3_32",
        "hash_value": hash_val,
        "bucket": bucket_0_100,
        "rollout_pct": float(rollout_pct),
        "enabled": enabled,
        "variant": assigned_variant,
        "reason": reason,
        "eval_ms": eval_ms,
        "sla_target_ms": SLA_EVAL_MS,
        "sla_met": eval_ms <= SLA_EVAL_MS,
        "fallback_used": fallback_used,
        "otel_span": {
            "trace_id": trace_id,
            "span_id": span_id,
            "name": "open_notion.r16.flag_eval",
            "attributes": {
                "feature_flag.key": clean_flag,
                "feature_flag.variant": assigned_variant,
                "feature_flag.provider_name": "open_notion_r16_sdk",
            },
        },
    }
    checksum = sha256_hex(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return result, checksum


def _execute_domain_f25(tenant_id: str, actor_id: str, body: dict[str, Any]) -> tuple[dict[str, Any], str]:
    flag_key = str(body.get("flag_key") or body.get("name") or "")
    subject_id = str(body.get("subject_id") or actor_id)
    return evaluate_rollout_assignment(
        tenant_id=tenant_id,
        flag_key=flag_key,
        subject_id=subject_id,
        rollout_pct=float(body.get("rollout_pct", 50.0)),
        variants=body.get("variants") if isinstance(body.get("variants"), list) else None,
        attributes=body.get("attributes") if isinstance(body.get("attributes"), dict) else None,
        force_rules=body.get("force_rules") if isinstance(body.get("force_rules"), dict) else None,
        seed=int(body.get("seed", 42)),
        fallback_used=bool(body.get("fallback_used", False)),
    )


def _b5_cloud_event(
    tenant_id: str, record_id: str, event_type: str, source_suffix: str, data: dict[str, Any]
) -> dict[str, Any]:
    return {
        "specversion": "1.0",
        "id": f"evt-{record_id}",
        "source": f"/open_notion/tenants/{tenant_id}/{source_suffix}",
        "type": event_type,
        "datacontenttype": "application/json",
        "subject": record_id,
        "data": data,
    }


def _b5_sse_response(event_name: str, payload: dict[str, Any]) -> HttpResponse:
    body = f"event: {event_name}\ndata: {json.dumps(payload, sort_keys=True)}\n\n"
    resp = HttpResponse(body, content_type="text/event-stream; charset=utf-8")
    resp["Cache-Control"] = "no-store"
    resp["X-Accel-Buffering"] = "no"
    return resp


class FeatureFlagsRolloutSdkView(APIView):
    """DRF REST view for R07-F25 R16 Feature Flags & Controlled Rollout SDK."""

    permission_classes: list[Any] = []
    repo = Batch1Repository(OpenNotionF25ExperimentAssignmentState)

    def _auth_and_guard(self, request: Request, *, require_write: bool = False) -> Any:
        perm = "open_notion:write" if require_write else "open_notion:read"
        principal = authenticate_request(request, required_permission=perm)
        enforce_rate_limit(principal.tenant_id, "r07_f25")
        check_circuit_breaker(principal.tenant_id, "r07_f25")
        return principal

    def get(self, request: Request, record_id: str | None = None) -> HttpResponse | Response:
        try:
            principal = self._auth_and_guard(request, require_write=False)
        except AuthGuardError as exc:
            return error_response(exc)

        wants_sse = request.query_params.get("stream") == "1" or "text/event-stream" in request.headers.get(
            "Accept", ""
        )
        if record_id:
            data = self.repo.get_for_tenant(principal.tenant_id, record_id)
            if not data:
                return no_store_response({"error": "not_found", "record_id": record_id}, status=404)
            evt = _b5_cloud_event(principal.tenant_id, record_id, EVENT_TYPE, "f25", data)
            if wants_sse:
                return _b5_sse_response("r07_f25.item", evt)
            return no_store_response({"item": data, "event": evt})

        cursor = request.query_params.get("cursor") or None
        try:
            limit = max(1, min(100, int(request.query_params.get("limit", "25"))))
        except ValueError:
            return no_store_response({"error": "invalid_limit"}, status=400)

        items, next_cursor = self.repo.list_for_tenant_cursor(principal.tenant_id, limit=limit, cursor=cursor)
        payload = {
            "items": items,
            "next_cursor": next_cursor,
            "contract_id": CONTRACT_ID,
            "event_type": EVENT_TYPE,
        }
        if wants_sse:
            return _b5_sse_response("r07_f25.list", payload)
        return no_store_response(payload)

    def post(self, request: Request, record_id: str | None = None) -> Response:
        t0 = time.perf_counter()
        try:
            principal = self._auth_and_guard(request, require_write=True)
        except AuthGuardError as exc:
            return error_response(exc)

        body = request.data if isinstance(request.data, dict) else {}
        idem_key = request.headers.get("Idempotency-Key", "").strip() or None
        if idem_key:
            try:
                cached = check_idempotency(principal.tenant_id, "r07_f25", idem_key, body)
                if cached is not None:
                    status_code, resp_payload = cached
                    return no_store_response({**resp_payload, "idempotent_replay": True}, status=status_code)
            except AuthGuardError as exc:
                return error_response(exc)

        try:
            result, checksum = _execute_domain_f25(principal.tenant_id, principal.actor_id, body)
        except (TypeError, ValueError) as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        stored_payload = {**body, "result_json": result, "contract_id": CONTRACT_ID, "checksum_sha256": checksum}
        serialized = self.repo.create_record(
            tenant_id=principal.tenant_id,
            idempotency_key=idem_key,
            status="active",
            payload_json=stored_payload,
            audit_checksum=checksum,
            latency_ms=latency_ms,
        )
        rec_id = str(serialized["id"])
        append_usage_ledger(
            tenant_id=principal.tenant_id,
            feature_id="R07-F25",
            actor_id=principal.actor_id,
            resource_id=rec_id,
            units_consumed=1,
            cost_usd_micros=100,
        )
        item_out = {**serialized, "result_json": result, "checksum_sha256": checksum}
        resp_body = {
            "item": item_out,
            "event": _b5_cloud_event(principal.tenant_id, rec_id, EVENT_TYPE, "f25", item_out),
        }
        if idem_key:
            save_idempotency(principal.tenant_id, "r07_f25", idem_key, body, 201, resp_body)
        return no_store_response(resp_body, status=201)

    def patch(self, request: Request, record_id: str | None = None) -> Response:
        t0 = time.perf_counter()
        try:
            principal = self._auth_and_guard(request, require_write=True)
        except AuthGuardError as exc:
            return error_response(exc)

        if not record_id:
            return no_store_response({"error": "record_id_required"}, status=400)

        body = request.data if isinstance(request.data, dict) else {}
        expected_version = body.get("expected_version")
        if not isinstance(expected_version, int) or isinstance(expected_version, bool) or expected_version < 1:
            return no_store_response(
                {"error": "invalid_expected_version", "detail": "expected_version integer >= 1 required."},
                status=400,
            )

        existing = self.repo.get_for_tenant(principal.tenant_id, record_id)
        if not existing:
            return no_store_response({"error": "not_found", "record_id": record_id}, status=404)

        raw_prev = existing.get("payload_json")
        prev_payload: dict[str, Any] = raw_prev if isinstance(raw_prev, dict) else {}
        merged_body = {k: v for k, v in prev_payload.items() if k != "result_json"}
        merged_body.update({k: v for k, v in body.items() if k != "expected_version"})

        try:
            result, checksum = _execute_domain_f25(principal.tenant_id, principal.actor_id, merged_body)
        except (TypeError, ValueError) as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        stored_payload = {**merged_body, "result_json": result, "contract_id": CONTRACT_ID, "checksum_sha256": checksum}
        try:
            updated = self.repo.update_record(
                tenant_id=principal.tenant_id,
                record_id=record_id,
                expected_version=expected_version,
                status=str(body.get("status", existing.get("status", "active"))),
                payload_json=stored_payload,
                audit_checksum=checksum,
                latency_ms=latency_ms,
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

        item_out = {**updated, "result_json": result, "checksum_sha256": checksum}
        return no_store_response(
            {"item": item_out, "event": _b5_cloud_event(principal.tenant_id, record_id, EVENT_TYPE, "f25", item_out)}
        )

    def delete(self, request: Request, record_id: str | None = None) -> Response:
        try:
            principal = self._auth_and_guard(request, require_write=True)
        except AuthGuardError as exc:
            return error_response(exc)

        if not record_id:
            return no_store_response({"error": "record_id_required"}, status=400)

        deleted = self.repo.soft_delete(principal.tenant_id, record_id)
        if not deleted:
            return no_store_response({"error": "not_found", "record_id": record_id}, status=404)
        return no_store_response({"deleted": True, "record_id": record_id, "ledger_refunded": False})
