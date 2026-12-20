"""R07-F63: Voice-Agent Interruption & MOS Synchronizer (Issue #3).

Synchronizes audio-turn waveform timestamps with LLM span traces under a <20ms
alignment SLA, detects awkward pauses (>800ms) and barge-in density for the R38
turn-awkwardness tag, computes MOS quality scores, and encrypts audio references
with AES-256-GCM bound to tenant_id with a 30-day TTL cap (zero raw URI stored).
"""

from __future__ import annotations

import os
import json
import time
import uuid
import base64
import hashlib
from datetime import UTC, datetime
from typing import Any

from django.http import HttpResponse

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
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
from posthog.open_notion_core.feature_models.f63_models import OpenNotionF63VoiceAgentMosSynchronizer

FEATURE_ID = "R07-F63"
FEATURE_KEY = "f63_voice_agent_mos_synchronizer"
EVENT_TYPE = "com.strataiq.r07.voice_agent_interruption_mos_synchronizer.v1"

MAX_AUDIO_TTL_DAYS = 30
MIN_AUDIO_TTL_DAYS = 1
ALIGN_SLA_MS = 20.0
AWKWARD_PAUSE_THRESHOLD_MS = 800.0
BARGE_IN_HEAVY_RATIO = 0.3


def encrypt_audio_ref(audio_uri: str, tenant_id: str) -> str:
    """Encrypt a raw audio URI with tenant-bound AES-256-GCM and return a base64url token."""
    clean_uri = audio_uri.strip()
    clean_tenant = tenant_id.strip()
    if not clean_uri:
        raise ValueError("audio_uri must be a non-empty string.")
    if not clean_tenant:
        raise ValueError("tenant_id must be a non-empty string.")

    tenant_bytes = clean_tenant.encode("utf-8")
    key = hashlib.sha256(get_validated_signing_secret() + tenant_bytes).digest()
    nonce_12b = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce_12b, clean_uri.encode("utf-8"), tenant_bytes)
    return base64.urlsafe_b64encode(nonce_12b + ciphertext).decode("ascii")


def synchronize_voice_turns(
    session_id: str,
    audio_uri: str,
    tenant_id: str,
    turns: list[dict[str, Any]],
    *,
    audio_ttl_days: int = 30,
) -> dict[str, Any]:
    """Align voice-agent audio turns with LLM spans, score MOS/awkwardness, and encrypt audio ref."""
    clean_session = session_id.strip()
    if not clean_session:
        raise ValueError("session_id must be a non-empty string.")
    if not isinstance(audio_ttl_days, int) or isinstance(audio_ttl_days, bool):
        raise ValueError("audio_ttl_days must be an integer.")
    if not (MIN_AUDIO_TTL_DAYS <= audio_ttl_days <= MAX_AUDIO_TTL_DAYS):
        raise ValueError(f"audio_ttl_days must be between {MIN_AUDIO_TTL_DAYS} and {MAX_AUDIO_TTL_DAYS}.")
    if not isinstance(turns, list) or not turns:
        raise ValueError("turns must be a non-empty list of turn objects.")

    align_deltas: list[float] = []
    mos_scores: list[float] = []
    interruption_count = 0
    awkward_pause_count = 0
    normalized_turns: list[dict[str, Any]] = []

    for idx, turn in enumerate(turns):
        if not isinstance(turn, dict):
            raise ValueError(f"turns[{idx}] must be an object.")
        if (
            "audio_start_ms" not in turn
            or "llm_span_start_ms" not in turn
            or "pause_ms" not in turn
            or "barge_in" not in turn
            or "mos_score" not in turn
        ):
            raise ValueError(
                f"turns[{idx}] must include audio_start_ms, llm_span_start_ms, pause_ms, barge_in, and mos_score."
            )

        audio_start_ms = float(turn["audio_start_ms"])
        llm_span_start_ms = float(turn["llm_span_start_ms"])
        pause_ms = float(turn["pause_ms"])
        barge_in = bool(turn["barge_in"])
        mos_score = float(turn["mos_score"])

        if audio_start_ms < 0.0 or llm_span_start_ms < 0.0:
            raise ValueError(f"turns[{idx}] timestamps must be >= 0.")
        if pause_ms < 0.0:
            raise ValueError(f"turns[{idx}] pause_ms must be >= 0.")
        if not (1.0 <= mos_score <= 5.0):
            raise ValueError(f"turns[{idx}] mos_score must be between 1.0 and 5.0.")

        delta_ms = abs(audio_start_ms - llm_span_start_ms)
        align_deltas.append(delta_ms)
        mos_scores.append(mos_score)
        if barge_in:
            interruption_count += 1
        if pause_ms > AWKWARD_PAUSE_THRESHOLD_MS:
            awkward_pause_count += 1

        normalized_turns.append(
            {
                "turn_index": idx,
                "audio_start_ms": round(audio_start_ms, 3),
                "llm_span_start_ms": round(llm_span_start_ms, 3),
                "align_delta_ms": round(delta_ms, 3),
                "pause_ms": round(pause_ms, 3),
                "barge_in": barge_in,
                "mos_score": round(mos_score, 3),
            }
        )

    turn_count = len(normalized_turns)
    max_align_delta_ms = max(align_deltas)
    sla_under_20ms_align = max_align_delta_ms < ALIGN_SLA_MS
    avg_mos = sum(mos_scores) / turn_count
    barge_in_ratio = interruption_count / turn_count

    if awkward_pause_count > 0:
        r38_turn_awkwardness_tag = "awkward_pause_detected"
    elif barge_in_ratio >= BARGE_IN_HEAVY_RATIO:
        r38_turn_awkwardness_tag = "barge_in_heavy"
    else:
        r38_turn_awkwardness_tag = "natural_flow"

    encrypted_audio_ref = encrypt_audio_ref(audio_uri, tenant_id)

    align_risk = min(1.0, max_align_delta_ms / (ALIGN_SLA_MS * 2.0))
    mos_risk = max(0.0, (5.0 - avg_mos) / 4.0)
    pause_risk = awkward_pause_count / turn_count
    risk_score = min(1.0, round(max(align_risk, mos_risk, pause_risk), 4))

    return {
        "feature_id": FEATURE_ID,
        "session_id": clean_session,
        "audio_ttl_days": audio_ttl_days,
        "encrypted_audio_ref": encrypted_audio_ref,
        "turn_count": turn_count,
        "max_align_delta_ms": round(max_align_delta_ms, 3),
        "sla_under_20ms_align": sla_under_20ms_align,
        "interruption_count": interruption_count,
        "avg_mos": round(avg_mos, 3),
        "awkward_pause_count": awkward_pause_count,
        "r38_turn_awkwardness_tag": r38_turn_awkwardness_tag,
        "turns": normalized_turns,
        "risk_score": risk_score,
    }


def _cloud_event(tenant_id: str, actor_id: str, resource_id: str, action: str, checksum: str) -> dict[str, Any]:
    return {
        "specversion": "1.0",
        "id": str(uuid.uuid4()),
        "source": f"open-notion://tenant/{tenant_id}/{FEATURE_KEY}",
        "type": EVENT_TYPE,
        "subject": resource_id,
        "time": datetime.now(UTC).isoformat(),
        "datacontenttype": "application/json",
        "data": {"action": action, "actor_id": actor_id, "checksum_sha256": checksum},
    }


class VoiceAgentMosSynchronizerView(APIView):
    """DRF endpoint for R07-F63 Voice-Agent Interruption & MOS Synchronizer."""

    authentication_classes: list[Any] = []
    permission_classes: list[Any] = []

    def get(self, request: Request, record_id: str | None = None) -> Response | HttpResponse:
        try:
            auth = authenticate_request(request, required_permission="open_notion:read")
            enforce_rate_limit(auth.tenant_id, FEATURE_KEY)
            cb_state = check_circuit_breaker(auth.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

        if cb_state == "open":
            return no_store_response({"error": "circuit_breaker_open", "feature_id": FEATURE_ID}, status=503)

        repo = Batch1Repository(OpenNotionF63VoiceAgentMosSynchronizer)
        if record_id:
            rec = repo.get_for_tenant(auth.tenant_id, record_id)
            if rec is None:
                return no_store_response({"error": "not_found", "feature_id": FEATURE_ID}, status=404)
            return no_store_response({"item": rec}, status=200)

        items, next_cursor = repo.list_for_tenant_cursor(auth.tenant_id)
        if request.query_params.get("stream") == "true" or "text/event-stream" in request.headers.get("Accept", ""):
            return sse_event_response(
                FEATURE_KEY, {"feature_id": FEATURE_ID, "items": items, "next_cursor": next_cursor}
            )
        return no_store_response({"items": items, "next_cursor": next_cursor}, status=200)

    def post(self, request: Request) -> Response:
        try:
            auth = authenticate_request(request, required_permission="open_notion:write")
            enforce_rate_limit(auth.tenant_id, FEATURE_KEY)
            cb_state = check_circuit_breaker(auth.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

        if cb_state == "open":
            return no_store_response({"error": "circuit_breaker_open", "feature_id": FEATURE_ID}, status=503)

        payload = request.data if isinstance(request.data, dict) else None
        if payload is None:
            return no_store_response({"error": "invalid_payload", "detail": "JSON object required."}, status=400)

        idem_key = request.headers.get("Idempotency-Key") or request.META.get("HTTP_IDEMPOTENCY_KEY")
        try:
            cached = check_idempotency(auth.tenant_id, FEATURE_KEY, idem_key, payload)
        except AuthGuardError as exc:
            return error_response(exc)
        if cached is not None:
            return no_store_response(cached[1], status=cached[0])

        started_ns = time.perf_counter_ns()
        try:
            raw_turns = payload.get("turns")
            if not isinstance(raw_turns, list):
                raise ValueError("turns must be a non-empty list of turn objects.")
            raw_ttl = payload.get("audio_ttl_days", MAX_AUDIO_TTL_DAYS)
            result = synchronize_voice_turns(
                session_id=str(payload.get("session_id") or ""),
                audio_uri=str(payload.get("audio_uri") or ""),
                tenant_id=auth.tenant_id,
                turns=raw_turns,
                audio_ttl_days=raw_ttl,
            )
            checksum = sha256_hex(json.dumps(result, sort_keys=True, separators=(",", ":")))
        except AuthGuardError as exc:
            return error_response(exc)
        except (TypeError, ValueError) as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 3)
        repo = Batch1Repository(OpenNotionF63VoiceAgentMosSynchronizer)
        rec = repo.create_record(
            tenant_id=auth.tenant_id,
            idempotency_key=idem_key or "",
            status=result["r38_turn_awkwardness_tag"],
            payload_json=result,
            audit_checksum=checksum,
            latency_ms=latency_ms,
            extra_fields={
                "actor_id": auth.actor_id,
                "domain_ref": result["session_id"],
                "risk_score": result["risk_score"],
            },
        )
        append_usage_ledger(
            tenant_id=auth.tenant_id,
            feature_id=FEATURE_ID,
            actor_id=auth.actor_id,
            resource_id=rec["id"],
            units_consumed=1,
            cost_usd_micros=75,
        )
        body = {
            "item": rec,
            "event": _cloud_event(auth.tenant_id, auth.actor_id, rec["id"], "created", checksum),
        }
        save_idempotency(auth.tenant_id, FEATURE_KEY, idem_key, payload, 201, body)
        return no_store_response(body, status=201)

    def patch(self, request: Request, record_id: str | None = None) -> Response:
        try:
            auth = authenticate_request(request, required_permission="open_notion:write")
            enforce_rate_limit(auth.tenant_id, FEATURE_KEY)
            cb_state = check_circuit_breaker(auth.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

        if cb_state == "open":
            return no_store_response({"error": "circuit_breaker_open", "feature_id": FEATURE_ID}, status=503)

        payload = request.data if isinstance(request.data, dict) else None
        if payload is None:
            return no_store_response({"error": "invalid_payload"}, status=400)
        target_id = record_id or str(payload.get("id") or "")
        expected_version = payload.get("expected_version")
        if not target_id or not isinstance(expected_version, int) or isinstance(expected_version, bool):
            return no_store_response(
                {"error": "validation_error", "detail": "id and integer expected_version are required."}, status=400
            )

        repo = Batch1Repository(OpenNotionF63VoiceAgentMosSynchronizer)
        existing = repo.get_for_tenant(auth.tenant_id, target_id)
        if existing is None:
            return no_store_response({"error": "not_found"}, status=404)

        merged = dict(existing["payload_json"])
        merged.update({k: v for k, v in payload.items() if k not in ("id", "expected_version", "status", "audio_uri")})
        if "audio_uri" in payload:
            try:
                merged["encrypted_audio_ref"] = encrypt_audio_ref(str(payload["audio_uri"]), auth.tenant_id)
            except AuthGuardError as exc:
                return error_response(exc)
            except ValueError as exc:
                return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        checksum = sha256_hex(json.dumps(merged, sort_keys=True, separators=(",", ":")))
        try:
            updated = repo.update_record(
                tenant_id=auth.tenant_id,
                record_id=target_id,
                expected_version=expected_version,
                status=str(payload.get("status") or existing["status"]),
                payload_json=merged,
                audit_checksum=checksum,
                latency_ms=existing["latency_ms"],
                extra_fields={"actor_id": auth.actor_id, "domain_ref": str(merged.get("session_id") or "")},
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
        except KeyError:
            return no_store_response({"error": "not_found"}, status=404)
        return no_store_response(
            {"item": updated, "event": _cloud_event(auth.tenant_id, auth.actor_id, target_id, "updated", checksum)},
            status=200,
        )

    def delete(self, request: Request, record_id: str | None = None) -> Response:
        try:
            auth = authenticate_request(request, required_permission="open_notion:write")
            enforce_rate_limit(auth.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

        target_id = record_id or str(request.query_params.get("id") or "")
        if not target_id:
            return no_store_response({"error": "validation_error", "detail": "record id required."}, status=400)
        repo = Batch1Repository(OpenNotionF63VoiceAgentMosSynchronizer)
        if not repo.soft_delete(auth.tenant_id, target_id):
            return no_store_response({"error": "not_found"}, status=404)
        return no_store_response({"deleted": True, "id": target_id, "ledger_refunded": False}, status=200)
