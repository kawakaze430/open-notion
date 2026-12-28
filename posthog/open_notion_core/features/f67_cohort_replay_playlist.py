"""R07-F67: Cohort-Scoped Replay Playlist & Friction Digest (Issue #3).

Ranks cohort sessions by composite rage/error/dead-click friction score,
deduplicates repetitive (route, error_fingerprint) clusters, masks DOM input
values (emails, SSNs, Bearer/sk- tokens), and generates an R38 weekly
UX-friction brief.
"""

from __future__ import annotations

import re
import json
import time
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
from posthog.open_notion_core.feature_models.f67_models import OpenNotionF67CohortReplayPlaylist

FEATURE_ID = "R07-F67"
FEATURE_KEY = "f67_cohort_replay_playlist"
EVENT_TYPE = "com.strataiq.r07.cohort_scoped_replay_playlist_friction_digest.v1"

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_BEARER_RE = re.compile(r"\bBearer\s+[A-Za-z0-9._\-+/=]+\b", re.IGNORECASE)
_SK_TOKEN_RE = re.compile(r"\bsk-[A-Za-z0-9_\-]+\b")


def _mask_dom_inputs(text: str) -> str:
    """Redact sensitive values from captured DOM snippets."""
    masked = _BEARER_RE.sub("Bearer [REDACTED_TOKEN]", text)
    masked = _SK_TOKEN_RE.sub("[REDACTED_API_KEY]", masked)
    masked = _EMAIL_RE.sub("[REDACTED_EMAIL]", masked)
    return _SSN_RE.sub("[REDACTED_SSN]", masked)


def curate_friction_playlist(
    cohort_id: str,
    sessions: list[dict[str, Any]],
    *,
    max_playlist_size: int = 5,
) -> dict[str, Any]:
    """Deduplicate, mask, rank, and slice cohort replay sessions into a friction playlist."""
    clean_cohort = cohort_id.strip()
    if not clean_cohort:
        raise ValueError("cohort_id must be non-empty.")
    if max_playlist_size < 1:
        raise ValueError("max_playlist_size must be >= 1.")

    clusters: dict[tuple[str, str], dict[str, Any]] = {}
    for raw in sessions:
        if not isinstance(raw, dict):
            raise ValueError("Each session entry must be a JSON object.")
        session_id = str(raw.get("session_id") or "").strip()
        if not session_id:
            raise ValueError("session_id must be non-empty.")

        rage_clicks = int(raw.get("rage_clicks", 0))
        js_errors = int(raw.get("js_errors", 0))
        dead_clicks = int(raw.get("dead_clicks", 0))
        if rage_clicks < 0 or js_errors < 0 or dead_clicks < 0:
            raise ValueError("rage_clicks, js_errors, and dead_clicks must be >= 0.")

        route = str(raw.get("route") or "/").strip() or "/"
        error_fingerprint = str(raw.get("error_fingerprint") or "").strip()
        raw_snippet = raw.get("dom_snippet")
        masked_snippet = _mask_dom_inputs(str(raw_snippet)) if raw_snippet is not None else ""
        friction_score = rage_clicks * 3 + js_errors * 5 + dead_clicks

        candidate: dict[str, Any] = {
            "session_id": session_id,
            "route": route,
            "error_fingerprint": error_fingerprint,
            "rage_clicks": rage_clicks,
            "js_errors": js_errors,
            "dead_clicks": dead_clicks,
            "friction_score": friction_score,
            "dom_snippet": masked_snippet,
            "dom_inputs_masked": True,
        }
        cluster_key = (route, error_fingerprint)
        incumbent = clusters.get(cluster_key)
        if (
            incumbent is None
            or friction_score > int(incumbent["friction_score"])
            or (friction_score == int(incumbent["friction_score"]) and session_id < str(incumbent["session_id"]))
        ):
            clusters[cluster_key] = candidate

    cluster_dedup_removed = len(sessions) - len(clusters)
    ranked = sorted(
        clusters.values(),
        key=lambda item: (-int(item["friction_score"]), str(item["session_id"])),
    )
    playlist = ranked[:max_playlist_size]

    top_friction_score = int(playlist[0]["friction_score"]) if playlist else 0
    total_playlist_friction_score = sum(int(item["friction_score"]) for item in playlist)
    risk_score = round(min(1.0, top_friction_score / 40.0), 4) if playlist else 0.0

    if playlist:
        top = playlist[0]
        brief = (
            f"Weekly UX Friction Brief ({clean_cohort}): curated {len(playlist)} session(s) "
            f"(deduped {cluster_dedup_removed} repetitive session(s)). "
            f"Top friction on {top['route']} (session {top['session_id']}, score {top['friction_score']}, "
            f"rage={top['rage_clicks']}, js_errors={top['js_errors']}, dead={top['dead_clicks']})."
        )
    else:
        brief = f"Weekly UX Friction Brief ({clean_cohort}): no qualifying replay sessions found."

    return {
        "feature_id": FEATURE_ID,
        "cohort_id": clean_cohort,
        "dom_inputs_masked": True,
        "input_session_count": len(sessions),
        "cluster_dedup_removed": cluster_dedup_removed,
        "max_playlist_size": max_playlist_size,
        "playlist": playlist,
        "top_friction_score": top_friction_score,
        "total_playlist_friction_score": total_playlist_friction_score,
        "r38_weekly_ux_friction_brief": brief,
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


class CohortReplayPlaylistView(APIView):
    """DRF endpoint for R07-F67 Cohort-Scoped Replay Playlist & Friction Digest."""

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

        repo = Batch1Repository(OpenNotionF67CohortReplayPlaylist)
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
            raw_sessions = payload.get("sessions")
            if raw_sessions is None:
                sessions: list[dict[str, Any]] = []
            elif isinstance(raw_sessions, list):
                sessions = list(raw_sessions)
            else:
                raise ValueError("sessions must be a list of session objects.")
            result = curate_friction_playlist(
                cohort_id=str(payload.get("cohort_id") or ""),
                sessions=sessions,
                max_playlist_size=int(payload.get("max_playlist_size", 5)),
            )
            checksum = sha256_hex(json.dumps(result, sort_keys=True, separators=(",", ":")))
        except (TypeError, ValueError) as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 3)
        repo = Batch1Repository(OpenNotionF67CohortReplayPlaylist)
        rec = repo.create_record(
            tenant_id=auth.tenant_id,
            idempotency_key=idem_key or "",
            status="high_friction" if float(result["risk_score"]) >= 0.6 else "curated",
            payload_json=result,
            audit_checksum=checksum,
            latency_ms=latency_ms,
            extra_fields={
                "actor_id": auth.actor_id,
                "domain_ref": str(result["cohort_id"])[:128],
                "risk_score": result["risk_score"],
                "cost_usd_micros": 60,
            },
        )
        append_usage_ledger(
            tenant_id=auth.tenant_id,
            feature_id=FEATURE_ID,
            actor_id=auth.actor_id,
            resource_id=rec["id"],
            units_consumed=1,
            cost_usd_micros=60,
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
        except AuthGuardError as exc:
            return error_response(exc)
        payload = request.data if isinstance(request.data, dict) else None
        if payload is None:
            return no_store_response({"error": "invalid_payload"}, status=400)
        target_id = record_id or str(payload.get("id") or "")
        expected_version = payload.get("expected_version")
        if not target_id or not isinstance(expected_version, int):
            return no_store_response({"error": "validation_error"}, status=400)
        repo = Batch1Repository(OpenNotionF67CohortReplayPlaylist)
        existing = repo.get_for_tenant(auth.tenant_id, target_id)
        if existing is None:
            return no_store_response({"error": "not_found"}, status=404)
        merged = dict(existing["payload_json"])
        merged.update({k: v for k, v in payload.items() if k not in ("id", "expected_version", "status")})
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
                extra_fields={"actor_id": auth.actor_id},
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
            return no_store_response({"error": "validation_error"}, status=400)
        repo = Batch1Repository(OpenNotionF67CohortReplayPlaylist)
        if not repo.soft_delete(auth.tenant_id, target_id):
            return no_store_response({"error": "not_found"}, status=404)
        return no_store_response({"deleted": True, "id": target_id, "ledger_refunded": False}, status=200)
