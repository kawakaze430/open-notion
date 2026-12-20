"""R07-F47: Self-Healing Autocapture Selector Resolver.

4-layer production implementation:
1. Pure domain logic (PII scrubbing + deterministic selector resolution & DOM hashing).
2. Repository persistence (tenant-isolated CRUD with optimistic concurrency control).
3. Auth / rate-limit / circuit-breaker / idempotency / usage-ledger guards.
4. DRF APIView exposing GET, POST, PUT/PATCH, and DELETE with no-store responses.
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
from posthog.open_notion_core.feature_models.f47_models import OpenNotionF47SelectorResolution

FEATURE_ID = "R07-F47"
FEATURE_KEY = "f47_selector_resolver"
EVENT_TYPE = "com.strataiq.r07.self_healing_autocapture_selector_resolver.v1"

DEFAULT_AUTO_REBIND_THRESHOLD = 0.92
_DATA_TESTID_BOOST = 0.05
_ARIA_LABEL_BOOST = 0.03
_REDACTED = "[REDACTED]"

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_TOKEN_RE = re.compile(
    r"(?:"
    r"\beyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\b"
    r"|\bBearer\s+[A-Za-z0-9._\-]{8,}\b"
    r"|\b(?:sk|pk|ghp|gho|ghu|ghs|xox[baprs]|AIza|AKIA)[A-Za-z0-9_\-]{12,}\b"
    r"|\b(?:token|api[_\-]?key|secret|password)\s*[:=]\s*['\"]?[A-Za-z0-9._\-]{8,}['\"]?"
    r")",
    re.IGNORECASE,
)
_PHONE_RE = re.compile(r"(?<!\w)(?:\+?\d{1,3}[\s.\-]?)?(?:\(\d{2,4}\)|\d{2,4})[\s.\-]?\d{3,4}[\s.\-]?\d{4}(?!\w)")


def strip_inner_text_pii(text: str) -> tuple[str, int]:
    """Strip emails, SSNs, auth/API tokens, and phone numbers from DOM innerText.

    Returns a tuple of ``(cleaned_text, redacted_count)``.
    """
    if not text:
        return "", 0

    cleaned = text
    redacted_count = 0
    for pattern in (_EMAIL_RE, _SSN_RE, _TOKEN_RE, _PHONE_RE):
        cleaned, count = pattern.subn(_REDACTED, cleaned)
        redacted_count += count
    return cleaned, redacted_count


def _clamp_unit_interval(value: Any, *, default: float = 0.0) -> float:
    """Parse a numeric value and clamp it to ``[0.0, 1.0]``."""
    try:
        numeric = float(value)
    except (TypeError, ValueError):
        return default
    if numeric < 0.0:
        return 0.0
    if numeric > 1.0:
        return 1.0
    return numeric


def _canonical_json(payload: Any) -> str:
    """Serialize a JSON-compatible object deterministically for hashing."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def resolve_broken_selector(
    original_selector: str,
    candidate_nodes: list[dict[str, Any]],
    *,
    auto_rebind_threshold: float = DEFAULT_AUTO_REBIND_THRESHOLD,
) -> dict[str, Any]:
    """Resolve a broken autocapture selector against candidate DOM nodes.

    PII is stripped from every node's ``inner_text`` before hashing. Raw
    ``inner_text`` is never retained in the returned payload.
    """
    cleaned_selector = original_selector.strip()
    if not cleaned_selector:
        raise ValueError("original_selector must be a non-empty string")

    threshold = _clamp_unit_interval(auto_rebind_threshold, default=DEFAULT_AUTO_REBIND_THRESHOLD)

    total_pii_stripped = 0
    structural_signatures: list[dict[str, Any]] = []
    scored_candidates: list[tuple[float, str, dict[str, str]]] = []

    for node in candidate_nodes:
        selector = str(node.get("selector", "")).strip()
        aria_label = str(node.get("aria_label", "")).strip()
        role = str(node.get("role", "")).strip()
        data_testid = str(node.get("data_testid", "")).strip()
        tag = str(node.get("tag", "")).strip().lower()
        raw_inner_text = str(node.get("inner_text", ""))

        cleaned_text, stripped_count = strip_inner_text_pii(raw_inner_text)
        total_pii_stripped += stripped_count
        cleaned_text_hash = sha256_hex(cleaned_text)

        base_similarity = _clamp_unit_interval(node.get("dom_similarity", 0.0))
        boost = 0.0
        if data_testid:
            boost += _DATA_TESTID_BOOST
        if aria_label:
            boost += _ARIA_LABEL_BOOST
        confidence = min(1.0, base_similarity + boost)

        structural_sig: dict[str, Any] = {
            "selector": selector,
            "tag": tag,
            "role": role,
            "data_testid": data_testid,
            "aria_label": aria_label,
            "inner_text_sha256": cleaned_text_hash,
            "dom_similarity": round(base_similarity, 6),
        }
        structural_signatures.append(structural_sig)

        if selector:
            matched_attrs: dict[str, str] = {
                "tag": tag,
                "role": role,
                "data_testid": data_testid,
                "aria_label": aria_label,
            }
            scored_candidates.append((confidence, selector, matched_attrs))

    dom_hash_sha256 = sha256_hex(
        _canonical_json(
            {
                "original_selector": cleaned_selector,
                "candidates": structural_signatures,
            }
        )
    )

    if scored_candidates:
        # Highest confidence wins; tie-break deterministically by selector text.
        best_confidence, resolved_selector, best_attrs = max(scored_candidates, key=lambda item: (item[0], item[1]))
    else:
        best_confidence = 0.0
        resolved_selector = ""
        best_attrs = {
            "tag": "",
            "role": "",
            "data_testid": "",
            "aria_label": "",
        }

    rounded_confidence = round(best_confidence, 4)
    auto_rebound = bool(resolved_selector) and best_confidence >= threshold

    return {
        "feature_id": FEATURE_ID,
        "original_selector": cleaned_selector,
        "resolved_selector": resolved_selector,
        "confidence_score": rounded_confidence,
        "auto_rebound": auto_rebound,
        "requires_human_confirm": not auto_rebound,
        "auto_rebind_threshold": round(threshold, 4),
        "dom_hash_sha256": dom_hash_sha256,
        "pii_stripped_count": total_pii_stripped,
        "candidate_count": len(candidate_nodes),
        "matched_attributes": best_attrs,
    }


def _extract_payload(request: Request) -> dict[str, Any]:
    """Return request payload as a dictionary."""
    data = request.data
    if isinstance(data, dict):
        return dict(data)
    return {}


def _extract_idempotency_key(request: Request) -> str | None:
    """Extract optional Idempotency-Key header value."""
    raw = request.headers.get("Idempotency-Key") or request.META.get("HTTP_IDEMPOTENCY_KEY")
    if not isinstance(raw, str):
        return None
    trimmed = raw.strip()
    return trimmed if trimmed else None


def _build_event(
    *,
    tenant_id: str,
    actor_id: str,
    resource_id: str,
    action: str,
    result: dict[str, Any],
    checksum: str,
) -> dict[str, Any]:
    """Construct a structured domain event envelope."""
    return {
        "event_id": str(uuid.uuid4()),
        "event_type": EVENT_TYPE,
        "feature_id": FEATURE_ID,
        "action": action,
        "tenant_id": tenant_id,
        "actor_id": actor_id,
        "resource_id": resource_id,
        "occurred_at": datetime.now(UTC).isoformat(),
        "checksum_sha256": checksum,
        "data": result,
    }


def _validate_resolution_input(
    payload: dict[str, Any],
) -> tuple[str, list[dict[str, Any]], float] | Response:
    """Validate incoming selector resolution request payload."""
    original_selector = payload.get("original_selector")
    if not isinstance(original_selector, str) or not original_selector.strip():
        return no_store_response(
            {
                "error": "invalid_request",
                "detail": "original_selector must be a non-empty string",
            },
            status=400,
        )

    candidate_nodes = payload.get("candidate_nodes")
    if not isinstance(candidate_nodes, list) or not all(isinstance(node, dict) for node in candidate_nodes):
        return no_store_response(
            {
                "error": "invalid_request",
                "detail": "candidate_nodes must be a list of objects",
            },
            status=400,
        )

    raw_threshold = payload.get("auto_rebind_threshold", DEFAULT_AUTO_REBIND_THRESHOLD)
    try:
        threshold = float(raw_threshold)
    except (TypeError, ValueError):
        return no_store_response(
            {
                "error": "invalid_request",
                "detail": "auto_rebind_threshold must be a number between 0 and 1",
            },
            status=400,
        )

    if not 0.0 <= threshold <= 1.0:
        return no_store_response(
            {
                "error": "invalid_request",
                "detail": "auto_rebind_threshold must be between 0 and 1",
            },
            status=400,
        )

    return original_selector.strip(), list(candidate_nodes), threshold


class SelectorResolverView(APIView):
    """REST endpoint for R07-F47 Self-Healing Autocapture Selector Resolver."""

    authentication_classes: list[Any] = []
    permission_classes: list[Any] = []

    def _get_repo(self) -> Batch1Repository:
        return Batch1Repository(OpenNotionF47SelectorResolution)

    def get(self, request: Request, record_id: str | None = None) -> Response | HttpResponse:
        """List selector resolution records for the authenticated tenant."""
        del record_id
        try:
            auth = authenticate_request(request, required_permission="open_notion:read")
            enforce_rate_limit(auth.tenant_id, FEATURE_KEY)
            check_circuit_breaker(auth.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

        repo = self._get_repo()
        items, next_cursor = repo.list_for_tenant_cursor(auth.tenant_id)
        if request.query_params.get("stream") == "true" or "text/event-stream" in request.headers.get("Accept", ""):
            return sse_event_response(
                FEATURE_KEY, {"feature_id": FEATURE_ID, "items": items, "next_cursor": next_cursor}
            )
        return no_store_response(
            {"items": items, "next_cursor": next_cursor},
            status=200,
        )

    def post(self, request: Request) -> Response:
        """Resolve a broken selector, persist the result, and record usage."""
        started_at = time.monotonic()
        try:
            auth = authenticate_request(request, required_permission="open_notion:write")
            enforce_rate_limit(auth.tenant_id, FEATURE_KEY)
            check_circuit_breaker(auth.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

        payload = _extract_payload(request)
        idem_key = _extract_idempotency_key(request)

        try:
            cached = check_idempotency(auth.tenant_id, FEATURE_KEY, idem_key, payload)
        except AuthGuardError as exc:
            return error_response(exc)
        if cached is not None:
            return no_store_response(cached[1], status=cached[0])

        validated = _validate_resolution_input(payload)
        if isinstance(validated, Response):
            return validated
        original_selector, candidate_nodes, threshold = validated

        result = resolve_broken_selector(
            original_selector,
            candidate_nodes,
            auto_rebind_threshold=threshold,
        )
        checksum = sha256_hex(_canonical_json(result))
        latency_ms = max(0, int((time.monotonic() - started_at) * 1000))

        repo = self._get_repo()
        rec = repo.create_record(
            tenant_id=auth.tenant_id,
            idempotency_key=idem_key or "",
            status="active",
            payload_json=result,
            audit_checksum=checksum,
            latency_ms=latency_ms,
        )

        append_usage_ledger(
            tenant_id=auth.tenant_id,
            feature_id=FEATURE_ID,
            actor_id=auth.actor_id,
            resource_id=str(rec["id"]),
            units_consumed=1,
            cost_usd_micros=100,
        )

        evt = _build_event(
            tenant_id=auth.tenant_id,
            actor_id=auth.actor_id,
            resource_id=str(rec["id"]),
            action="created",
            result=result,
            checksum=checksum,
        )
        body: dict[str, Any] = {
            "item": {**rec, "result_json": result, "checksum_sha256": checksum},
            "event": evt,
        }

        if idem_key is not None:
            save_idempotency(auth.tenant_id, FEATURE_KEY, idem_key, payload, 201, body)

        return no_store_response(body, status=201)

    def put(self, request: Request, record_id: str | None = None) -> Response:
        """Update an existing selector resolution record with optimistic locking."""
        started_at = time.monotonic()
        try:
            auth = authenticate_request(request, required_permission="open_notion:write")
            enforce_rate_limit(auth.tenant_id, FEATURE_KEY)
            check_circuit_breaker(auth.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

        payload = _extract_payload(request)
        target_id = (record_id or str(payload.get("id", ""))).strip()
        if not target_id:
            return no_store_response(
                {"error": "invalid_request", "detail": "record id is required"},
                status=400,
            )

        raw_version = payload.get("expected_version", payload.get("version"))
        if raw_version is None or isinstance(raw_version, bool):
            return no_store_response(
                {"error": "invalid_request", "detail": "expected_version must be an integer"}, status=400
            )
        try:
            expected_version = int(raw_version)
        except (TypeError, ValueError):
            return no_store_response(
                {
                    "error": "invalid_request",
                    "detail": "expected_version must be an integer",
                },
                status=400,
            )

        validated = _validate_resolution_input(payload)
        if isinstance(validated, Response):
            return validated
        original_selector, candidate_nodes, threshold = validated

        result = resolve_broken_selector(
            original_selector,
            candidate_nodes,
            auto_rebind_threshold=threshold,
        )
        checksum = sha256_hex(_canonical_json(result))
        latency_ms = max(0, int((time.monotonic() - started_at) * 1000))

        repo = self._get_repo()
        try:
            updated = repo.update_record(
                tenant_id=auth.tenant_id,
                record_id=target_id,
                expected_version=expected_version,
                status="active",
                payload_json=result,
                audit_checksum=checksum,
                latency_ms=latency_ms,
            )
        except VersionConflictError as exc:
            return no_store_response(
                {"error": "version_conflict", "detail": str(exc)},
                status=409,
            )

        if updated is None:
            return no_store_response(
                {"error": "not_found", "detail": f"Record {target_id} not found"},
                status=404,
            )

        evt = _build_event(
            tenant_id=auth.tenant_id,
            actor_id=auth.actor_id,
            resource_id=str(updated["id"]),
            action="updated",
            result=result,
            checksum=checksum,
        )
        return no_store_response(
            {
                "item": {**updated, "result_json": result, "checksum_sha256": checksum},
                "event": evt,
            },
            status=200,
        )

    def patch(self, request: Request, record_id: str | None = None) -> Response:
        """Alias PATCH to PUT for optimistic-concurrency updates."""
        return self.put(request, record_id=record_id)

    def delete(self, request: Request, record_id: str | None = None) -> Response:
        """Soft-delete a selector resolution record without refunding usage ledger."""
        try:
            auth = authenticate_request(request, required_permission="open_notion:write")
            enforce_rate_limit(auth.tenant_id, FEATURE_KEY)
            check_circuit_breaker(auth.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

        payload = _extract_payload(request)
        target_id = (record_id or str(payload.get("id", "")) or str(request.query_params.get("id", ""))).strip()
        if not target_id:
            return no_store_response(
                {"error": "invalid_request", "detail": "record id is required"},
                status=400,
            )

        repo = self._get_repo()
        deleted = repo.soft_delete(auth.tenant_id, target_id)
        if not deleted:
            return no_store_response(
                {"error": "not_found", "detail": f"Record {target_id} not found"},
                status=404,
            )

        return no_store_response(
            {"deleted": True, "id": target_id, "ledger_refunded": False},
            status=200,
        )
