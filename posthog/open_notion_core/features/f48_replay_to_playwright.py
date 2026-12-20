"""R07-F48: Replay-to-Playwright Test Synthesizer."""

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
from posthog.open_notion_core.feature_models.f48_models import OpenNotionF48PlaywrightSynthesis

FEATURE_ID = "R07-F48"
FEATURE_KEY = "f48_replay_to_playwright"
EVENT_TYPE = "com.strataiq.r07.replay_to_playwright_test_synthesizer.v1"

_REDACTION_TOKEN = "[REDACTED_SECRET]"

_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    # Bearer tokens (case-insensitive prefix)
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9\-._~+/]+=*"),
    # JWTs (header.payload.signature starting with eyJ)
    re.compile(r"\beyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*\b"),
    # API keys (sk-...)
    re.compile(r"\bsk-[A-Za-z0-9_\-]{8,}\b"),
    # Email addresses
    re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
    # Password assignments (password=..., password: ..., "password": "...")
    re.compile(r"""(?i)(password["']?\s*[:=]\s*["']?)([^\s"',;}{]+)"""),
)


def scrub_replay_secrets(value: str) -> tuple[str, int]:
    """Scrub Bearer tokens, JWTs, API keys, emails, and passwords from a string.

    Returns ``(cleaned_value, scrubbed_count)``.
    """
    if not value:
        return value, 0

    cleaned = value
    total_count = 0

    for idx, pattern in enumerate(_SECRET_PATTERNS):
        if idx == 4:
            # Preserve the key prefix for password assignments while redacting the value
            cleaned, count = pattern.subn(rf"\1{_REDACTION_TOKEN}", cleaned)
        else:
            cleaned, count = pattern.subn(_REDACTION_TOKEN, cleaned)
        total_count += count

    return cleaned, total_count


def _escape_ts_string(value: str) -> str:
    """Escape a string for safe inclusion inside a single-quoted TypeScript literal."""
    return value.replace("\\", "\\\\").replace("'", "\\'").replace("\r", "\\r").replace("\n", "\\n")


def _build_locator(event: dict[str, Any]) -> tuple[str, bool, int]:
    """Return ``(playwright_locator_expr, is_aria_or_testid, secrets_scrubbed)``."""
    scrubbed_total = 0

    role = event.get("role")
    name = event.get("name") or event.get("accessible_name")
    label = event.get("label")
    test_id = event.get("test_id") or event.get("testid") or event.get("data_testid")
    selector = event.get("selector") or event.get("target") or ""

    if isinstance(role, str) and role.strip():
        clean_role, c_role = scrub_replay_secrets(role.strip())
        scrubbed_total += c_role
        if isinstance(name, str) and name.strip():
            clean_name, c_name = scrub_replay_secrets(name.strip())
            scrubbed_total += c_name
            expr = f"page.getByRole('{_escape_ts_string(clean_role)}', {{ name: '{_escape_ts_string(clean_name)}' }})"
        else:
            expr = f"page.getByRole('{_escape_ts_string(clean_role)}')"
        return expr, True, scrubbed_total

    if isinstance(label, str) and label.strip():
        clean_label, c_label = scrub_replay_secrets(label.strip())
        scrubbed_total += c_label
        return f"page.getByLabel('{_escape_ts_string(clean_label)}')", True, scrubbed_total

    if isinstance(test_id, str) and test_id.strip():
        clean_tid, c_tid = scrub_replay_secrets(test_id.strip())
        scrubbed_total += c_tid
        return f"page.getByTestId('{_escape_ts_string(clean_tid)}')", True, scrubbed_total

    clean_selector, c_sel = scrub_replay_secrets(str(selector).strip() or "body")
    scrubbed_total += c_sel
    return f"page.locator('{_escape_ts_string(clean_selector)}')", False, scrubbed_total


def synthesize_playwright_test(
    session_id: str,
    rrweb_events: list[dict[str, Any]],
    *,
    base_url: str = "https://app.example.com",
) -> dict[str, Any]:
    """Synthesize an ARIA-first Playwright TypeScript test from rrweb action events."""
    clean_session_id, session_scrubbed = scrub_replay_secrets(session_id.strip() or "unknown")
    clean_base_url, base_url_scrubbed = scrub_replay_secrets(base_url.strip().rstrip("/") or "https://app.example.com")
    secrets_scrubbed_count = session_scrubbed + base_url_scrubbed

    lines: list[str] = [
        "import { test, expect } from '@playwright/test';",
        "",
        f"test('replay session {_escape_ts_string(clean_session_id)}', async ({{ page }}) => {{",
    ]

    locator_steps = 0
    aria_locator_steps = 0
    step_count = 0

    for event in rrweb_events:
        if not isinstance(event, dict):
            continue

        action = str(event.get("action") or event.get("type") or "").strip().lower()
        if action not in {"navigate", "click", "fill", "assert_visible"}:
            continue

        step_count += 1

        if action == "navigate":
            raw_url = str(event.get("url") or event.get("value") or "/")
            clean_url, c_url = scrub_replay_secrets(raw_url.strip())
            secrets_scrubbed_count += c_url
            if clean_url.startswith(("http://", "https://")):
                target_url = clean_url
            else:
                path = clean_url if clean_url.startswith("/") else f"/{clean_url}"
                target_url = f"{clean_base_url}{path}"
            lines.append(f"  await page.goto('{_escape_ts_string(target_url)}');")
            continue

        locator_expr, is_aria, c_loc = _build_locator(event)
        secrets_scrubbed_count += c_loc
        locator_steps += 1
        if is_aria:
            aria_locator_steps += 1

        if action == "click":
            lines.append(f"  await {locator_expr}.click();")
        elif action == "fill":
            raw_value = str(event.get("value") or "")
            clean_value, c_val = scrub_replay_secrets(raw_value)
            secrets_scrubbed_count += c_val
            if event.get("is_secret") is True and clean_value != _REDACTION_TOKEN:
                clean_value = _REDACTION_TOKEN
                secrets_scrubbed_count += 1
            lines.append(f"  await {locator_expr}.fill('{_escape_ts_string(clean_value)}');")
        elif action == "assert_visible":
            lines.append(f"  await expect({locator_expr}).toBeVisible();")

    lines.append("});")
    playwright_ts_code = "\n".join(lines) + "\n"

    aria_locator_ratio = round(aria_locator_steps / locator_steps, 4) if locator_steps > 0 else 1.0
    # Runnability heuristic: high (>0.80) when ARIA-first locators are used
    base_score = 0.65 + (0.30 * aria_locator_ratio)
    if step_count == 0:
        estimated_runnable_score = 0.5
    else:
        estimated_runnable_score = round(min(1.0, max(0.0, base_score)), 4)

    test_sha256 = sha256_hex(playwright_ts_code)

    return {
        "session_id": clean_session_id,
        "base_url": clean_base_url,
        "playwright_ts_code": playwright_ts_code,
        "aria_locator_ratio": aria_locator_ratio,
        "estimated_runnable_score": estimated_runnable_score,
        "secrets_scrubbed_count": secrets_scrubbed_count,
        "test_sha256": test_sha256,
        "step_count": step_count,
    }


def _build_event(
    *,
    tenant_id: str,
    actor_id: str,
    record_id: str,
    checksum: str,
    action: str,
) -> dict[str, Any]:
    return {
        "specversion": "1.0",
        "id": str(uuid.uuid4()),
        "type": EVENT_TYPE,
        "source": f"/open-notion/{FEATURE_KEY}",
        "time": datetime.now(UTC).isoformat(),
        "tenant_id": tenant_id,
        "actor_id": actor_id,
        "data": {
            "feature_id": FEATURE_ID,
            "action": action,
            "resource_id": record_id,
            "checksum_sha256": checksum,
        },
    }


def _extract_payload(request: Request) -> dict[str, Any]:
    if isinstance(request.data, dict):
        return dict(request.data)
    return {}


def _extract_idempotency_key(request: Request) -> str:
    return (request.headers.get("Idempotency-Key") or request.headers.get("X-Idempotency-Key") or "").strip()


def _canonical_checksum(result: dict[str, Any]) -> str:
    canonical = json.dumps(result, sort_keys=True, separators=(",", ":"))
    return sha256_hex(canonical)


class ReplayToPlaywrightView(APIView):
    """4-layer production endpoint for R07-F48 Replay-to-Playwright Test Synthesizer."""

    authentication_classes: list[Any] = []
    permission_classes: list[Any] = []

    def _repo(self) -> Batch1Repository:
        return Batch1Repository(OpenNotionF48PlaywrightSynthesis)

    def get(self, request: Request) -> Response | HttpResponse:
        try:
            auth = authenticate_request(request, required_permission="open_notion:read")
            enforce_rate_limit(auth.tenant_id, FEATURE_KEY)
            check_circuit_breaker(auth.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

        repo = self._repo()
        items, next_cursor = repo.list_for_tenant_cursor(auth.tenant_id)
        if request.query_params.get("stream") == "true" or "text/event-stream" in request.headers.get("Accept", ""):
            return sse_event_response(
                FEATURE_KEY, {"feature_id": FEATURE_ID, "items": items, "next_cursor": next_cursor}
            )
        return no_store_response({"items": items, "next_cursor": next_cursor}, status=200)

    def post(self, request: Request) -> Response:
        start = time.monotonic()
        payload = _extract_payload(request)
        idem_key = _extract_idempotency_key(request)

        try:
            auth = authenticate_request(request, required_permission="open_notion:write")
            enforce_rate_limit(auth.tenant_id, FEATURE_KEY)
            check_circuit_breaker(auth.tenant_id, FEATURE_KEY)
            cached = check_idempotency(auth.tenant_id, FEATURE_KEY, idem_key, payload)
        except AuthGuardError as exc:
            return error_response(exc)

        if cached is not None:
            return no_store_response(cached[1], status=cached[0])

        session_id = str(payload.get("session_id") or "").strip()
        rrweb_events = payload.get("rrweb_events")
        base_url = str(payload.get("base_url") or "https://app.example.com")

        if not session_id or not isinstance(rrweb_events, list):
            return no_store_response(
                {"error": "session_id (str) and rrweb_events (list) are required"},
                status=400,
            )

        result = synthesize_playwright_test(
            session_id=session_id,
            rrweb_events=rrweb_events,
            base_url=base_url,
        )
        checksum = _canonical_checksum(result)
        latency_ms = max(0, int((time.monotonic() - start) * 1000))

        repo = self._repo()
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
            record_id=str(rec["id"]),
            checksum=checksum,
            action="synthesized",
        )
        body: dict[str, Any] = {
            "item": {**rec, "result_json": result, "checksum_sha256": checksum},
            "event": evt,
        }
        save_idempotency(auth.tenant_id, FEATURE_KEY, idem_key, payload, 201, body)
        return no_store_response(body, status=201)

    def patch(self, request: Request, record_id: str | None = None) -> Response:
        start = time.monotonic()
        payload = _extract_payload(request)

        try:
            auth = authenticate_request(request, required_permission="open_notion:write")
            enforce_rate_limit(auth.tenant_id, FEATURE_KEY)
            check_circuit_breaker(auth.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

        target_id = (record_id or str(payload.get("id") or "")).strip()
        if not target_id:
            return no_store_response({"error": "record id is required"}, status=400)

        try:
            expected_version = int(payload.get("expected_version", 1))
        except (TypeError, ValueError):
            return no_store_response({"error": "expected_version must be an integer"}, status=400)

        session_id = str(payload.get("session_id") or "").strip()
        rrweb_events = payload.get("rrweb_events")
        base_url = str(payload.get("base_url") or "https://app.example.com")

        if not session_id or not isinstance(rrweb_events, list):
            return no_store_response(
                {"error": "session_id (str) and rrweb_events (list) are required"},
                status=400,
            )

        result = synthesize_playwright_test(
            session_id=session_id,
            rrweb_events=rrweb_events,
            base_url=base_url,
        )
        checksum = _canonical_checksum(result)
        latency_ms = max(0, int((time.monotonic() - start) * 1000))

        repo = self._repo()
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
        except VersionConflictError:
            return no_store_response({"error": "version conflict", "id": target_id}, status=409)

        if updated is None:
            return no_store_response({"error": "not found", "id": target_id}, status=404)

        evt = _build_event(
            tenant_id=auth.tenant_id,
            actor_id=auth.actor_id,
            record_id=str(updated["id"]),
            checksum=checksum,
            action="updated",
        )
        return no_store_response(
            {
                "item": {**updated, "result_json": result, "checksum_sha256": checksum},
                "event": evt,
            },
            status=200,
        )

    def delete(self, request: Request, record_id: str | None = None) -> Response:
        try:
            auth = authenticate_request(request, required_permission="open_notion:write")
            enforce_rate_limit(auth.tenant_id, FEATURE_KEY)
            check_circuit_breaker(auth.tenant_id, FEATURE_KEY)
        except AuthGuardError as exc:
            return error_response(exc)

        target_id = (record_id or str(request.query_params.get("id") or "")).strip()
        if not target_id:
            return no_store_response({"error": "record id is required"}, status=400)

        repo = self._repo()
        deleted = repo.soft_delete(auth.tenant_id, target_id)
        if not deleted:
            return no_store_response({"error": "not found", "id": target_id}, status=404)

        return no_store_response(
            {"deleted": True, "id": target_id, "ledger_refunded": False},
            status=200,
        )
