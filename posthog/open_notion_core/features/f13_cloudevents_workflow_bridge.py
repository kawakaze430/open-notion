"""PostgreSQL transactional outbox and signed R03 delivery."""

from __future__ import annotations

import os
import hmac
import time
import uuid
from urllib.parse import urlsplit

from django.db import transaction

import requests

from posthog.open_notion_core.auth_guard import AuthenticatedPrincipal, AuthGuardError, _lock_scope
from posthog.open_notion_core.batch1_repository import Batch1Repository
from posthog.open_notion_core.feature_api import FeatureView, Result, Row
from posthog.open_notion_core.feature_models.f13_models import OpenNotionF13CloudEventsOutboxState
from posthog.open_notion_core.features.f13_delivery import (
    canonical,
    checksum,
    enqueue_cloudevent_workflow,
    outcome,
    replay,
)


def _secret() -> bytes:
    secret = os.environ.get("OPEN_NOTION_R03_SIGNING_KEY", "").encode()
    if len(secret) < 32:
        raise AuthGuardError(503, "r03_unconfigured", "Outbox signing is unavailable.")
    return secret


def _send(payload: Row) -> bool:
    target = os.environ.get("OPEN_NOTION_R03_URL", "")
    url = urlsplit(target)
    if url.scheme != "https" or not url.hostname or url.username or url.query or url.fragment:
        return False
    event = payload["outbound_cloudevent"]
    body = canonical(event)
    signature = hmac.digest(_secret(), body, "sha256").hex()
    if not hmac.compare_digest(payload["delivery_hmac_sha256"], signature):
        return False
    headers = {
        "Content-Type": "application/cloudevents+json",
        "Idempotency-Key": event["id"],
        "X-Open-Notion-Signature": f"sha256={signature}",
    }
    try:
        response = requests.post(target, data=body, headers=headers, timeout=(1, 3), allow_redirects=False)
        if not 200 <= response.status_code < 300:
            return False
        result = response.json()
        return isinstance(result, dict) and result.get("id") == event["id"] and result.get("accepted") is True
    except (ValueError, requests.RequestException):
        return False


LEASE_SECONDS = 30


def _save_delivery(row: OpenNotionF13CloudEventsOutboxState, payload: Row) -> None:
    row.payload_json = payload
    row.audit_checksum = checksum(payload)
    row.version += 1
    row.save(update_fields=["payload_json", "version", "audit_checksum", "updated_at"])


@transaction.atomic
def _claim(tenant: str) -> OpenNotionF13CloudEventsOutboxState | None:
    # A soft delete hides the audit view but does not cancel committed deliveries.
    now = int(time.time())
    row = (
        OpenNotionF13CloudEventsOutboxState.objects.select_for_update(skip_locked=True)
        .filter(tenant_id=tenant, payload_json__outbox_state="enqueued", payload_json__next_attempt__lte=now)
        .order_by("created_at", "id")
        .first()
    )
    if row is not None:
        _save_delivery(row, {**row.payload_json, "lease": uuid.uuid4().hex, "next_attempt": now + LEASE_SECONDS})
    return row


@transaction.atomic
def _finish(claim: OpenNotionF13CloudEventsOutboxState, accepted: bool) -> bool:
    row = OpenNotionF13CloudEventsOutboxState.objects.select_for_update().get(tenant_id=claim.tenant_id, pk=claim.pk)
    if row.payload_json.get("lease") != claim.payload_json["lease"]:
        return False
    del row.payload_json["lease"]
    _save_delivery(row, outcome(row.payload_json, accepted, int(time.time())))
    return accepted


def dispatch_pending(tenant: str, limit: int = 20) -> int:
    """Send outside the row lock. An expired lease allows another worker to recover the same event."""
    if not 1 <= limit <= 100:
        raise ValueError("Invalid dispatch limit.")
    delivered = 0
    for _ in range(limit):
        claim = _claim(tenant)
        if claim is None:
            break
        accepted = _send(claim.payload_json)
        delivered += int(_finish(claim, accepted))
    return delivered


class R03CloudEventsDurableWorkflowBridgeView(FeatureView):
    feature = "R07-F13"
    repo = Batch1Repository(OpenNotionF13CloudEventsOutboxState)
    fields = frozenset({"workflow_id", "event_type", "event_source", "event_data", "max_retries", "event_id"})
    service = "r07-f13-workflow"

    def edit(self, row: Row, data: Row) -> tuple[str, Row]:
        if data.get("action") != "replay":
            return super().edit(row, data)
        if set(data) != {"action", "expected_version"}:
            raise ValueError("Unexpected replay fields.")
        if row["payload_json"]["outbox_state"] != "dead_letter":
            raise AuthGuardError(409, "invalid_replay", "Replay requires a dead letter.")
        return "reviewed", replay(row["payload_json"])

    def compute(self, who: AuthenticatedPrincipal, key: str, data: Row, degraded: bool) -> Result:
        result = enqueue_cloudevent_workflow(who.tenant_id, who.actor_id, key, data, degraded, _secret())
        event_id = result.payload["period"]
        _lock_scope(self.feature, who.tenant_id, event_id)
        if OpenNotionF13CloudEventsOutboxState.objects.filter(tenant_id=who.tenant_id, domain_ref=event_id).exists():
            raise AuthGuardError(409, "duplicate_event", "This event was already enqueued.")
        return result
