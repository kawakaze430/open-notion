"""PostgreSQL transactional outbox and signed R03 delivery."""

from __future__ import annotations

import os
import hmac
import time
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


def dispatch_pending(tenant: str, limit: int = 20) -> int:
    """Send at least once with a stable receiver key, including after process death."""
    if not 1 <= limit <= 100:
        raise ValueError("Invalid dispatch limit.")
    delivered = 0
    for _ in range(limit):
        with transaction.atomic():
            # Deleting an audit view cannot discard an already committed delivery obligation.
            row = (
                OpenNotionF13CloudEventsOutboxState.objects.select_for_update(skip_locked=True)
                .filter(
                    tenant_id=tenant,
                    payload_json__outbox_state="enqueued",
                    payload_json__next_attempt__lte=int(time.time()),
                )
                .order_by("created_at", "id")
                .first()
            )
            if row is None:
                break
            accepted = _send(row.payload_json)
            row.payload_json = outcome(row.payload_json, accepted, int(time.time()))
            row.audit_checksum = checksum(row.payload_json)
            row.version += 1
            row.save(update_fields=["payload_json", "version", "audit_checksum", "updated_at"])
            delivered += int(accepted)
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
