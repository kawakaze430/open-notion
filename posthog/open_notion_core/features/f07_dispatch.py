"""Dispatch a bounded batch of persisted, redacted F07 events to Kafka."""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from typing import Any

from django.db import transaction
from django.utils import timezone

from confluent_kafka import KafkaException, Producer

from posthog.open_notion_core.auth_guard import sha256_hex
from posthog.open_notion_core.feature_models.f07_models import OpenNotionF07PiiScrubState
from posthog.open_notion_core.features.f07_delivery import transition_delivery

Publisher = Callable[[str, str, bytes], bool]


Event = tuple[str, str, bytes]
PUBLISH_ERRORS = (OSError, BufferError, RuntimeError, KafkaException)


class _KafkaPublisher:
    def __init__(self, producer: Producer) -> None:
        self.producer = producer

    def __call__(self, topic: str, key: str, message: bytes) -> bool:
        return key in self.send_batch([(topic, key, message)])

    def send_batch(self, events: list[Event]) -> set[str]:
        acknowledged: set[str] = set()
        for topic, key, message in events:

            def callback(error: Any, _: Any, event_id: str = key) -> None:
                if error is None:
                    acknowledged.add(event_id)

            try:
                self.producer.produce(topic, key=key.encode(), value=message, on_delivery=callback)
            except PUBLISH_ERRORS:
                continue
        try:
            self.producer.flush(1.0)
        except PUBLISH_ERRORS:
            # Each callback is authoritative. Unconfirmed events retain their IDs for retry.
            return acknowledged.copy()
        return acknowledged.copy()


def kafka_publisher(producer: Producer) -> Publisher:
    return _KafkaPublisher(producer)


def _send(publish: Publisher, events: list[Event]) -> set[str]:
    if isinstance(publish, _KafkaPublisher):
        return publish.send_batch(events)
    sent = set()
    for topic, key, data in events:
        try:
            if publish(topic, key, data):
                sent.add(key)
        except PUBLISH_ERRORS:
            continue
    return sent


def _update(row: OpenNotionF07PiiScrubState, payload: dict[str, Any]) -> None:
    row.payload_json = payload
    row.version += 1
    row.audit_checksum = sha256_hex(json.dumps([row.tenant_id, row.version, payload], sort_keys=True))
    row.updated_at = timezone.now()


@transaction.atomic
def dispatch_due(tenant: str, routes: dict[str, str], publish: Publisher, *, limit: int = 20) -> int:
    """Claim a bounded batch, validate all envelopes, then persist individual acknowledgements."""
    if not 1 <= limit <= 100:
        raise ValueError("Invalid dispatch limit.")
    now = int(time.time() * 1000)
    rows = list(
        OpenNotionF07PiiScrubState.objects.select_for_update(skip_locked=True)
        .filter(
            tenant_id=tenant,
            is_deleted=False,
            payload_json__delivery__state__in=["pending", "retry"],
            payload_json__delivery__due_ms__lte=now,
        )
        .order_by("created_at", "id")[:limit]
    )
    if not rows:
        return 0
    events: list[Event] = []
    for row in rows:
        payload = row.payload_json
        event = payload["cloudevent"]
        if payload["delivery"]["event_id"] != event["id"] or event["data"]["records"] != payload["scrubbed_records"]:
            raise ValueError("Delivery identity mismatch.")
        topic = routes.get(payload["downstream_target"])
        if topic:
            events.append(
                (topic, event["id"], json.dumps(event, sort_keys=True, separators=(",", ":"), allow_nan=False).encode())
            )
    sent = _send(publish, events) if events else set()
    completed = int(time.time() * 1000)
    for row in rows:
        delivery = row.payload_json["delivery"]
        updated = transition_delivery(
            row.payload_json,
            event_id=delivery["event_id"],
            attempt=delivery["attempt"],
            action="ack" if delivery["event_id"] in sent else "fail",
            now_ms=completed,
        )
        _update(row, updated)
    OpenNotionF07PiiScrubState.objects.bulk_update(rows, ["payload_json", "version", "audit_checksum", "updated_at"])
    return len(rows)


@transaction.atomic
def replay_dead_letter(tenant: str, record_id: str, *, event_id: str, expected_version: int) -> bool:
    row = (
        OpenNotionF07PiiScrubState.objects.select_for_update()
        .filter(tenant_id=tenant, pk=record_id, is_deleted=False, version=expected_version)
        .first()
    )
    if row is None or row.payload_json["delivery"]["state"] != "dead_letter":
        return False
    payload = transition_delivery(
        row.payload_json,
        event_id=event_id,
        attempt=row.payload_json["delivery"]["attempt"],
        action="replay",
        now_ms=int(time.time() * 1000),
    )
    if row.payload_json is payload:
        return False
    _update(row, payload)
    row.save(update_fields=["payload_json", "version", "audit_checksum", "updated_at"])
    return True
