"""Dispatch a bounded batch of persisted, redacted F07 events to Kafka."""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from typing import Any

from django.db import transaction

from confluent_kafka import KafkaException, Producer

from posthog.open_notion_core.auth_guard import sha256_hex
from posthog.open_notion_core.feature_models.f07_models import OpenNotionF07PiiScrubState
from posthog.open_notion_core.features.f07_delivery import transition_delivery

Publisher = Callable[[str, str, bytes], bool]


def kafka_publisher(producer: Producer) -> Publisher:
    def publish(topic: str, key: str, message: bytes) -> bool:
        acknowledgments: list[bool] = []

        def callback(error: Any, _: Any) -> None:
            acknowledgments.append(error is None)

        producer.produce(topic, key=key.encode(), value=message, on_delivery=callback)
        producer.flush(5)
        return acknowledgments == [True]

    return publish


def _store(row: OpenNotionF07PiiScrubState, payload: dict[str, Any]) -> None:
    row.payload_json = payload
    row.version += 1
    row.audit_checksum = sha256_hex(json.dumps([row.tenant_id, row.version, payload], sort_keys=True))
    row.save(update_fields=["payload_json", "version", "audit_checksum", "updated_at"])


def dispatch_due(tenant: str, routes: dict[str, str], publish: Publisher, *, limit: int = 20) -> int:
    """Lock each claim independently. Consumers can deduplicate an uncertain send by the event ID."""
    if not 1 <= limit <= 100:
        raise ValueError("Invalid dispatch limit.")
    now = int(time.time() * 1000)
    candidates = OpenNotionF07PiiScrubState.objects.filter(
        tenant_id=tenant,
        is_deleted=False,
        payload_json__delivery__state__in=["pending", "retry"],
        payload_json__delivery__due_ms__lte=now,
    )
    ids = list(candidates.order_by("created_at", "id").values_list("id", flat=True)[:limit])
    processed = 0
    for record_id in ids:
        with transaction.atomic():
            row = candidates.select_for_update(skip_locked=True).filter(pk=record_id).first()
            if row is None:
                continue
            payload = row.payload_json
            delivery = payload["delivery"]
            event = payload["cloudevent"]
            topic = routes.get(payload["downstream_target"])
            data = json.dumps(event, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
            # Only the signed, scrubbed event is eligible for dispatch, even on retries.
            if delivery["event_id"] != event["id"] or event["data"]["records"] != payload["scrubbed_records"]:
                raise ValueError("Delivery identity mismatch.")
            try:
                sent = bool(topic) and publish(str(topic), event["id"], data)
            except (OSError, BufferError, RuntimeError, KafkaException):
                sent = False
            updated = transition_delivery(
                payload, event_id=event["id"], attempt=delivery["attempt"], action="ack" if sent else "fail", now_ms=now
            )
            _store(row, updated)
            processed += 1
    return processed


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
    _store(row, payload)
    return True
