import hmac
from typing import Any

import unittest

from posthog.open_notion_core.features.f13_delivery import canonical, enqueue_cloudevent_workflow, outcome, replay

DATA: dict[str, Any] = {
    "event_source": "project",
    "event_type": "project.created",
    "event_id": "evt_1",
    "workflow_id": "launch",
    "event_data": {"id": 1},
}


class TestEnvelope(unittest.TestCase):
    def test_signed_event_identity_does_not_change_on_retry(self) -> None:
        key = b"k" * 32
        first = enqueue_cloudevent_workflow("17", "alice", "a", DATA, False, key).payload
        second = enqueue_cloudevent_workflow("17", "bob", "b", DATA, True, key).payload
        other = enqueue_cloudevent_workflow("18", "alice", "a", DATA, False, key).payload
        body = canonical(first["outbound_cloudevent"])
        self.assertEqual(first["delivery_hmac_sha256"], hmac.digest(key, body, "sha256").hex())
        self.assertEqual(first["period"], second["period"])
        self.assertNotEqual(first["period"], other["period"])
        retry = outcome(first, False, 100)
        self.assertEqual(retry["next_attempt"], 102)
        for _ in range(3):
            retry = outcome(retry, False, retry["next_attempt"])
        self.assertEqual(retry["outbox_state"], "dead_letter")
        reset = replay(retry)
        self.assertEqual(reset["attempts"], 0)
        delivered = outcome(reset, True, 150)
        self.assertEqual(delivered["outbox_state"], "delivered")
        self.assertEqual(canonical(delivered["outbound_cloudevent"]), body)
        with self.assertRaises(ValueError):
            replay(delivered)

    def test_reject_invalid_deliveries(self) -> None:
        invalid: list[dict[str, Any]] = [
            {"max_retries": True},
            {"event_source": ""},
            {"event_data": []},
            {"event_id": None},
        ]
        for fields in invalid:
            with self.assertRaises(ValueError):
                enqueue_cloudevent_workflow("17", "alice", "a", {**DATA, **fields}, False, b"k" * 32)
