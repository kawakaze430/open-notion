import json
import base64
import secrets
from typing import Any

import unittest

from posthog.open_notion_core.features.f07_delivery import scrub_ingress_payload, transition_delivery


class TestRedaction(unittest.TestCase):
    def setUp(self) -> None:
        self.secret = secrets.token_bytes(32)

    def create(self, actor: str = "a") -> dict[str, Any]:
        record = {
            "items": [{"api_key": "secret-value"}, "alice%2540example.org", "foo&#64;example.org"],
            "encoded": base64.b64encode(b"alice@example.org").decode(),
            "payment": 4111111111111111,
            "headers": {"Authorization": "Bearer sensitive", "cookie": "sensitive"},
        }
        payload, _, _ = scrub_ingress_payload(
            tenant_id="t",
            actor_id=actor,
            signing_secret=self.secret,
            idempotency_key="x",
            source_stream="in",
            records=[record],
        )
        return payload

    def test_nested_encoded_secrets_never_reach_envelope(self) -> None:
        payload = self.create()
        for private in ["secret-value", "sensitive", "example", "4111111111111111", "YWxpY2U"]:
            self.assertNotIn(private, json.dumps(payload))
        self.assertEqual(self.create(), payload)
        self.assertNotEqual(self.create("other")["delivery"]["event_id"], payload["delivery"]["event_id"])

    def test_nested_encoded_field_names_and_compressed_ipv6(self) -> None:
        fields = {
            "p%2561ssword": "fixture-one",
            "api&#95;k&#101;y": "fixture-two",
            "ｔｏｋｅｎ": "fixture-three",
            "%25252561pi_key": "fixture-four",
            "phone": 2025550123,
            "ip": "2001:db8::beef",
            "address": "case%EF%BC%A0example.org",
        }
        for mode in ("redact", "pseudonymize"):
            payload, _, _ = scrub_ingress_payload(
                tenant_id="t",
                actor_id="a",
                signing_secret=self.secret,
                idempotency_key="privacy",
                source_stream="in",
                records=[{"nested": [fields], "time": "12:34:56", "comment": "safe text"}],
                mode=mode,
            )
            persisted = json.dumps(payload)
            for private in fields.values():
                self.assertNotIn(str(private), persisted)
            self.assertIn("12:34:56", persisted)
            self.assertIn("safe text", persisted)

    def test_replay_preserves_delivery_identity_and_ignores_duplicate_callbacks(self) -> None:
        payload = self.create()
        event_id = payload["cloudevent"]["id"]
        for attempt in range(6):
            now = payload["delivery"]["due_ms"]
            payload = transition_delivery(payload, action="fail", event_id=event_id, attempt=attempt, now_ms=now)
            self.assertIs(
                transition_delivery(payload, action="fail", event_id=event_id, attempt=attempt, now_ms=now), payload
            )
        self.assertEqual(payload["delivery"]["state"], "dead_letter")
        replay = transition_delivery(payload, action="replay", event_id=event_id, attempt=6, now_ms=now)
        self.assertEqual(replay["cloudevent"], payload["cloudevent"])
        self.assertEqual(replay["delivery"]["state"], "pending")
        ack = transition_delivery(replay, action="ack", event_id=event_id, attempt=7, now_ms=now)
        self.assertEqual(ack["delivery"]["state"], "acknowledged")
        self.assertIs(transition_delivery(ack, action="replay", event_id=event_id, attempt=8, now_ms=now), ack)

    def test_pii_scrubbing_all_categories_and_zero_raw_pii_persisted(self) -> None:
        private = [
            "alice.smith@example.org",
            "+1-415-555-0199",
            "123-45-6789",
            "4532-0151-1283-0366",
            "192.168.10.42",
            "2001:0db8:85a3:0000:0000:8a2e:0370:7334",
            "Bearer " + secrets.token_hex(16),
            "sk_live_" + secrets.token_hex(12),
        ]
        for mode in ("redact", "pseudonymize"):
            payload, _, _ = scrub_ingress_payload(
                tenant_id="t",
                actor_id="a",
                signing_secret=self.secret,
                idempotency_key="redaction",
                source_stream="in",
                records=[{"items": private, "reference": "4532-0151-1283-0367"}],
                mode=mode,
            )
            persisted = json.dumps(payload)
            for value in private:
                self.assertNotIn(value, persisted)
            self.assertIn("4532-0151-1283-0367", persisted)
