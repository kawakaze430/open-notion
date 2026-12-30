from typing import Any

import unittest

from posthog.open_notion_core.feature_results import Result
from posthog.open_notion_core.features.f03_reconcile import reconcile_finops_deltas

DELTA = {"provider": "p", "event_id": "evt", "tokens": 3, "node_id": "a", "lamport_clock": 4}


def apply(*deltas: dict[str, Any], previous: dict[str, Any] | None = None) -> Result:
    return reconcile_finops_deltas(
        tenant_id="a", period="2026-03", deltas=list(deltas), revenue_usd_micros=100, rates={"p": 7}, previous=previous
    )


class TestReconciliation(unittest.TestCase):
    def test_provider_retry_and_reconnect(self) -> None:
        first = apply(DELTA, DELTA)
        self.assertEqual(first.units, 3)
        self.assertEqual(first.cost, 21)
        self.assertEqual(first.payload["gross_margin_bps"], 7900)
        replay = apply({**DELTA, "node_id": "b"}, previous=first.payload)
        self.assertEqual(replay, Result(payload=first.payload, checksum=first.checksum, units=0, cost=0))
        with self.assertRaises(ValueError):
            apply({**DELTA, "event_id": "late", "lamport_clock": 1}, previous=first.payload)

    def test_distinct_concurrent_writers_converge(self) -> None:
        other = {**DELTA, "node_id": "b", "event_id": "two"}
        combined = apply(DELTA, other)
        state = combined.payload
        self.assertEqual(apply(other, DELTA).checksum, combined.checksum)
        self.assertEqual(apply(other, previous=apply(DELTA).payload).payload, state)
        self.assertEqual(state["vector_clock"], {"a": 4, "b": 4})
        self.assertEqual(state["total_cost_usd_micros"], 42)

    def test_rejects_double_spend_unpriced_events_and_invalid_values(self) -> None:
        with self.assertRaises(ValueError):
            apply(DELTA, {**DELTA, "tokens": 42})
        for invalid in ({"provider": "z"}, {"cost_usd_micros": 1}, {"tokens": False}, {"tokens": 2**62}):
            with self.assertRaises(ValueError, msg=repr(invalid)):
                apply({**DELTA, **invalid})
