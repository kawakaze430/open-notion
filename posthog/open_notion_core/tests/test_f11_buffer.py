from typing import Any

import unittest

from posthog.open_notion_core.features.f11_buffer import otlp_window, sample_telemetry_window


class TestBuffer(unittest.TestCase):
    def test_tail_preserves_100_percent_errors_high_latency_and_cost_anomalies(self) -> None:
        traces = [
            {"trace_id": "normal", "cost_usd_micros": 4},
            {"trace_id": "err", "is_error": True},
            {"trace_id": "slow", "duration_ms": 700},
            {"trace_id": "dear", "cost_usd_micros": 60000},
        ]
        result = sample_telemetry_window(
            tenant_id="17", service_name="llm", traces=traces, baseline_sample_bps=10000, capacity=3
        )
        self.assertEqual([t["trace_id"] for t in result.payload["kept_traces"]], ["err", "slow", "dear"])
        self.assertEqual(result.payload["overflow_count"], 1)
        self.assertEqual(result.units, 4)
        self.assertEqual(result.cost, 60004)
        doc = otlp_window("17", result.payload, 100)
        spans = doc["resourceSpans"][0]["scopeSpans"][0]["spans"]
        self.assertEqual(len(spans), 3)
        self.assertEqual(spans[0]["status"]["code"], 2)
        self.assertEqual(len(spans[0]["traceId"]), 32)
        self.assertEqual(doc, otlp_window("17", result.payload, 100))
        with self.assertRaises(BufferError):
            sample_telemetry_window(tenant_id="17", service_name="llm", traces=traces, capacity=2)

    def test_invalid_and_duplicate_samples_cannot_distort_usage(self) -> None:
        cases: list[list[dict[str, Any]]] = [
            [{"trace_id": "a", "duration_ms": -1}],
            [{"trace_id": "a"}, {"trace_id": "a"}],
        ]
        for rows in cases:
            with self.assertRaises(ValueError):
                sample_telemetry_window(tenant_id="17", service_name="llm", traces=rows)
