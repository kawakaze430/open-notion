import hashlib
from collections.abc import Iterator
from concurrent.futures import CancelledError
from typing import Any

import unittest

from posthog.open_notion_core.features.f02_pipeline import evaluate_streaming_chunks, stream_chunks


class TestEvaluation(unittest.TestCase):
    def test_fivefold_burst_and_cancellation(self) -> None:
        consumed: list[int] = []
        stopped = False

        def burst() -> Iterator[dict[str, Any]]:
            for i in range(80):
                consumed.append(i)
                yield {"sequence": i, "text": str(i)}

        output = stream_chunks(burst(), 4, cancelled=lambda: stopped)
        self.assertEqual(next(output)["chunk_id"], "chunk-0")
        self.assertEqual(len(consumed), 4)
        stopped = True
        with self.assertRaises(CancelledError):
            next(output)
        self.assertEqual(len(consumed), 4)
        payload, _ = evaluate_streaming_chunks(
            tenant_id="t", evaluator_name="risk", chunks=list(burst()), max_concurrency=1
        )
        self.assertEqual(payload["accepted_chunks"], 80)
        self.assertEqual(payload["dropped_chunks"], 0)

    def test_rejects_reorder_duplicate_and_corruption(self) -> None:
        for last in ({"sequence": 2}, {"chunk_id": "chunk-0"}, {"stream_checksum": "bad"}):
            with self.subTest(last=last), self.assertRaises(ValueError):
                list(stream_chunks([{"text": "a"}, {"text": "b", **last}], 2))

    def test_content_digest_independent_of_boundaries(self) -> None:
        expected = hashlib.sha256("café!".encode()).hexdigest()
        for parts in [["caf", "é!"], ["café!"]]:
            result = list(stream_chunks([{"text": t} for t in parts], 2))
            self.assertEqual(result[-1]["stream_checksum"], expected)
        score = next(stream_chunks([{"text": "Hate, rain", "reference": "rain"}], 1))
        self.assertEqual(score["toxicity"], 1)
        self.assertEqual(score["faithfulness"], 0.5)

    def test_bidirectional_stream_rejects_cross_tenant_idor(self) -> None:
        rows = [{"text": "one", "tenant_id": "a"}, {"text": "two", "tenant_id": "b"}]
        progress = stream_chunks(rows, 1, tenant_id="a")
        self.assertEqual(next(progress)["chunk_id"], "chunk-0")
        with self.assertRaises(PermissionError):
            next(progress)
