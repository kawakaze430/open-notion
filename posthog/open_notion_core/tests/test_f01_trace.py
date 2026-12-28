import os
import base64
import secrets

import unittest
from unittest.mock import patch

from posthog.open_notion_core.features.f01_trace import (
    TraceKeyUnavailable,
    compile_trace_payload,
    event_id,
    resume_progress,
    validate_span_dag,
)


class TestTrace(unittest.TestCase):
    def test_rejects_malformed_graphs(self) -> None:
        for spans in (
            [{"span_id": "x", "parent_span_id": "missing"}],
            [{"span_id": "x", "parent_span_id": "y"}, {"span_id": "y", "parent_span_id": "x"}],
            [{"span_id": "x", "parent_span_id": "x"}],
            [{"span_id": "x"}, {"span_id": "x"}],
            [{"span_id": " x "}],
            [{"span_id": 42}],
            [{"span_id": str(i)} for i in range(257)],
        ):
            with self.subTest(spans=spans), self.assertRaises(ValueError):
                validate_span_dag(spans)

    def test_restart_from_persisted_checkpoint(self) -> None:
        spans = [{"span_id": "b", "parent_span_id": "a", "tokens": 3}, {"span_id": "a", "tokens": 5}]
        payload, checksum, tokens, _ = compile_trace_payload(tenant_id="alpha", trace_name="run", spans=spans)
        self.assertEqual(payload["topological_span_order"], ["a", "b"])
        self.assertEqual(tokens, 8)
        self.assertEqual(payload["cloudevent"]["data"]["audit_checksum"], checksum)
        row = {"id": "trace", "version": 1, "payload_json": payload}
        first, second = list(resume_progress(row))
        last = event_id(row, first)
        self.assertEqual(list(resume_progress(row, last)), [second])
        self.assertEqual(list(resume_progress(row, event_id(row, second))), [])
        for changed in ({"version": 2}, {"id": "another"}):
            with self.assertRaises(ValueError):
                list(resume_progress({**row, **changed}, last))

    def test_sealed_metadata_and_independent_key(self) -> None:
        spans = [{"span_id": "x", "metadata": {"prompt": "sensitive"}}]
        with patch.dict(os.environ, OPEN_NOTION_TRACE_ENCRYPTION_KEY=""), self.assertRaises(TraceKeyUnavailable):
            compile_trace_payload(tenant_id="alpha", trace_name="run", spans=spans, encrypt_metadata=True)
        key = base64.b64encode(secrets.token_bytes(32)).decode()
        with patch.dict(os.environ, OPEN_NOTION_TRACE_ENCRYPTION_KEY=key):
            a, b = [
                compile_trace_payload(tenant_id="alpha", trace_name="run", spans=spans, encrypt_metadata=True)
                for _ in range(2)
            ]
        self.assertNotIn("sensitive", str(a[0]))
        self.assertNotEqual(a[0]["sealed_envelope"], b[0]["sealed_envelope"])
        self.assertEqual(a[1], b[1])
