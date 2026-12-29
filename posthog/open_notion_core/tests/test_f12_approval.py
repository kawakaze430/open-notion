from typing import Any

import unittest

from posthog.open_notion_core.features.f12_approval import binding, transition, validate_tool

POLICY: dict[str, Any] = {
    "requires_approval": True,
    "scope": "invoke",
    "version": "1",
    "schema": {
        "type": "object",
        "properties": {"query": {"type": "string", "minLength": 1, "maxLength": 100}},
        "required": ["query"],
        "additionalProperties": False,
    },
}
INPUT = {"tool_name": "search", "arguments": {"query": "launch"}}


class ToolPolicyTest(unittest.TestCase):
    def test_strict_schema(self) -> None:
        registry = {"search": POLICY}
        self.assertEqual(validate_tool(registry, INPUT), POLICY)
        for args in ({}, {"query": 0}, {"query": "ok", "extra": True}, {"query": ""}):
            with self.assertRaises(ValueError):
                validate_tool(registry, {**INPUT, "arguments": args})
        unsafe = {**POLICY, "schema": {**POLICY["schema"], "$ref": "https://invalid.example"}}
        with self.assertRaises(ValueError):
            validate_tool({"search": unsafe}, INPUT)

    def test_only_matching_unexpired_grants_can_be_consumed_once(self) -> None:
        fingerprint = binding("17", "alice", INPUT, POLICY)
        pending = {"approval_state": "awaiting_approval", "binding": fingerprint, "expires_at": 11}
        rejected = transition(pending, "rejected", fingerprint, 8)
        approved = transition(pending, "approved", fingerprint, 9)
        consumed = transition(approved, "executed", fingerprint, 10)
        for state in (pending, rejected, consumed):
            with self.assertRaises(ValueError):
                transition(state, "executed", fingerprint, 10)
        for bad in (
            binding("18", "alice", INPUT, POLICY),
            binding("17", "bob", INPUT, POLICY),
            binding("17", "alice", INPUT, {**POLICY, "version": "2"}),
            binding("17", "alice", INPUT, {**POLICY, "scope": "admin"}),
            binding("17", "alice", {**INPUT, "tool_name": "publish"}, POLICY),
            binding("17", "alice", {**INPUT, "arguments": {"query": "other"}}, POLICY),
        ):
            with self.assertRaises(ValueError):
                transition(approved, "executed", bad, 10)
        with self.assertRaises(ValueError):
            transition(approved, "executed", fingerprint, 11)
