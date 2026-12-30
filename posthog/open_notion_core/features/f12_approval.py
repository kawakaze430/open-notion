"""Bind MCP grants to server policy, the principal and canonical tool arguments."""

from __future__ import annotations

import re
import hmac
import json
import hashlib
from functools import lru_cache
from importlib import import_module
from typing import Any

from posthog.open_notion_core.feature_results import Row


def canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, allow_nan=False, separators=(",", ":")).encode()


def digest(value: object) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def _local_only(value: Any) -> None:
    if isinstance(value, dict):
        if any(key in value for key in ("$ref", "$dynamicRef", "$recursiveRef")):
            raise ValueError("References are not allowed in tool schemas.")
        for child in value.values():
            _local_only(child)
    elif isinstance(value, list):
        for child in value:
            _local_only(child)


@lru_cache(maxsize=128)
def _validator(schema_bytes: bytes) -> Any:
    """Cache only the server schema. Always validate the request and recheck the current grant."""
    schema = json.loads(schema_bytes)
    _local_only(schema)
    module = import_module("jsonschema")
    try:
        module.Draft202012Validator.check_schema(schema)
    except module.exceptions.SchemaError as exc:
        raise ValueError("Invalid tool schema.") from exc
    return module.Draft202012Validator(schema)


def validate_tool(registry: Row, data: Row) -> Row:
    name = data.get("tool_name")
    args = data.get("arguments")
    if not isinstance(name, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,80}", name) or not isinstance(args, dict):
        raise ValueError("Invalid tool or arguments.")
    if not isinstance(registry, dict) or not isinstance(registry.get(name), dict):
        raise ValueError("Unregistered tool.")
    policy: Row = registry[name]
    scope = policy.get("scope")
    schema = policy.get("schema")
    if (
        type(policy.get("requires_approval")) is not bool
        or not isinstance(scope, str)
        or not re.fullmatch(r"[a-z_]{1,64}", scope)
        or not isinstance(policy.get("version"), str)
        or not policy["version"]
        or not isinstance(schema, dict)
        or schema.get("type") != "object"
        or schema.get("additionalProperties") is not False
    ):
        raise ValueError("Invalid MCP policy.")
    if not _validator(canonical(schema)).is_valid(args):
        raise ValueError("Invalid MCP parameters.")
    return policy


def binding(tenant: str, actor: str, data: Row, policy: Row) -> str:
    return digest(["OWN-20", tenant, actor, data["tool_name"], data["arguments"], policy])


def transition(payload: Row, decision: str, fingerprint: str, now: int) -> Row:
    current = payload.get("approval_state")
    expected = "approved" if decision == "executed" else "awaiting_approval"
    if (
        decision not in ("approved", "rejected", "executed")
        or current != expected
        or not hmac.compare_digest(payload.get("binding", ""), fingerprint)
        or now >= payload.get("expires_at", 0)
    ):
        raise ValueError("Expired, consumed or mismatched approval.")
    return {**payload, "approval_state": decision}
