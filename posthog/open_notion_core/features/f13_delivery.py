"""CloudEvents 1.0 outbox envelope and retry rules shared by producer and worker."""

import re
import hmac
import json
import hashlib

from posthog.open_notion_core.feature_results import Result, Row

EVENT_TYPE = "com.strataiq.r07.r03_cloudevents_durable_workflow_bridge.v1"


def canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, allow_nan=False, separators=(",", ":")).encode()


def checksum(value: object) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def _identifier(value: object) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}", value):
        raise ValueError("Invalid CloudEvent identifier.")
    return value


def enqueue_cloudevent_workflow(tenant: str, actor: str, key: str, data: Row, degraded: bool, secret: bytes) -> Result:
    source = _identifier(data.get("event_source"))
    workflow = _identifier(data.get("workflow_id"))
    event_type = _identifier(data.get("event_type"))
    retries = data.get("max_retries", 3)
    if type(retries) is not int or not 0 <= retries <= 20 or len(secret) < 32:
        raise ValueError("Invalid delivery configuration.")
    if not isinstance(data.get("event_data"), dict) or len(canonical(data["event_data"])) > 262144:
        raise ValueError("Expected an object no larger than 256 KiB.")
    if "event_id" in data:
        identity = ["producer", _identifier(data["event_id"])]
    else:
        identity = ["request", actor, key]
    event_id = checksum([tenant, workflow, source, identity])
    envelope = {
        "specversion": "1.0",
        "id": event_id,
        "type": event_type,
        "source": f"/open-notion/{tenant}/{source}",
        "subject": workflow,
        "datacontenttype": "application/json",
        "data": data["event_data"],
    }
    payload: Row = {
        "contract_id": "OWN-05",
        "schema_version": "contracts.workflow.cloudevents.v1",
        "workflow_id": workflow,
        "period": event_id,
        "outbox_state": "enqueued",
        "attempts": 0,
        "next_attempt": 0,
        "max_retries": retries,
        "delivery_hmac_sha256": hmac.digest(secret, canonical(envelope), "sha256").hex(),
        "outbound_cloudevent": envelope,
        "fallback_used": degraded,
        "cloudevent": {
            "specversion": "1.0",
            "id": checksum([event_id, EVENT_TYPE]),
            "type": EVENT_TYPE,
            "source": f"/open-notion/{tenant}/r07-f13",
            "subject": workflow,
            "data": {"event_id": event_id, "outbox_state": "enqueued", "audit_checksum": checksum(envelope)},
        },
    }
    return Result(payload, checksum(payload), 1, 0)


def outcome(payload: Row, acknowledged: bool, now: int) -> Row:
    attempts = payload["attempts"] + 1
    state = "delivered" if acknowledged else "dead_letter" if attempts > payload["max_retries"] else "enqueued"
    due = now + min(3600, 2**attempts) if state == "enqueued" else 0
    return {**payload, "outbox_state": state, "attempts": attempts, "next_attempt": due}


def replay(payload: Row) -> Row:
    if payload["outbox_state"] != "dead_letter":
        raise ValueError("Only a dead letter can be replayed.")
    return {**payload, "outbox_state": "enqueued", "attempts": 0, "next_attempt": 0}
