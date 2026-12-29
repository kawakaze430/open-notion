"""Server-owned Authzed resource and subject references for R22."""

import re
import json
import hashlib
from typing import Any


def identifier(value: Any) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", value):
        raise ValueError("Invalid relationship identifier.")
    return value


def permission_request(tenant: str, actor: str, resource: str, permission: str) -> dict[str, Any]:
    return {
        "consistency": {"fullyConsistent": True},
        "resource": {"objectType": "workspace", "objectId": f"{identifier(tenant)}/{identifier(resource)}"},
        "permission": identifier(permission),
        "subject": {
            "object": {"objectType": "user", "objectId": f"{identifier(tenant)}/{identifier(actor)}"},
        },
    }


def consistency_token(result: dict[str, Any]) -> str:
    revision = result.get("checkedAt")
    token = revision.get("token") if isinstance(revision, dict) else None
    if result.get("permissionship") != "PERMISSIONSHIP_HAS_PERMISSION" or not isinstance(token, str) or not token:
        raise PermissionError("A fresh positive decision is required.")
    return token


def relationship_update(tenant: str, body: dict[str, Any]) -> dict[str, Any]:
    request = permission_request(tenant, body.get("subject", ""), body.get("resource", ""), body.get("relation", ""))
    operation = {"grant": "OPERATION_TOUCH", "revoke": "OPERATION_DELETE"}.get(body["operation"])
    if not operation:
        raise ValueError("Unsupported relationship transition.")
    relationship = {
        "resource": request["resource"],
        "relation": request["permission"],
        "subject": request["subject"],
    }
    return {"updates": [{"operation": operation, "relationship": relationship}]}


def decision_digest(data: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
