"""Tenant isolation via a fully consistent R22 permission check before every replay."""

from __future__ import annotations

import time
from typing import Any

from django.db import transaction
from django.utils import timezone

from rest_framework.request import Request

from posthog.open_notion_core.auth_guard import (
    AuthenticatedPrincipal,
    AuthGuardError,
    _lock_scope,
    check_circuit_breaker,
    enforce_rate_limit,
    record_circuit_failure,
    record_circuit_success,
)
from posthog.open_notion_core.batch1_repository import Batch1Repository
from posthog.open_notion_core.feature_api import FeatureView, Result, Row
from posthog.open_notion_core.feature_models.f09_models import OpenNotionF09OutboxEvent, OpenNotionF09RebacIncidentState
from posthog.open_notion_core.feature_results import MutationResult
from posthog.open_notion_core.features.f09_permissions import (
    consistency_token,
    decision_digest,
    permission_request,
    relationship_update,
)
from posthog.open_notion_core.models import OpenNotionCircuitBreakerState
from posthog.open_notion_core.partner import partner_post
from posthog.open_notion_core.shared_domain_helpers import evaluate_rebac_graph, expand_permission_tree

__all__ = [
    "R22AuthzedRebacTenantIsolationView",
    "evaluate_rebac_graph",
    "expand_permission_tree",
    "replay_tenant_outbox",
]

EVENT_TYPE = "com.strataiq.r07.r22_authzed_rebac_tenant_isolation.v1"
SERVICE = "r07-f09-rebac"


def authorize(tenant: str, actor: str, resource: str, permission: str) -> str:
    state = check_circuit_breaker(tenant, SERVICE)
    # Limit calls before the remote decision, including denials, cached retries and outbox replays.
    failures = (
        OpenNotionCircuitBreakerState.objects.filter(tenant_id=tenant, service_key=SERVICE)
        .values_list("failure_timestamps", flat=True)
        .first()
    )
    cutoff = time.time() - 30
    cost = 1 + sum(float(ts) >= cutoff for ts in failures or [])
    enforce_rate_limit(tenant, SERVICE, cost=cost)
    try:
        body = permission_request(tenant, actor, resource, permission)
        decision = partner_post("R22", "/v1/permissions/check", body)
        token = consistency_token(decision)
    except (PermissionError, ValueError) as exc:
        raise AuthGuardError(403, "access_denied", "Relationship is missing or revoked.") from exc
    except AuthGuardError as exc:
        if exc.status_code in (429, 503):
            record_circuit_failure(tenant, SERVICE)
        raise
    # A success inside the sliding window must not erase the other recent failures.
    if state == "half_open":
        record_circuit_success(tenant, SERVICE)
    return token


def replay_tenant_outbox(tenant_id: str, limit: int = 100) -> dict[str, int]:
    """Keep ordered writes for each tenant. TOUCH and DELETE tolerate repeated delivery."""
    if not 1 <= limit <= 100:
        raise ValueError("Invalid batch size.")
    delivered = failed = 0
    pending = OpenNotionF09OutboxEvent.objects.filter(tenant_id=tenant_id, status="pending")
    for _ in range(limit):
        with transaction.atomic():
            _lock_scope("r22-delivery", tenant_id)
            item = pending.select_for_update().order_by("created_at", "id").first()
            if not item:
                break
            item.attempts += 1
            update = item.payload_json
            if decision_digest(update) != item.audit_checksum:
                raise ValueError("Outbox integrity failure.")
            try:
                authorize(tenant_id, update["actor"], update["resource"], "manage")
                receipt = partner_post("R22", "/v1/relationships/write", update["request"], str(item.id))
                revision = receipt.get("writtenAt")
                if not isinstance(revision, dict) or not revision.get("token"):
                    raise AuthGuardError(503, "unconfirmed", "Missing relationship revision.")
            except AuthGuardError:
                item.save(update_fields=["attempts"])
                failed += 1
                break
            item.status = "delivered"
            item.replayed_at = timezone.now()
            item.save(update_fields=["attempts", "status", "replayed_at"])
            delivered += 1
    return {"delivered": delivered, "failed": failed, "remaining_pending": pending.count()}


class R22AuthzedRebacTenantIsolationView(FeatureView):
    feature = "R07-F09"
    repo = Batch1Repository(OpenNotionF09RebacIncidentState)
    fields = frozenset({"operation", "resource", "relation", "subject"})
    service = SERVICE
    revision: str

    def check_permissions(self, request: Request) -> None:
        super().check_permissions(request)
        who = request.auth
        if not isinstance(who, AuthenticatedPrincipal):
            raise AuthGuardError(403, "access_denied", "A project identity is required.")
        data = request.data if request.method == "POST" else {}
        if not isinstance(data, dict):
            raise AuthGuardError(400, "invalid_body", "Expected an object.")
        action = data.get("operation", "check_permission")
        permission = data.get("relation", "view") if action == "check_permission" else "manage"
        if request.method in ("PATCH", "DELETE"):
            permission = "manage"
        self.revision = authorize(who.tenant_id, who.actor_id, data.get("resource", "workspace"), permission)

    def compute(self, who: AuthenticatedPrincipal, key: str, data: Row, degraded: bool) -> Result:
        if degraded:
            raise AuthGuardError(503, "unavailable", "R22 is unavailable.")
        action = data.get("operation", "check_permission")
        if not data.get("resource") or not data.get("relation"):
            raise ValueError
        if action == "check_permission":
            if data.get("subject", who.actor_id) != who.actor_id:
                raise ValueError
            update = None
        else:
            if action not in ("grant", "revoke"):
                raise ValueError
            update = relationship_update(who.tenant_id, data)
        result: dict[str, Any] = {
            "contract_id": "OWN-19",
            "schema_version": "contracts.auth.rebac.grpc.v1",
            "operation": action,
            "resource": data["resource"],
            "relation": data["relation"],
            "actor": who.actor_id,
            "consistency_token": self.revision,
            "allowed": True,
            "queued_in_outbox": update is not None,
        }
        digest = decision_digest({"tenant": who.tenant_id, "key": key, "request": data, "result": result})
        result["cloudevent"] = {
            "specversion": "1.0",
            "source": f"/open-notion/{who.tenant_id}/r07-f09",
            "type": EVENT_TYPE,
            "id": digest,
            "data": {"operation": action, "audit_checksum": digest},
        }
        return Result(result, digest, 1, 0)

    def _mutate(
        self, who: AuthenticatedPrincipal, target: str | None, key: str, data: Row, method: str
    ) -> MutationResult:
        result = super()._mutate(who, target, key, data, method)
        if method == "POST" and data.get("operation") in ("grant", "revoke"):
            update = {
                "actor": who.actor_id,
                "resource": data["resource"],
                "request": relationship_update(who.tenant_id, data),
            }
            item = OpenNotionF09OutboxEvent.objects.create(
                tenant_id=who.tenant_id,
                incident_id=result.body["record"]["id"],
                event_type=EVENT_TYPE,
                payload_json=update,
                audit_checksum=decision_digest(update),
            )
            result.body["outbox_event_id"] = str(item.id)
        return result
