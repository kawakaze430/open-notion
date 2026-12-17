"""Core domain service for R07-F09 (R22 Authzed ReBAC & Tenant Isolation)."""

from __future__ import annotations

import json
import time
import uuid
import threading
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any

from .auth import LocalRBACPolicy, Permission, Principal
from .contracts import CLOUDEVENT_TYPE, CONTRACT_METADATA, TARGET_AVAILABILITY_SLA
from .r22_authzed_rebac_tenant_isolation_adapter import AuthzedRebacThinAdapter, SQLiteFallbackStateStore
from .r22_authzed_rebac_tenant_isolation_schema import (
    GENESIS_HASH,
    AuditVerificationResult,
    CheckPermissionRequest,
    CheckPermissionResponse,
    CircuitBreakerState,
    CloudEventEnvelope,
    CreateIncidentRequest,
    DeleteRelationshipsRequest,
    IdempotencyConflictError,
    IncidentSeverity,
    IncidentStatus,
    LookupResourcesRequest,
    LookupResourcesResponse,
    MetricsSnapshot,
    OutboxReplayResult,
    OutboxStatus,
    RateLimitExceededError,
    RelationshipMutationResponse,
    ReliabilityIncidentRecord,
    ResourceNotFoundError,
    UpstreamRebacError,
    WriteRelationshipsRequest,
    compute_chained_hash,
    sha256_canonical,
    utc_now_iso,
)


@dataclass
class _TenantBucket:
    tokens: float
    last_refill: float
    current_refill_rate: float


class AdaptiveTokenBucketRateLimiter:
    """Per-tenant adaptive token-bucket rate limiter that adjusts refill under load."""

    def __init__(
        self,
        capacity: float = 20.0,
        base_refill_rate: float = 10.0,
        min_refill_rate: float = 2.0,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.capacity = capacity
        self.base_refill_rate = base_refill_rate
        self.min_refill_rate = min_refill_rate
        self._clock: Callable[[], float] = clock or time.monotonic
        self._lock = threading.RLock()
        self._buckets: dict[str, _TenantBucket] = {}

    def consume(self, tenant_id: str, cost: float = 1.0, pressure: float = 0.0) -> float:
        """Consume tokens for tenant_id or raise RateLimitExceededError (HTTP 429)."""
        with self._lock:
            now = self._clock()
            bucket = self._buckets.get(tenant_id)
            if bucket is None:
                bucket = _TenantBucket(
                    tokens=self.capacity,
                    last_refill=now,
                    current_refill_rate=self.base_refill_rate,
                )
                self._buckets[tenant_id] = bucket

            elapsed = max(0.0, now - bucket.last_refill)
            if elapsed > 0.0:
                bucket.tokens = min(self.capacity, bucket.tokens + elapsed * bucket.current_refill_rate)
                bucket.last_refill = now

            if bucket.tokens < cost:
                bucket.current_refill_rate = max(self.min_refill_rate, bucket.current_refill_rate * 0.75)
                deficit = cost - bucket.tokens
                retry_after = deficit / max(bucket.current_refill_rate, 0.001)
                raise RateLimitExceededError(
                    f"Adaptive rate limit exceeded for tenant '{tenant_id}'",
                    retry_after_seconds=retry_after,
                )

            bucket.tokens -= cost
            utilization = 1.0 - (bucket.tokens / max(self.capacity, 0.001))
            if pressure > 0.0 or utilization >= 0.75:
                factor = max(0.5, 0.85 - (0.25 * min(pressure, 1.0)))
                bucket.current_refill_rate = max(self.min_refill_rate, bucket.current_refill_rate * factor)
            elif utilization <= 0.35 and bucket.current_refill_rate < self.base_refill_rate:
                bucket.current_refill_rate = min(self.base_refill_rate, bucket.current_refill_rate * 1.15)
            return bucket.tokens

    def current_refill_rate(self, tenant_id: str) -> float:
        """Return the current dynamic refill rate for tenant_id."""
        with self._lock:
            bucket = self._buckets.get(tenant_id)
            return bucket.current_refill_rate if bucket is not None else self.base_refill_rate

    def active_tenant_count(self) -> int:
        """Return number of tenants currently tracked by the rate limiter."""
        with self._lock:
            return len(self._buckets)


class R22AuthzedRebacService:
    """High-level orchestration service for R22 Authzed ReBAC & Tenant Isolation."""

    def __init__(
        self,
        store: SQLiteFallbackStateStore | None = None,
        adapter: AuthzedRebacThinAdapter | None = None,
        rate_limiter: AdaptiveTokenBucketRateLimiter | None = None,
        rbac: LocalRBACPolicy | None = None,
    ) -> None:
        self.store = store or SQLiteFallbackStateStore()
        self.adapter = adapter or AuthzedRebacThinAdapter(store=self.store)
        self.rate_limiter = rate_limiter or AdaptiveTokenBucketRateLimiter()
        self.rbac = rbac or LocalRBACPolicy()
        self._metrics_lock = threading.RLock()
        self._requests_total: int = 0
        self._requests_failed: int = 0
        self._authz_checks_total: int = 0
        self._authz_allowed_total: int = 0
        self._authz_denied_total: int = 0
        self._fail_closed_total: int = 0
        self._rate_limited_total: int = 0

    def _enforce_rate_limit(self, tenant_id: str) -> None:
        pressure = 0.0 if self.adapter.circuit_breaker.state == CircuitBreakerState.CLOSED else 1.0
        try:
            self.rate_limiter.consume(tenant_id, cost=1.0, pressure=pressure)
        except RateLimitExceededError:
            with self._metrics_lock:
                self._rate_limited_total += 1
            raise

    def _resolve_tenant(self, principal: Principal, requested_tenant_id: str | None) -> str:
        if requested_tenant_id is not None:
            self.rbac.assert_tenant_access(principal, requested_tenant_id)
        return principal.tenant_id

    def _check_idempotency(
        self,
        tenant_id: str,
        idempotency_key: str | None,
        payload_for_hash: dict[str, Any],
    ) -> tuple[str | None, dict[str, Any] | None]:
        if not idempotency_key:
            return None, None
        req_hash = sha256_canonical(payload_for_hash)
        existing = self.store.get_idempotency_record(tenant_id, idempotency_key)
        if existing is None:
            return req_hash, None
        if existing["request_hash"] != req_hash:
            raise IdempotencyConflictError(
                f"Idempotency-Key '{idempotency_key}' was already used with a different payload"
            )
        return req_hash, dict(existing["response"])

    def _store_idempotency(
        self,
        tenant_id: str,
        idempotency_key: str | None,
        request_hash: str | None,
        status_code: int,
        response: dict[str, Any],
    ) -> None:
        if idempotency_key and request_hash:
            self.store.save_idempotency_record(
                tenant_id=tenant_id,
                idempotency_key=idempotency_key,
                request_hash=request_hash,
                status_code=status_code,
                response=response,
            )

    def _append_audit(
        self,
        tenant_id: str,
        action: str,
        actor_subject_id: str,
        payload: dict[str, Any],
        record_id: str | None = None,
    ) -> dict[str, Any]:
        prev_hash = self.store.get_latest_audit_hash(tenant_id)
        created_at = utc_now_iso()
        audit_id = f"aud_{uuid.uuid4().hex[:16]}"
        canonical_body = {
            "audit_id": audit_id,
            "tenant_id": tenant_id,
            "record_id": record_id,
            "action": action,
            "actor_subject_id": actor_subject_id,
            "payload": payload,
            "created_at": created_at,
        }
        entry_hash = compute_chained_hash(prev_hash, canonical_body)
        entry = {
            **canonical_body,
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
        }
        return self.store.append_audit_entry(entry)

    def _incident_hash_body(self, record: dict[str, Any]) -> dict[str, Any]:
        return {
            "record_id": record["record_id"],
            "tenant_id": record["tenant_id"],
            "title": record["title"],
            "category": record["category"],
            "severity": record["severity"],
            "status": record["status"],
            "actor_subject_id": record["actor_subject_id"],
            "zed_token": record.get("zed_token"),
            "details": record.get("details", {}),
            "created_at": record["created_at"],
        }

    def _persist_incident(
        self,
        tenant_id: str,
        actor_subject_id: str,
        title: str,
        category: str,
        severity: IncidentSeverity,
        status: IncidentStatus,
        zed_token: str | None,
        details: dict[str, Any],
        enqueue_outbox: bool = True,
    ) -> ReliabilityIncidentRecord:
        prev_hash = self.store.get_latest_incident_hash(tenant_id)
        record = ReliabilityIncidentRecord(
            tenant_id=tenant_id,
            title=title,
            category=category,
            severity=severity,
            status=status,
            actor_subject_id=actor_subject_id,
            zed_token=zed_token,
            details=details,
            prev_hash=prev_hash,
        )
        as_dict = record.model_dump(mode="json")
        record_hash = compute_chained_hash(prev_hash, self._incident_hash_body(as_dict))
        as_dict["record_hash"] = record_hash
        self.store.create_incident(as_dict)
        self._append_audit(
            tenant_id=tenant_id,
            action="incident.created",
            actor_subject_id=actor_subject_id,
            record_id=as_dict["record_id"],
            payload={"title": title, "severity": severity.value, "record_hash": record_hash},
        )
        if enqueue_outbox:
            self.store.enqueue_outbox(
                {
                    "tenant_id": tenant_id,
                    "event_type": CLOUDEVENT_TYPE,
                    "operation": "record_incident",
                    "payload": {"record_id": as_dict["record_id"], "record_hash": record_hash},
                    "status": OutboxStatus.PENDING.value,
                }
            )
        return ReliabilityIncidentRecord.model_validate(as_dict)

    def create_incident(
        self,
        principal: Principal,
        request: CreateIncidentRequest,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Create a reliability incident record with idempotency and audit hash chaining."""
        with self._metrics_lock:
            self._requests_total += 1
        self.rbac.authorize(principal, Permission.INCIDENT_WRITE)
        tenant_id = self._resolve_tenant(principal, request.tenant_id)
        self._enforce_rate_limit(tenant_id)

        payload_hash_input = {"op": "create_incident", **request.model_dump(mode="json")}
        req_hash, cached = self._check_idempotency(tenant_id, idempotency_key, payload_hash_input)
        if cached is not None:
            return cached

        zed_token = request.zed_token or self.store.get_latest_zed_token(tenant_id)
        record = self._persist_incident(
            tenant_id=tenant_id,
            actor_subject_id=principal.subject_id,
            title=request.title,
            category=request.category,
            severity=request.severity,
            status=request.status,
            zed_token=zed_token,
            details=request.details,
        )
        response = record.model_dump(mode="json")
        self._store_idempotency(tenant_id, idempotency_key, req_hash, 201, response)
        return response

    def get_incident(self, principal: Principal, record_id: str) -> dict[str, Any]:
        """Retrieve a single incident enforcing strict tenant isolation (403 on cross-tenant IDOR)."""
        with self._metrics_lock:
            self._requests_total += 1
        self.rbac.authorize(principal, Permission.INCIDENT_READ)
        self._enforce_rate_limit(principal.tenant_id)
        record = self.store.get_incident(record_id)
        if record is None:
            raise ResourceNotFoundError(f"Reliability incident '{record_id}' not found")
        self.rbac.assert_tenant_access(principal, str(record["tenant_id"]))
        return record

    def list_incidents(self, principal: Principal, limit: int = 100) -> list[dict[str, Any]]:
        """List reliability incidents strictly scoped to principal.tenant_id."""
        with self._metrics_lock:
            self._requests_total += 1
        self.rbac.authorize(principal, Permission.INCIDENT_READ)
        self._enforce_rate_limit(principal.tenant_id)
        return self.store.list_incidents(principal.tenant_id, limit=limit)

    def delete_incident(self, principal: Principal, record_id: str) -> dict[str, Any]:
        """Delete an incident after enforcing RBAC and tenant isolation."""
        with self._metrics_lock:
            self._requests_total += 1
        self.rbac.authorize(principal, Permission.INCIDENT_DELETE)
        self._enforce_rate_limit(principal.tenant_id)
        record = self.store.get_incident(record_id)
        if record is None:
            raise ResourceNotFoundError(f"Reliability incident '{record_id}' not found")
        self.rbac.assert_tenant_access(principal, str(record["tenant_id"]))
        deleted = self.store.delete_incident(record_id, principal.tenant_id)
        self._append_audit(
            tenant_id=principal.tenant_id,
            action="incident.deleted",
            actor_subject_id=principal.subject_id,
            record_id=record_id,
            payload={"deleted": deleted},
        )
        return {"record_id": record_id, "deleted": deleted, "tenant_id": principal.tenant_id}

    def verify_record(self, principal: Principal, record_id: str) -> AuditVerificationResult:
        """Verify SHA-256 hash integrity of the incident record and tenant audit trail."""
        with self._metrics_lock:
            self._requests_total += 1
        self.rbac.authorize(principal, Permission.AUDIT_VERIFY)
        self._enforce_rate_limit(principal.tenant_id)

        record = self.store.get_incident(record_id)
        if record is None:
            raise ResourceNotFoundError(f"Reliability incident '{record_id}' not found")
        self.rbac.assert_tenant_access(principal, str(record["tenant_id"]))

        expected_record_hash = compute_chained_hash(
            str(record["prev_hash"]),
            self._incident_hash_body(record),
        )
        record_hash_valid = expected_record_hash == str(record["record_hash"])

        entries = self.store.list_audit_entries(principal.tenant_id)
        audit_chain_valid = True
        reason = "OK"
        expected_prev = GENESIS_HASH
        for entry in entries:
            if str(entry["prev_hash"]) != expected_prev:
                audit_chain_valid = False
                reason = f"Audit chain break at '{entry['audit_id']}'"
                break
            body = {
                "audit_id": entry["audit_id"],
                "tenant_id": entry["tenant_id"],
                "record_id": entry["record_id"],
                "action": entry["action"],
                "actor_subject_id": entry["actor_subject_id"],
                "payload": entry["payload"],
                "created_at": entry["created_at"],
            }
            computed = compute_chained_hash(expected_prev, body)
            if computed != str(entry["entry_hash"]):
                audit_chain_valid = False
                reason = f"Audit entry hash mismatch at '{entry['audit_id']}'"
                break
            expected_prev = computed

        if not record_hash_valid:
            reason = f"Incident record hash mismatch for '{record_id}'"

        return AuditVerificationResult(
            record_id=record_id,
            tenant_id=principal.tenant_id,
            valid=record_hash_valid and audit_chain_valid,
            record_hash_valid=record_hash_valid,
            audit_chain_valid=audit_chain_valid,
            checked_audit_entries=len(entries),
            reason=reason,
        )

    def write_relationships(
        self,
        principal: Principal,
        request: WriteRelationshipsRequest,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Write ReBAC relationship tuples with outbox fallback and idempotency."""
        with self._metrics_lock:
            self._requests_total += 1
        self.rbac.authorize(principal, Permission.REBAC_WRITE)
        tenant_id = self._resolve_tenant(principal, request.tenant_id)
        self._enforce_rate_limit(tenant_id)

        payload_hash_input = {"op": "write_relationships", **request.model_dump(mode="json")}
        req_hash, cached = self._check_idempotency(tenant_id, idempotency_key, payload_hash_input)
        if cached is not None:
            return cached

        tuple_dicts = [t.to_transport_dict() for t in request.tuples]
        zed_token, outbox_entry = self.adapter.write_relationships(tenant_id, tuple_dicts)

        incident_id: str | None = None
        if outbox_entry is not None:
            with self._metrics_lock:
                self._requests_failed += 1
            incident = self._persist_incident(
                tenant_id=tenant_id,
                actor_subject_id=principal.subject_id,
                title="Authzed write_relationships queued in transactional outbox",
                category="rebac_outbox_fallback",
                severity=IncidentSeverity.WARNING,
                status=IncidentStatus.OPEN,
                zed_token=None,
                details={"outbox_id": outbox_entry["outbox_id"], "tuple_count": len(tuple_dicts)},
                enqueue_outbox=False,
            )
            incident_id = incident.record_id

        self._append_audit(
            tenant_id=tenant_id,
            action="rebac.write_relationships",
            actor_subject_id=principal.subject_id,
            record_id=incident_id,
            payload={
                "tuple_count": len(tuple_dicts),
                "zed_token": zed_token,
                "queued_in_outbox": outbox_entry is not None,
            },
        )
        result = RelationshipMutationResponse(
            tenant_id=tenant_id,
            operation="write_relationships",
            tuple_count=len(tuple_dicts),
            zed_token=zed_token,
            queued_in_outbox=outbox_entry is not None,
            outbox_id=str(outbox_entry["outbox_id"]) if outbox_entry is not None else None,
            incident_id=incident_id,
        ).model_dump(mode="json")
        self._store_idempotency(tenant_id, idempotency_key, req_hash, 200, result)
        return result

    def delete_relationships(
        self,
        principal: Principal,
        request: DeleteRelationshipsRequest,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Delete ReBAC relationship tuples with outbox fallback and idempotency."""
        with self._metrics_lock:
            self._requests_total += 1
        self.rbac.authorize(principal, Permission.REBAC_DELETE)
        tenant_id = self._resolve_tenant(principal, request.tenant_id)
        self._enforce_rate_limit(tenant_id)

        payload_hash_input = {"op": "delete_relationships", **request.model_dump(mode="json")}
        req_hash, cached = self._check_idempotency(tenant_id, idempotency_key, payload_hash_input)
        if cached is not None:
            return cached

        tuple_dicts = [t.to_transport_dict() for t in request.tuples]
        zed_token, outbox_entry = self.adapter.delete_relationships(tenant_id, tuple_dicts)

        incident_id: str | None = None
        if outbox_entry is not None:
            with self._metrics_lock:
                self._requests_failed += 1
            incident = self._persist_incident(
                tenant_id=tenant_id,
                actor_subject_id=principal.subject_id,
                title="Authzed delete_relationships queued in transactional outbox",
                category="rebac_outbox_fallback",
                severity=IncidentSeverity.WARNING,
                status=IncidentStatus.OPEN,
                zed_token=None,
                details={"outbox_id": outbox_entry["outbox_id"], "tuple_count": len(tuple_dicts)},
                enqueue_outbox=False,
            )
            incident_id = incident.record_id

        self._append_audit(
            tenant_id=tenant_id,
            action="rebac.delete_relationships",
            actor_subject_id=principal.subject_id,
            record_id=incident_id,
            payload={
                "tuple_count": len(tuple_dicts),
                "zed_token": zed_token,
                "queued_in_outbox": outbox_entry is not None,
            },
        )
        result = RelationshipMutationResponse(
            tenant_id=tenant_id,
            operation="delete_relationships",
            tuple_count=len(tuple_dicts),
            zed_token=zed_token,
            queued_in_outbox=outbox_entry is not None,
            outbox_id=str(outbox_entry["outbox_id"]) if outbox_entry is not None else None,
            incident_id=incident_id,
        ).model_dump(mode="json")
        self._store_idempotency(tenant_id, idempotency_key, req_hash, 200, result)
        return result

    def check_permission(
        self,
        principal: Principal,
        request: CheckPermissionRequest,
    ) -> CheckPermissionResponse:
        """Evaluate ReBAC permission strictly failing closed on upstream errors or open circuit."""
        with self._metrics_lock:
            self._requests_total += 1
            self._authz_checks_total += 1
        self.rbac.authorize(principal, Permission.REBAC_CHECK)
        tenant_id = self._resolve_tenant(principal, request.tenant_id)
        self._enforce_rate_limit(tenant_id)

        try:
            allowed, zed_token = self.adapter.check_permission(
                tenant_id=tenant_id,
                resource_type=request.resource_type,
                resource_id=request.resource_id,
                permission=request.permission,
                subject_type=request.subject_type,
                subject_id=request.subject_id,
                min_zed_token=request.min_zed_token,
            )
            with self._metrics_lock:
                if allowed:
                    self._authz_allowed_total += 1
                else:
                    self._authz_denied_total += 1
            return CheckPermissionResponse(
                allowed=allowed,
                decision="ALLOWED" if allowed else "DENIED",
                tenant_id=tenant_id,
                resource_type=request.resource_type,
                resource_id=request.resource_id,
                permission=request.permission,
                subject_type=request.subject_type,
                subject_id=request.subject_id,
                zed_token=zed_token,
                fail_closed=False,
                circuit_breaker_state=self.adapter.circuit_breaker.state,
            )
        except UpstreamRebacError as exc:
            with self._metrics_lock:
                self._requests_failed += 1
                self._authz_denied_total += 1
                self._fail_closed_total += 1
            incident = self._persist_incident(
                tenant_id=tenant_id,
                actor_subject_id=principal.subject_id,
                title="Authzed check_permission fail-closed due to upstream outage",
                category="rebac_fail_closed",
                severity=IncidentSeverity.CRITICAL,
                status=IncidentStatus.OPEN,
                zed_token=self.store.get_latest_zed_token(tenant_id),
                details={
                    "resource_type": request.resource_type,
                    "resource_id": request.resource_id,
                    "permission": request.permission,
                    "subject_id": request.subject_id,
                    "error": exc.message,
                    "circuit_breaker_state": self.adapter.circuit_breaker.state.value,
                },
            )
            return CheckPermissionResponse(
                allowed=False,
                decision="DENIED_FAIL_CLOSED",
                tenant_id=tenant_id,
                resource_type=request.resource_type,
                resource_id=request.resource_id,
                permission=request.permission,
                subject_type=request.subject_type,
                subject_id=request.subject_id,
                zed_token=None,
                fail_closed=True,
                incident_id=incident.record_id,
                circuit_breaker_state=self.adapter.circuit_breaker.state,
            )

    def lookup_resources(
        self,
        principal: Principal,
        request: LookupResourcesRequest,
    ) -> LookupResourcesResponse:
        """Lookup accessible resources within tenant_id, failing closed on upstream outage."""
        with self._metrics_lock:
            self._requests_total += 1
        self.rbac.authorize(principal, Permission.REBAC_LOOKUP)
        tenant_id = self._resolve_tenant(principal, request.tenant_id)
        self._enforce_rate_limit(tenant_id)

        try:
            resource_ids, zed_token = self.adapter.lookup_resources(
                tenant_id=tenant_id,
                resource_type=request.resource_type,
                permission=request.permission,
                subject_type=request.subject_type,
                subject_id=request.subject_id,
                min_zed_token=request.min_zed_token,
            )
            return LookupResourcesResponse(
                tenant_id=tenant_id,
                resource_type=request.resource_type,
                permission=request.permission,
                subject_type=request.subject_type,
                subject_id=request.subject_id,
                resource_ids=resource_ids,
                zed_token=zed_token,
                fail_closed=False,
            )
        except UpstreamRebacError as exc:
            with self._metrics_lock:
                self._requests_failed += 1
                self._fail_closed_total += 1
            incident = self._persist_incident(
                tenant_id=tenant_id,
                actor_subject_id=principal.subject_id,
                title="Authzed lookup_resources fail-closed due to upstream outage",
                category="rebac_fail_closed",
                severity=IncidentSeverity.CRITICAL,
                status=IncidentStatus.OPEN,
                zed_token=self.store.get_latest_zed_token(tenant_id),
                details={
                    "resource_type": request.resource_type,
                    "permission": request.permission,
                    "subject_id": request.subject_id,
                    "error": exc.message,
                },
            )
            return LookupResourcesResponse(
                tenant_id=tenant_id,
                resource_type=request.resource_type,
                permission=request.permission,
                subject_type=request.subject_type,
                subject_id=request.subject_id,
                resource_ids=[],
                zed_token=None,
                fail_closed=True,
                incident_id=incident.record_id,
            )

    def replay_outbox(self, principal: Principal, limit: int = 100) -> OutboxReplayResult:
        """Replay pending/failed transactional outbox entries scoped to principal.tenant_id."""
        with self._metrics_lock:
            self._requests_total += 1
        self.rbac.authorize(principal, Permission.OUTBOX_REPLAY)
        self._enforce_rate_limit(principal.tenant_id)

        entries = self.store.list_outbox_entries(
            tenant_id=principal.tenant_id,
            statuses=(OutboxStatus.PENDING.value, OutboxStatus.FAILED.value),
        )[:limit]

        delivered = 0
        failed = 0
        zed_tokens: list[str] = []
        for entry in entries:
            try:
                token = self.adapter.replay_outbox_entry(entry)
                delivered += 1
                if token:
                    zed_tokens.append(token)
            except UpstreamRebacError:
                failed += 1

        remaining = len(
            self.store.list_outbox_entries(
                tenant_id=principal.tenant_id,
                statuses=(OutboxStatus.PENDING.value, OutboxStatus.FAILED.value),
            )
        )
        self._append_audit(
            tenant_id=principal.tenant_id,
            action="outbox.replayed",
            actor_subject_id=principal.subject_id,
            payload={"processed": len(entries), "delivered": delivered, "failed": failed},
        )
        return OutboxReplayResult(
            tenant_id=principal.tenant_id,
            processed=len(entries),
            delivered=delivered,
            failed=failed,
            remaining_pending=remaining,
            zed_tokens=zed_tokens,
        )

    def metrics_snapshot(self) -> MetricsSnapshot:
        """Build an OTel-compatible metrics snapshot."""
        outbox = self.store.outbox_counts()
        with self._metrics_lock:
            total = self._requests_total
            failed = self._requests_failed
            observed = 1.0 if total == 0 else max(0.0, (total - failed) / total)
            return MetricsSnapshot(
                target_availability_sla=TARGET_AVAILABILITY_SLA,
                observed_availability=round(observed, 6),
                circuit_breaker_state=self.adapter.circuit_breaker.state,
                circuit_breaker_failures_in_window=self.adapter.circuit_breaker.failures_in_window(),
                requests_total=total,
                authz_checks_total=self._authz_checks_total,
                authz_allowed_total=self._authz_allowed_total,
                authz_denied_total=self._authz_denied_total,
                fail_closed_total=self._fail_closed_total,
                rate_limited_total=self._rate_limited_total,
                outbox_pending=outbox.get("PENDING", 0),
                outbox_delivered=outbox.get("DELIVERED", 0),
                outbox_failed=outbox.get("FAILED", 0),
                active_tenants=self.rate_limiter.active_tenant_count(),
            )

    def healthz(self) -> dict[str, Any]:
        """Return service health, circuit breaker state, contract metadata, and OTel metrics."""
        snapshot = self.metrics_snapshot()
        healthy = snapshot.circuit_breaker_state == CircuitBreakerState.CLOSED
        return {
            "status": "healthy" if healthy else "degraded",
            "contract": CONTRACT_METADATA.to_dict(),
            "metrics": snapshot.model_dump(mode="json"),
            "timestamp": utc_now_iso(),
        }

    def build_cloudevent(self, tenant_id: str, subject: str, data: dict[str, Any]) -> CloudEventEnvelope:
        """Wrap domain data in a CloudEvents 1.0 envelope."""
        return CloudEventEnvelope(
            subject=subject,
            tenantid=tenant_id,
            data=data,
        )

    def stream_sse_events(self, principal: Principal, limit: int = 25) -> Iterator[str]:
        """Yield Server-Sent Events (SSE) frames wrapping CloudEvents 1.0 payloads."""
        incidents = self.list_incidents(principal, limit=limit)
        for item in incidents:
            envelope = self.build_cloudevent(
                tenant_id=principal.tenant_id,
                subject=f"incident/{item['record_id']}",
                data=item,
            )
            payload = json.dumps(envelope.model_dump(mode="json"), separators=(",", ":"))
            yield f"event: {CLOUDEVENT_TYPE}\nid: {envelope.id}\ndata: {payload}\n\n"

        metrics_env = self.build_cloudevent(
            tenant_id=principal.tenant_id,
            subject="metrics/snapshot",
            data=self.metrics_snapshot().model_dump(mode="json"),
        )
        metrics_payload = json.dumps(metrics_env.model_dump(mode="json"), separators=(",", ":"))
        yield f"event: {CLOUDEVENT_TYPE}\nid: {metrics_env.id}\ndata: {metrics_payload}\n\n"
