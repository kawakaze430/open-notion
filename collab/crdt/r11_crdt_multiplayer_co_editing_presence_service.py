from __future__ import annotations

import json
import time
import hashlib
import threading
from collections import deque
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from .auth import AuthPrincipal, HMACTokenAuth
from .contracts import (
    SLA_PROPAGATION_P95_MS,
    AuditAction,
    CloudEventEnvelope,
    CRDTOperationKind,
    IdempotencyConflictError,
    PresenceStatus,
    RelayMode,
    RelayUnavailableError,
    ResourceNotFoundError,
    Role,
    build_cloud_event,
)
from .r11_crdt_multiplayer_co_editing_presence_adapter import (
    OTelMetricsCollector,
    R11WebSocketRelayClient,
    SQLiteFallbackStateStore,
)
from .r11_crdt_multiplayer_co_editing_presence_schema import (
    AuditEntry,
    AuditVerificationResult,
    CRDTCompactRequest,
    CRDTDeltaRequest,
    CRDTDeltaSyncRequest,
    CRDTOperation,
    CRDTSnapshot,
    MetricsSnapshot,
    MissingDeltaResponse,
    PresenceSnapshotResponse,
    PresenceState,
    PresenceUpdateRequest,
    PropagationBenchmarkRequest,
    PropagationBenchmarkResult,
)

GENESIS_HASH = "0" * 64


def _canonical_sha256(payload: Any) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _op_sort_key(op: CRDTOperation) -> tuple[int, str, str]:
    return (op.clock, op.client_id, op.op_id)


def merge_operations(existing: list[CRDTOperation], incoming: list[CRDTOperation]) -> list[CRDTOperation]:
    """Commutative, associative, idempotent union of CRDT operations."""
    deduped: dict[str, CRDTOperation] = {op.op_id: op for op in existing}
    for op in incoming:
        if op.op_id not in deduped:
            deduped[op.op_id] = op
    return sorted(deduped.values(), key=_op_sort_key)


def compute_state_vector(
    operations: list[CRDTOperation],
    base_vector: dict[str, int] | None = None,
) -> dict[str, int]:
    vector: dict[str, int] = dict(base_vector) if base_vector else {}
    for op in operations:
        if op.client_id == "__compact__":
            continue
        prev = vector.get(op.client_id, 0)
        if op.clock > prev:
            vector[op.client_id] = op.clock
    return dict(sorted(vector.items()))


def materialize_blocks(operations: list[CRDTOperation]) -> dict[str, dict[str, Any]]:
    """Deterministically materialize block states from a sorted CRDT operation log."""
    ordered = sorted(operations, key=_op_sort_key)
    blocks: dict[str, dict[str, Any]] = {}
    for op in ordered:
        block = blocks.setdefault(op.block_id, {"content": "", "attributes": {}, "deleted": False})
        if op.kind == CRDTOperationKind.COMPACT:
            block["content"] = op.content
            block["attributes"] = dict(op.attributes)
            block["deleted"] = False
        elif op.kind == CRDTOperationKind.INSERT:
            text = str(block["content"])
            pos = max(0, min(op.position, len(text)))
            block["content"] = f"{text[:pos]}{op.content}{text[pos:]}"
            block["deleted"] = False
            if op.attributes:
                attrs = block["attributes"]
                if isinstance(attrs, dict):
                    attrs.update(op.attributes)
        elif op.kind == CRDTOperationKind.DELETE:
            if op.attributes.get("delete_block"):
                block["content"] = ""
                block["deleted"] = True
            else:
                text = str(block["content"])
                pos = max(0, min(op.position, len(text)))
                raw_len = op.attributes.get("length", len(op.content) if op.content else 1)
                length = max(0, int(raw_len))
                block["content"] = f"{text[:pos]}{text[pos + length :]}"
        elif op.kind == CRDTOperationKind.UPDATE_ATTR:
            attrs = block["attributes"]
            if isinstance(attrs, dict):
                attrs.update(op.attributes)
    return {block_id: blocks[block_id] for block_id in sorted(blocks)}


def compute_state_hash(blocks: dict[str, dict[str, Any]], state_vector: dict[str, int]) -> str:
    return _canonical_sha256({"blocks": blocks, "state_vector": state_vector})


def _compute_audit_entry_hash(
    *,
    seq: int,
    entry_id: str,
    tenant_id: str,
    document_id: str,
    actor: str,
    action: AuditAction,
    payload_hash: str,
    prev_hash: str,
    timestamp: str,
) -> str:
    return _canonical_sha256(
        {
            "seq": seq,
            "entry_id": entry_id,
            "tenant_id": tenant_id,
            "document_id": document_id,
            "actor": actor,
            "action": action.value,
            "payload_hash": payload_hash,
            "prev_hash": prev_hash,
            "timestamp": timestamp,
        }
    )


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return round(ordered[idx], 4)


class R11CRDTService:
    """Core R11 CRDT Multiplayer Co-Editing, Presence, Audit, and Benchmark Service."""

    def __init__(
        self,
        *,
        store: SQLiteFallbackStateStore | None = None,
        relay: R11WebSocketRelayClient | None = None,
        metrics: OTelMetricsCollector | None = None,
        presence_ttl_ms: int = 60_000,
    ) -> None:
        self.store = store if store is not None else SQLiteFallbackStateStore()
        self.relay = relay if relay is not None else R11WebSocketRelayClient(available=True)
        self.metrics = metrics if metrics is not None else OTelMetricsCollector()
        self.presence_ttl_ms = presence_ttl_ms
        self._lock = threading.RLock()
        self._relay_mode: RelayMode = RelayMode.PRIMARY_WS if self.relay.available else RelayMode.DEGRADED_SQLITE
        self._presence: dict[tuple[str, str], dict[str, PresenceState]] = {}
        self._events: deque[CloudEventEnvelope] = deque(maxlen=1000)

    @property
    def relay_mode(self) -> RelayMode:
        with self._lock:
            return self._relay_mode

    def _emit_event(self, *, subject: str, tenant_id: str, data: dict[str, Any]) -> CloudEventEnvelope:
        event = build_cloud_event(subject=subject, tenant_id=tenant_id, data=data)
        with self._lock:
            self._events.append(event)
        self.metrics.inc("crdt.cloudevents.emitted")
        return event

    def _append_audit(
        self,
        *,
        tenant_id: str,
        document_id: str,
        actor: str,
        action: AuditAction,
        payload: dict[str, Any],
    ) -> AuditEntry:
        with self._lock:
            latest = self.store.get_latest_audit_entry(tenant_id)
            prev_hash = latest.entry_hash if latest is not None else GENESIS_HASH
            seq = self.store.next_audit_seq()
            entry_id = str(uuid4())
            timestamp = datetime.now(UTC).isoformat()
            payload_hash = _canonical_sha256(payload)
            entry_hash = _compute_audit_entry_hash(
                seq=seq,
                entry_id=entry_id,
                tenant_id=tenant_id,
                document_id=document_id,
                actor=actor,
                action=action,
                payload_hash=payload_hash,
                prev_hash=prev_hash,
                timestamp=timestamp,
            )
            entry = AuditEntry(
                seq=seq,
                entry_id=entry_id,
                tenant_id=tenant_id,
                document_id=document_id,
                actor=actor,
                action=action,
                payload_hash=payload_hash,
                prev_hash=prev_hash,
                entry_hash=entry_hash,
                timestamp=timestamp,
            )
            return self.store.append_audit_entry(entry)

    def _check_idempotency(
        self,
        *,
        tenant_id: str,
        idempotency_key: str | None,
        request_payload: dict[str, Any],
    ) -> tuple[str | None, CRDTSnapshot | None]:
        if not idempotency_key:
            return None, None
        req_hash = _canonical_sha256(request_payload)
        existing = self.store.get_idempotency_record(tenant_id, idempotency_key)
        if existing is None:
            return req_hash, None
        stored_hash, stored_response = existing
        if stored_hash != req_hash:
            self.metrics.inc("crdt.idempotency.conflicts")
            raise IdempotencyConflictError(
                f"Idempotency-Key '{idempotency_key}' was already used with a different payload"
            )
        self.metrics.inc("crdt.idempotency.replays")
        replayed_payload = dict(stored_response)
        replayed_payload["replayed"] = True
        return req_hash, CRDTSnapshot.model_validate(replayed_payload)

    def apply_delta(self, principal: AuthPrincipal, request: CRDTDeltaRequest) -> CRDTSnapshot:
        started = time.perf_counter()
        HMACTokenAuth.authorize_tenant(principal, request.tenant_id)
        HMACTokenAuth.require_role(principal, (Role.EDITOR, Role.ADMIN))

        idem_payload = request.model_dump(mode="json", exclude={"idempotency_key"})
        req_hash, replayed = self._check_idempotency(
            tenant_id=request.tenant_id,
            idempotency_key=request.idempotency_key,
            request_payload=idem_payload,
        )
        if replayed is not None:
            return replayed

        with self._lock:
            existing_snapshot = self.store.load_snapshot(request.tenant_id, request.document_id)
            existing_ops = self.store.load_operations(request.tenant_id, request.document_id)
            merged_ops = merge_operations(existing_ops, request.operations)
            base_sv = existing_snapshot.state_vector if existing_snapshot is not None else {}
            state_vector = compute_state_vector(merged_ops, base_vector=base_sv)
            blocks = materialize_blocks(merged_ops)
            lamport_clock = max((op.clock for op in merged_ops), default=0)
            if existing_snapshot is not None:
                lamport_clock = max(lamport_clock, existing_snapshot.lamport_clock)
            version = (existing_snapshot.version + 1) if existing_snapshot is not None else 1
            state_hash = compute_state_hash(blocks, state_vector)

            try:
                self.relay.broadcast_delta(
                    tenant_id=request.tenant_id,
                    document_id=request.document_id,
                    sender_client_id=request.client_id,
                    operations=request.operations,
                    state_vector=state_vector,
                )
                self._relay_mode = RelayMode.PRIMARY_WS
            except RelayUnavailableError:
                self._relay_mode = RelayMode.DEGRADED_SQLITE
                self.metrics.inc("crdt.relay.degraded_fallbacks")
                self._append_audit(
                    tenant_id=request.tenant_id,
                    document_id=request.document_id,
                    actor=principal.subject,
                    action=AuditAction.RELAY_DEGRADED,
                    payload={"document_id": request.document_id, "client_id": request.client_id},
                )

            snapshot = CRDTSnapshot(
                snapshot_id=str(uuid4()),
                tenant_id=request.tenant_id,
                workspace_id=request.workspace_id,
                document_id=request.document_id,
                version=version,
                lamport_clock=lamport_clock,
                state_vector=state_vector,
                blocks=blocks,
                operation_count=len(merged_ops),
                compacted=False,
                relay_mode=self._relay_mode,
                state_hash=state_hash,
                updated_at=datetime.now(UTC).isoformat(),
                replayed=False,
            )
            self.store.append_operations(request.tenant_id, request.document_id, request.operations)
            self.store.save_snapshot(snapshot)

            if request.idempotency_key and req_hash is not None:
                self.store.save_idempotency_record(
                    request.tenant_id,
                    request.idempotency_key,
                    req_hash,
                    snapshot.model_dump(mode="json"),
                )

            self._append_audit(
                tenant_id=request.tenant_id,
                document_id=request.document_id,
                actor=principal.subject,
                action=AuditAction.DELTA_APPLIED,
                payload={
                    "version": snapshot.version,
                    "state_hash": snapshot.state_hash,
                    "op_count": len(request.operations),
                    "relay_mode": snapshot.relay_mode.value,
                },
            )

        elapsed_ms = (time.perf_counter() - started) * 1000.0
        self.metrics.inc("crdt.deltas.applied")
        self.metrics.observe_ms("crdt.delta.apply", elapsed_ms)
        self._emit_event(
            subject=f"document/{request.document_id}",
            tenant_id=request.tenant_id,
            data={
                "action": AuditAction.DELTA_APPLIED.value,
                "document_id": request.document_id,
                "version": snapshot.version,
                "state_hash": snapshot.state_hash,
                "relay_mode": snapshot.relay_mode.value,
            },
        )
        return snapshot

    def compute_missing_delta(self, principal: AuthPrincipal, request: CRDTDeltaSyncRequest) -> MissingDeltaResponse:
        HMACTokenAuth.authorize_tenant(principal, request.tenant_id)
        HMACTokenAuth.require_role(principal, (Role.VIEWER, Role.EDITOR, Role.ADMIN))

        with self._lock:
            snapshot = self.store.load_snapshot(request.tenant_id, request.document_id)
            stored_ops = self.store.load_operations(request.tenant_id, request.document_id)
            base_sv = snapshot.state_vector if snapshot is not None else {}
            server_sv = compute_state_vector(stored_ops, base_vector=base_sv)
            missing: list[CRDTOperation] = []
            for op in stored_ops:
                if op.client_id == "__compact__":
                    if not request.client_state_vector:
                        missing.append(op)
                    continue
                if op.clock > request.client_state_vector.get(op.client_id, 0):
                    missing.append(op)
            missing.sort(key=_op_sort_key)
            current_mode = RelayMode.PRIMARY_WS if self.relay.available else RelayMode.DEGRADED_SQLITE
            self._relay_mode = current_mode

        self.metrics.inc("crdt.deltas.synced")
        self._append_audit(
            tenant_id=request.tenant_id,
            document_id=request.document_id,
            actor=principal.subject,
            action=AuditAction.DELTA_SYNCED,
            payload={"missing_count": len(missing), "server_state_vector": server_sv},
        )
        return MissingDeltaResponse(
            tenant_id=request.tenant_id,
            document_id=request.document_id,
            server_state_vector=server_sv,
            missing_operations=missing,
            relay_mode=current_mode,
        )

    def compact_snapshot(self, principal: AuthPrincipal, request: CRDTCompactRequest) -> CRDTSnapshot:
        HMACTokenAuth.authorize_tenant(principal, request.tenant_id)
        HMACTokenAuth.require_role(principal, (Role.EDITOR, Role.ADMIN))

        idem_payload = request.model_dump(mode="json", exclude={"idempotency_key"})
        req_hash, replayed = self._check_idempotency(
            tenant_id=request.tenant_id,
            idempotency_key=request.idempotency_key,
            request_payload=idem_payload,
        )
        if replayed is not None:
            return replayed

        with self._lock:
            existing = self.store.load_snapshot(request.tenant_id, request.document_id)
            if existing is None:
                raise ResourceNotFoundError(f"CRDT document '{request.document_id}' not found")
            ops = self.store.load_operations(request.tenant_id, request.document_id)
            state_vector = compute_state_vector(ops, base_vector=existing.state_vector)
            blocks = materialize_blocks(ops)
            lamport_clock = max(existing.lamport_clock, max((op.clock for op in ops), default=0), 1)
            compacted_ops: list[CRDTOperation] = []
            for block_id, block_state in blocks.items():
                if block_state.get("deleted"):
                    continue
                compacted_ops.append(
                    CRDTOperation(
                        op_id=f"__compact__:{block_id}:{lamport_clock}",
                        client_id="__compact__",
                        clock=lamport_clock,
                        kind=CRDTOperationKind.COMPACT,
                        block_id=block_id,
                        position=0,
                        content=str(block_state.get("content", "")),
                        attributes=dict(block_state.get("attributes", {})),
                    )
                )
            live_blocks = {bid: b for bid, b in blocks.items() if not b.get("deleted")}
            state_hash = compute_state_hash(live_blocks, state_vector)
            current_mode = RelayMode.PRIMARY_WS if self.relay.available else RelayMode.DEGRADED_SQLITE
            self._relay_mode = current_mode
            snapshot = CRDTSnapshot(
                snapshot_id=str(uuid4()),
                tenant_id=request.tenant_id,
                workspace_id=request.workspace_id,
                document_id=request.document_id,
                version=existing.version + 1,
                lamport_clock=lamport_clock,
                state_vector=state_vector,
                blocks=live_blocks,
                operation_count=len(compacted_ops),
                compacted=True,
                relay_mode=current_mode,
                state_hash=state_hash,
                updated_at=datetime.now(UTC).isoformat(),
                replayed=False,
            )
            self.store.replace_operations(request.tenant_id, request.document_id, compacted_ops)
            self.store.save_snapshot(snapshot)
            if request.idempotency_key and req_hash is not None:
                self.store.save_idempotency_record(
                    request.tenant_id,
                    request.idempotency_key,
                    req_hash,
                    snapshot.model_dump(mode="json"),
                )
            self._append_audit(
                tenant_id=request.tenant_id,
                document_id=request.document_id,
                actor=principal.subject,
                action=AuditAction.SNAPSHOT_COMPACTED,
                payload={"version": snapshot.version, "operation_count": snapshot.operation_count},
            )

        self.metrics.inc("crdt.snapshots.compacted")
        self._emit_event(
            subject=f"document/{request.document_id}",
            tenant_id=request.tenant_id,
            data={
                "action": AuditAction.SNAPSHOT_COMPACTED.value,
                "document_id": request.document_id,
                "version": snapshot.version,
                "operation_count": snapshot.operation_count,
            },
        )
        return snapshot

    def get_snapshot(self, principal: AuthPrincipal, tenant_id: str, document_id: str) -> CRDTSnapshot:
        HMACTokenAuth.authorize_tenant(principal, tenant_id)
        HMACTokenAuth.require_role(principal, (Role.VIEWER, Role.EDITOR, Role.ADMIN))
        snapshot = self.store.load_snapshot(tenant_id, document_id)
        if snapshot is None:
            raise ResourceNotFoundError(f"CRDT document '{document_id}' not found")
        return snapshot

    def list_snapshots(self, principal: AuthPrincipal, tenant_id: str) -> list[CRDTSnapshot]:
        HMACTokenAuth.authorize_tenant(principal, tenant_id)
        HMACTokenAuth.require_role(principal, (Role.VIEWER, Role.EDITOR, Role.ADMIN))
        return self.store.list_snapshots(tenant_id)

    def _evict_stale_presence(self, key: tuple[str, str], now_ms: int) -> None:
        editors = self._presence.get(key)
        if not editors:
            return
        stale_clients = [cid for cid, state in editors.items() if (now_ms - state.last_seen_ms) > self.presence_ttl_ms]
        for cid in stale_clients:
            editors.pop(cid, None)

    def update_presence(
        self,
        principal: AuthPrincipal,
        request: PresenceUpdateRequest,
        *,
        now_ms: int | None = None,
    ) -> PresenceSnapshotResponse:
        HMACTokenAuth.authorize_tenant(principal, request.tenant_id)
        HMACTokenAuth.require_role(principal, (Role.VIEWER, Role.EDITOR, Role.ADMIN))
        current_ms = int(time.time() * 1000) if now_ms is None else now_ms

        state = PresenceState(
            client_id=request.client_id,
            user_id=request.user_id,
            display_name=request.display_name,
            color=request.color,
            status=request.status,
            cursor=request.cursor,
            last_seen_ms=current_ms,
        )
        key = (request.tenant_id, request.document_id)
        with self._lock:
            doc_editors = self._presence.setdefault(key, {})
            if request.status == PresenceStatus.OFFLINE:
                doc_editors.pop(request.client_id, None)
            else:
                doc_editors[request.client_id] = state
            self._evict_stale_presence(key, current_ms)
            try:
                self.relay.publish_presence(
                    tenant_id=request.tenant_id,
                    document_id=request.document_id,
                    presence=None if request.status == PresenceStatus.OFFLINE else state,
                )
                self._relay_mode = RelayMode.PRIMARY_WS
            except RelayUnavailableError:
                self._relay_mode = RelayMode.DEGRADED_SQLITE
                self.metrics.inc("crdt.relay.degraded_fallbacks")
            editors = sorted(doc_editors.values(), key=lambda s: s.client_id)
            mode = self._relay_mode

        self.metrics.inc("crdt.presence.updates")
        self.metrics.set_gauge(f"crdt.presence.active.{request.document_id}", float(len(editors)))
        self._append_audit(
            tenant_id=request.tenant_id,
            document_id=request.document_id,
            actor=principal.subject,
            action=AuditAction.PRESENCE_UPDATED,
            payload={"client_id": request.client_id, "status": request.status.value},
        )
        self._emit_event(
            subject=f"presence/{request.document_id}",
            tenant_id=request.tenant_id,
            data={
                "action": AuditAction.PRESENCE_UPDATED.value,
                "document_id": request.document_id,
                "client_id": request.client_id,
                "active_count": len(editors),
            },
        )
        return PresenceSnapshotResponse(
            tenant_id=request.tenant_id,
            document_id=request.document_id,
            active_count=len(editors),
            editors=editors,
            relay_mode=mode,
        )

    def remove_presence(
        self,
        principal: AuthPrincipal,
        tenant_id: str,
        document_id: str,
        client_id: str,
        *,
        now_ms: int | None = None,
    ) -> PresenceSnapshotResponse:
        HMACTokenAuth.authorize_tenant(principal, tenant_id)
        HMACTokenAuth.require_role(principal, (Role.VIEWER, Role.EDITOR, Role.ADMIN))
        current_ms = int(time.time() * 1000) if now_ms is None else now_ms
        key = (tenant_id, document_id)
        with self._lock:
            doc_editors = self._presence.setdefault(key, {})
            doc_editors.pop(client_id, None)
            self._evict_stale_presence(key, current_ms)
            editors = sorted(doc_editors.values(), key=lambda s: s.client_id)
            mode = self._relay_mode
        self._append_audit(
            tenant_id=tenant_id,
            document_id=document_id,
            actor=principal.subject,
            action=AuditAction.PRESENCE_REMOVED,
            payload={"client_id": client_id},
        )
        return PresenceSnapshotResponse(
            tenant_id=tenant_id,
            document_id=document_id,
            active_count=len(editors),
            editors=editors,
            relay_mode=mode,
        )

    def get_presence(
        self,
        principal: AuthPrincipal,
        tenant_id: str,
        document_id: str,
        *,
        now_ms: int | None = None,
    ) -> PresenceSnapshotResponse:
        HMACTokenAuth.authorize_tenant(principal, tenant_id)
        HMACTokenAuth.require_role(principal, (Role.VIEWER, Role.EDITOR, Role.ADMIN))
        current_ms = int(time.time() * 1000) if now_ms is None else now_ms
        key = (tenant_id, document_id)
        with self._lock:
            self._evict_stale_presence(key, current_ms)
            editors = sorted(self._presence.get(key, {}).values(), key=lambda s: s.client_id)
            mode = self._relay_mode
        return PresenceSnapshotResponse(
            tenant_id=tenant_id,
            document_id=document_id,
            active_count=len(editors),
            editors=editors,
            relay_mode=mode,
        )

    def list_audit_entries(self, principal: AuthPrincipal, tenant_id: str) -> list[AuditEntry]:
        HMACTokenAuth.authorize_tenant(principal, tenant_id)
        HMACTokenAuth.require_role(principal, (Role.VIEWER, Role.EDITOR, Role.ADMIN))
        return self.store.load_audit_entries(tenant_id)

    def verify_audit_chain(self, principal: AuthPrincipal, tenant_id: str) -> AuditVerificationResult:
        HMACTokenAuth.authorize_tenant(principal, tenant_id)
        HMACTokenAuth.require_role(principal, (Role.VIEWER, Role.EDITOR, Role.ADMIN))
        entries = self.store.load_audit_entries(tenant_id)
        expected_prev = GENESIS_HASH
        for entry in entries:
            if entry.prev_hash != expected_prev:
                return AuditVerificationResult(
                    valid=False,
                    checked_entries=len(entries),
                    broken_at_seq=entry.seq,
                    reason="prev_hash_mismatch",
                    head_hash=expected_prev,
                )
            recomputed = _compute_audit_entry_hash(
                seq=entry.seq,
                entry_id=entry.entry_id,
                tenant_id=entry.tenant_id,
                document_id=entry.document_id,
                actor=entry.actor,
                action=entry.action,
                payload_hash=entry.payload_hash,
                prev_hash=entry.prev_hash,
                timestamp=entry.timestamp,
            )
            if recomputed != entry.entry_hash:
                return AuditVerificationResult(
                    valid=False,
                    checked_entries=len(entries),
                    broken_at_seq=entry.seq,
                    reason="entry_hash_tampered",
                    head_hash=expected_prev,
                )
            expected_prev = entry.entry_hash
        return AuditVerificationResult(
            valid=True,
            checked_entries=len(entries),
            broken_at_seq=None,
            reason=None,
            head_hash=expected_prev,
        )

    def run_propagation_benchmark(
        self,
        principal: AuthPrincipal,
        request: PropagationBenchmarkRequest,
    ) -> PropagationBenchmarkResult:
        HMACTokenAuth.authorize_tenant(principal, request.tenant_id)
        HMACTokenAuth.require_role(principal, (Role.EDITOR, Role.ADMIN))

        editor_ids = [f"bench-editor-{idx:02d}" for idx in range(request.concurrent_editors)]
        replica_logs: dict[str, dict[str, CRDTOperation]] = {cid: {} for cid in editor_ids}
        latencies_ms: list[float] = []
        total_deliveries = 0
        relay_was_available = self.relay.available

        def _make_callback(receiver_id: str) -> Any:
            def _on_delta(doc_id: str, ops: list[CRDTOperation], sv: dict[str, int]) -> None:
                _ = (doc_id, sv)
                local = replica_logs[receiver_id]
                for incoming in ops:
                    local[incoming.op_id] = incoming

            return _on_delta

        for cid in editor_ids:
            self.relay.register_subscriber(
                tenant_id=request.tenant_id,
                document_id=request.document_id,
                client_id=cid,
                callback=_make_callback(cid),
            )

        try:
            merged_all: dict[str, CRDTOperation] = {}
            global_clock = 0
            for edit_round in range(1, request.edits_per_editor + 1):
                for idx, cid in enumerate(editor_ids):
                    global_clock += 1
                    op = CRDTOperation(
                        op_id=f"{cid}:{global_clock}",
                        client_id=cid,
                        clock=global_clock,
                        kind=CRDTOperationKind.INSERT,
                        block_id=f"block-{idx % 5}",
                        position=0,
                        content=f"[{cid}:r{edit_round}]",
                    )
                    t0 = time.perf_counter()
                    replica_logs[cid][op.op_id] = op
                    merged_all[op.op_id] = op
                    sv = {cid: global_clock}
                    if relay_was_available:
                        delivered = self.relay.broadcast_delta(
                            tenant_id=request.tenant_id,
                            document_id=request.document_id,
                            sender_client_id=cid,
                            operations=[op],
                            state_vector=sv,
                        )
                    else:
                        delivered = 0
                        for peer_id in editor_ids:
                            if peer_id != cid:
                                replica_logs[peer_id][op.op_id] = op
                                delivered += 1
                    elapsed_ms = (time.perf_counter() - t0) * 1000.0
                    latencies_ms.append(elapsed_ms)
                    total_deliveries += delivered

            hashes: set[str] = set()
            for cid in editor_ids:
                ordered_ops = sorted(replica_logs[cid].values(), key=_op_sort_key)
                sv = compute_state_vector(ordered_ops)
                blocks = materialize_blocks(ordered_ops)
                hashes.add(compute_state_hash(blocks, sv))

            converged = len(hashes) == 1
            final_hash = next(iter(hashes)) if hashes else GENESIS_HASH
        finally:
            for cid in editor_ids:
                self.relay.unregister_subscriber(
                    tenant_id=request.tenant_id,
                    document_id=request.document_id,
                    client_id=cid,
                )

        p50_ms = _percentile(latencies_ms, 50.0)
        p95_ms = _percentile(latencies_ms, 95.0)
        p99_ms = _percentile(latencies_ms, 99.0)
        max_ms = round(max(latencies_ms), 4) if latencies_ms else 0.0
        sla_met = p95_ms < SLA_PROPAGATION_P95_MS

        self.metrics.inc("crdt.benchmarks.executed")
        self.metrics.observe_ms("crdt.propagation.p95", p95_ms)
        self.metrics.set_gauge("crdt.propagation.last_p95_ms", p95_ms)

        self._append_audit(
            tenant_id=request.tenant_id,
            document_id=request.document_id,
            actor=principal.subject,
            action=AuditAction.BENCHMARK_EXECUTED,
            payload={
                "concurrent_editors": request.concurrent_editors,
                "p95_ms": p95_ms,
                "sla_met": sla_met,
                "converged": converged,
            },
        )
        return PropagationBenchmarkResult(
            document_id=request.document_id,
            concurrent_editors=request.concurrent_editors,
            total_edits=len(latencies_ms),
            total_deliveries=total_deliveries,
            p50_ms=p50_ms,
            p95_ms=p95_ms,
            p99_ms=p99_ms,
            max_ms=max_ms,
            sla_target_ms=SLA_PROPAGATION_P95_MS,
            sla_met=sla_met,
            converged=converged,
            final_state_hash=final_hash,
        )

    def get_metrics(self, principal: AuthPrincipal) -> MetricsSnapshot:
        HMACTokenAuth.require_role(principal, (Role.VIEWER, Role.EDITOR, Role.ADMIN))
        return self.metrics.snapshot(self.relay_mode)

    def stream_events(
        self,
        principal: AuthPrincipal,
        tenant_id: str,
        *,
        document_id: str | None = None,
    ) -> list[CloudEventEnvelope]:
        HMACTokenAuth.authorize_tenant(principal, tenant_id)
        HMACTokenAuth.require_role(principal, (Role.VIEWER, Role.EDITOR, Role.ADMIN))
        with self._lock:
            events = [ev for ev in self._events if ev.tenant_id == tenant_id]
        if document_id is not None:
            events = [ev for ev in events if ev.data.get("document_id") == document_id]
        return events
