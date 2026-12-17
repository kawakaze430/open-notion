from __future__ import annotations

import json
import time
import hashlib
import sqlite3
import threading
from collections import OrderedDict
from typing import Any
from uuid import uuid4

from .contracts import (
    AUDIT_LEDGER_TABLE,
    CONTRACT_ID,
    AuditAction,
    BackendHealthState,
    RebacCheckRequest,
    RebacCheckResponse,
    RebacDecision,
    RebacPermission,
    RebacUnavailableFailClosedError,
    utc_now_iso,
)
from .r08_zero_knowledge_e2ee_sensitive_vault_mode_schema import (
    AuditLedgerEntry,
    AuditVerificationReport,
    RebacRelationshipTuple,
    VaultEnvelopeRecord,
)

RELATION_PERMISSION_MAP: dict[str, frozenset[RebacPermission]] = {
    "owner": frozenset(
        {
            RebacPermission.VAULT_READ,
            RebacPermission.VAULT_WRITE,
            RebacPermission.VAULT_ROTATE,
            RebacPermission.VAULT_AUDIT,
            RebacPermission.VAULT_ADMIN,
        }
    ),
    "editor": frozenset(
        {
            RebacPermission.VAULT_READ,
            RebacPermission.VAULT_WRITE,
            RebacPermission.VAULT_ROTATE,
        }
    ),
    "viewer": frozenset({RebacPermission.VAULT_READ}),
    "auditor": frozenset({RebacPermission.VAULT_AUDIT}),
}


def compute_tenant_genesis_hash(tenant_id: str) -> str:
    """Compute the deterministic genesis hash for a tenant's audit ledger chain."""
    return hashlib.sha256(f"genesis:{AUDIT_LEDGER_TABLE}:{tenant_id}".encode()).hexdigest()


def compute_audit_entry_hash(
    *,
    prev_hash: str,
    event_id: str,
    tenant_id: str,
    vault_id: str,
    entry_id: str | None,
    actor_id: str,
    action: str,
    decision: str,
    details_json: str,
    created_at: str,
) -> str:
    """Compute the canonical SHA-256 hash linking an audit ledger row to prev_hash."""
    canonical = json.dumps(
        {
            "prev_hash": prev_hash,
            "event_id": event_id,
            "tenant_id": tenant_id,
            "vault_id": vault_id,
            "entry_id": entry_id,
            "actor_id": actor_id,
            "action": action,
            "decision": decision,
            "details_json": details_json,
            "created_at": created_at,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class ZanzibarRebacThinAdapter:
    """Thin adapter for contracts.auth.rebac.grpc.v1 with sub-6ms P99 cached ReBAC decisions.

    Enforces strict tenant-scoped Zanzibar graph evaluation and fail-closed semantics
    whenever the underlying ReBAC backend is unreachable.
    """

    def __init__(
        self,
        *,
        cache_ttl_seconds: float = 30.0,
        max_cache_entries: int = 4096,
    ) -> None:
        self._lock = threading.RLock()
        self._cache_ttl_seconds = cache_ttl_seconds
        self._max_cache_entries = max_cache_entries
        self._backend_available = True
        self._consistency_revision = 1
        # (tenant_id, object_type, object_id, subject_id) -> set[relation]
        self._tuples: dict[tuple[str, str, str, str], set[str]] = {}
        # (tenant_id, subject_id) -> set[group_id] for group#member indirection
        self._group_memberships: dict[tuple[str, str], set[str]] = {}
        # Cache key: (tenant_id, subject_id, object_type, object_id, permission, token)
        self._cache: OrderedDict[tuple[str, str, str, str, str, str], tuple[bool, str, float]] = OrderedDict()

        self.checks_total = 0
        self.cache_hits = 0
        self.cache_misses = 0
        self.fail_closed_denials = 0
        self._cached_latencies_ms: list[float] = []

    @property
    def backend_state(self) -> BackendHealthState:
        with self._lock:
            return BackendHealthState.HEALTHY if self._backend_available else BackendHealthState.DEGRADED_FAIL_CLOSED

    @property
    def consistency_token(self) -> str:
        with self._lock:
            return f"zed-{self._consistency_revision}"

    def set_backend_available(self, available: bool) -> None:
        """Toggle backend reachability to test degraded fail-closed behavior."""
        with self._lock:
            self._backend_available = available
            if not available:
                self._cache.clear()

    def write_tuple(self, tuple_record: RebacRelationshipTuple) -> str:
        with self._lock:
            key = (
                tuple_record.tenant_id,
                tuple_record.object_type,
                tuple_record.object_id,
                tuple_record.subject_id,
            )
            self._tuples.setdefault(key, set()).add(tuple_record.relation)
            if tuple_record.object_type == "group" and tuple_record.relation == "member":
                self._group_memberships.setdefault((tuple_record.tenant_id, tuple_record.subject_id), set()).add(
                    f"group:{tuple_record.object_id}"
                )
            self._consistency_revision += 1
            self._cache.clear()
            return f"zed-{self._consistency_revision}"

    def delete_tuple(self, tuple_record: RebacRelationshipTuple) -> str:
        with self._lock:
            key = (
                tuple_record.tenant_id,
                tuple_record.object_type,
                tuple_record.object_id,
                tuple_record.subject_id,
            )
            relations = self._tuples.get(key)
            if relations is not None:
                relations.discard(tuple_record.relation)
                if not relations:
                    del self._tuples[key]
            if tuple_record.object_type == "group" and tuple_record.relation == "member":
                groups = self._group_memberships.get((tuple_record.tenant_id, tuple_record.subject_id))
                if groups is not None:
                    groups.discard(f"group:{tuple_record.object_id}")
            self._consistency_revision += 1
            self._cache.clear()
            return f"zed-{self._consistency_revision}"

    def _evaluate_graph(self, request: RebacCheckRequest) -> tuple[bool, str]:
        direct_relations = self._tuples.get(
            (request.tenant_id, request.object_type, request.object_id, request.subject_id),
            set(),
        )
        for relation in direct_relations:
            if request.permission in RELATION_PERMISSION_MAP.get(relation, frozenset()):
                return True, f"direct:{relation}"

        # Wildcard vault-level admin/auditor grant within the same tenant
        wildcard_relations = self._tuples.get(
            (request.tenant_id, request.object_type, "*", request.subject_id),
            set(),
        )
        for relation in wildcard_relations:
            if request.permission in RELATION_PERMISSION_MAP.get(relation, frozenset()):
                return True, f"tenant_wildcard:{relation}"

        # One-hop Zanzibar group membership indirection
        groups = self._group_memberships.get((request.tenant_id, request.subject_id), set())
        for group_ref in groups:
            group_relations = self._tuples.get(
                (request.tenant_id, request.object_type, request.object_id, group_ref),
                set(),
            )
            for relation in group_relations:
                if request.permission in RELATION_PERMISSION_MAP.get(relation, frozenset()):
                    return True, f"group:{group_ref}:{relation}"

        return False, "no_matching_zanzibar_tuple"

    def check_permission(self, request: RebacCheckRequest) -> RebacCheckResponse:
        start_ns = time.perf_counter_ns()
        with self._lock:
            self.checks_total += 1
            if not self._backend_available:
                self.fail_closed_denials += 1
                raise RebacUnavailableFailClosedError(
                    f"ReBAC backend ({CONTRACT_ID}) is unreachable; vault access denied fail-closed"
                )

            effective_token = request.consistency_token or f"zed-{self._consistency_revision}"
            cache_key = (
                request.tenant_id,
                request.subject_id,
                request.object_type,
                request.object_id,
                request.permission.value,
                effective_token,
            )
            now_mono = time.monotonic()
            cached_entry = self._cache.get(cache_key)
            if cached_entry is not None:
                allowed, reason, expires_at = cached_entry
                if now_mono < expires_at:
                    self._cache.move_to_end(cache_key)
                    self.cache_hits += 1
                    latency_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
                    self._cached_latencies_ms.append(latency_ms)
                    return RebacCheckResponse(
                        decision=RebacDecision.ALLOW if allowed else RebacDecision.DENY,
                        allowed=allowed,
                        cached=True,
                        latency_ms=round(latency_ms, 4),
                        consistency_token=effective_token,
                        reason=f"cached:{reason}",
                    )
                del self._cache[cache_key]

            self.cache_misses += 1
            allowed, reason = self._evaluate_graph(request)
            self._cache[cache_key] = (allowed, reason, now_mono + self._cache_ttl_seconds)
            if len(self._cache) > self._max_cache_entries:
                self._cache.popitem(last=False)

            latency_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            return RebacCheckResponse(
                decision=RebacDecision.ALLOW if allowed else RebacDecision.DENY,
                allowed=allowed,
                cached=False,
                latency_ms=round(latency_ms, 4),
                consistency_token=effective_token,
                reason=reason,
            )

    def get_cached_latency_percentiles(self) -> tuple[float, float]:
        with self._lock:
            if not self._cached_latencies_ms:
                return 0.0, 0.0
            ordered = sorted(self._cached_latencies_ms)
            n = len(ordered)
            p50 = ordered[int(0.50 * (n - 1))]
            p99 = ordered[int(0.99 * (n - 1))]
            return round(p50, 4), round(p99, 4)


class SQLiteFallbackStateStore:
    """Thread-safe SQLite persistence store for vault envelopes, idempotency, and audit ledger.

    Uses table `open_notion_security_audit_ledger_f18` for the tamper-evident SHA-256
    hash-chained security audit ledger.
    """

    def __init__(self, db_path: str = ":memory:") -> None:
        self._db_path = db_path
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._initialize_schema()

    @property
    def db_path(self) -> str:
        return self._db_path

    def _initialize_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                f"""
                CREATE TABLE IF NOT EXISTS {AUDIT_LEDGER_TABLE} (
                    seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    tenant_id TEXT NOT NULL,
                    vault_id TEXT NOT NULL,
                    entry_id TEXT,
                    actor_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_audit_ledger_f18_tenant_seq
                    ON {AUDIT_LEDGER_TABLE} (tenant_id, seq_id);

                CREATE TABLE IF NOT EXISTS open_notion_e2ee_vault_envelopes_f18 (
                    entry_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    vault_id TEXT NOT NULL,
                    resource_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    record_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_vault_envelopes_f18_tenant_vault
                    ON open_notion_e2ee_vault_envelopes_f18 (tenant_id, vault_id);

                CREATE TABLE IF NOT EXISTS open_notion_e2ee_idempotency_f18 (
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    request_fingerprint TEXT NOT NULL,
                    entry_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, idempotency_key)
                );
                """
            )
            self._conn.commit()

    def append_audit_entry(
        self,
        *,
        tenant_id: str,
        vault_id: str,
        actor_id: str,
        action: AuditAction,
        decision: str,
        details: dict[str, Any] | None = None,
        entry_id: str | None = None,
    ) -> AuditLedgerEntry:
        with self._lock:
            row = self._conn.execute(
                f"SELECT entry_hash FROM {AUDIT_LEDGER_TABLE} WHERE tenant_id = ? ORDER BY seq_id DESC LIMIT 1",
                (tenant_id,),
            ).fetchone()
            prev_hash = str(row["entry_hash"]) if row is not None else compute_tenant_genesis_hash(tenant_id)
            event_id = str(uuid4())
            created_at = utc_now_iso()
            details_json = json.dumps(details or {}, sort_keys=True, separators=(",", ":"))
            entry_hash = compute_audit_entry_hash(
                prev_hash=prev_hash,
                event_id=event_id,
                tenant_id=tenant_id,
                vault_id=vault_id,
                entry_id=entry_id,
                actor_id=actor_id,
                action=action.value,
                decision=decision,
                details_json=details_json,
                created_at=created_at,
            )
            cursor = self._conn.execute(
                f"""
                INSERT INTO {AUDIT_LEDGER_TABLE} (
                    event_id, tenant_id, vault_id, entry_id, actor_id,
                    action, decision, details_json, created_at, prev_hash, entry_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    tenant_id,
                    vault_id,
                    entry_id,
                    actor_id,
                    action.value,
                    decision,
                    details_json,
                    created_at,
                    prev_hash,
                    entry_hash,
                ),
            )
            self._conn.commit()
            seq_id = int(cursor.lastrowid or 0)
            return AuditLedgerEntry(
                seq_id=seq_id,
                event_id=event_id,
                tenant_id=tenant_id,
                vault_id=vault_id,
                entry_id=entry_id,
                actor_id=actor_id,
                action=action,
                decision=decision,
                details_json=details_json,
                created_at=created_at,
                prev_hash=prev_hash,
                entry_hash=entry_hash,
            )

    def list_audit_entries(self, tenant_id: str, *, limit: int = 100) -> list[AuditLedgerEntry]:
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT seq_id, event_id, tenant_id, vault_id, entry_id, actor_id,
                       action, decision, details_json, created_at, prev_hash, entry_hash
                FROM {AUDIT_LEDGER_TABLE}
                WHERE tenant_id = ?
                ORDER BY seq_id ASC
                LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
            return [
                AuditLedgerEntry(
                    seq_id=int(row["seq_id"]),
                    event_id=str(row["event_id"]),
                    tenant_id=str(row["tenant_id"]),
                    vault_id=str(row["vault_id"]),
                    entry_id=str(row["entry_id"]) if row["entry_id"] is not None else None,
                    actor_id=str(row["actor_id"]),
                    action=AuditAction(str(row["action"])),
                    decision=str(row["decision"]),
                    details_json=str(row["details_json"]),
                    created_at=str(row["created_at"]),
                    prev_hash=str(row["prev_hash"]),
                    entry_hash=str(row["entry_hash"]),
                )
                for row in rows
            ]

    def count_audit_entries(self, tenant_id: str | None = None) -> int:
        with self._lock:
            if tenant_id is None:
                row = self._conn.execute(f"SELECT COUNT(*) AS cnt FROM {AUDIT_LEDGER_TABLE}").fetchone()
            else:
                row = self._conn.execute(
                    f"SELECT COUNT(*) AS cnt FROM {AUDIT_LEDGER_TABLE} WHERE tenant_id = ?",
                    (tenant_id,),
                ).fetchone()
            return int(row["cnt"]) if row is not None else 0

    def verify_audit_chain(self, tenant_id: str) -> AuditVerificationReport:
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT seq_id, event_id, tenant_id, vault_id, entry_id, actor_id,
                       action, decision, details_json, created_at, prev_hash, entry_hash
                FROM {AUDIT_LEDGER_TABLE}
                WHERE tenant_id = ?
                ORDER BY seq_id ASC
                """,
                (tenant_id,),
            ).fetchall()

            expected_prev = compute_tenant_genesis_hash(tenant_id)
            head_hash = expected_prev
            for row in rows:
                seq_id = int(row["seq_id"])
                stored_prev = str(row["prev_hash"])
                if stored_prev != expected_prev:
                    return AuditVerificationReport(
                        tenant_id=tenant_id,
                        total_entries=len(rows),
                        valid=False,
                        first_corrupted_seq_id=seq_id,
                        failure_reason=f"prev_hash mismatch at seq_id={seq_id}",
                        head_hash=head_hash,
                        verified_at=utc_now_iso(),
                    )
                recomputed = compute_audit_entry_hash(
                    prev_hash=stored_prev,
                    event_id=str(row["event_id"]),
                    tenant_id=str(row["tenant_id"]),
                    vault_id=str(row["vault_id"]),
                    entry_id=str(row["entry_id"]) if row["entry_id"] is not None else None,
                    actor_id=str(row["actor_id"]),
                    action=str(row["action"]),
                    decision=str(row["decision"]),
                    details_json=str(row["details_json"]),
                    created_at=str(row["created_at"]),
                )
                stored_hash = str(row["entry_hash"])
                if recomputed != stored_hash:
                    return AuditVerificationReport(
                        tenant_id=tenant_id,
                        total_entries=len(rows),
                        valid=False,
                        first_corrupted_seq_id=seq_id,
                        failure_reason=f"entry_hash tamper detected at seq_id={seq_id}",
                        head_hash=head_hash,
                        verified_at=utc_now_iso(),
                    )
                expected_prev = stored_hash
                head_hash = stored_hash

            return AuditVerificationReport(
                tenant_id=tenant_id,
                total_entries=len(rows),
                valid=True,
                first_corrupted_seq_id=None,
                failure_reason=None,
                head_hash=head_hash,
                verified_at=utc_now_iso(),
            )

    def save_vault_envelope(self, record: VaultEnvelopeRecord) -> None:
        with self._lock:
            record_json = record.model_dump_json()
            self._conn.execute(
                """
                INSERT INTO open_notion_e2ee_vault_envelopes_f18 (
                    entry_id, tenant_id, vault_id, resource_id, status,
                    record_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(entry_id) DO UPDATE SET
                    status = excluded.status,
                    record_json = excluded.record_json,
                    updated_at = excluded.updated_at
                """,
                (
                    record.entry_id,
                    record.tenant_id,
                    record.vault_id,
                    record.resource_id,
                    record.status.value,
                    record_json,
                    record.created_at,
                    record.updated_at,
                ),
            )
            self._conn.commit()

    def get_vault_envelope(self, entry_id: str) -> VaultEnvelopeRecord | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT record_json FROM open_notion_e2ee_vault_envelopes_f18 WHERE entry_id = ?",
                (entry_id,),
            ).fetchone()
            if row is None:
                return None
            return VaultEnvelopeRecord.model_validate_json(str(row["record_json"]))

    def list_vault_envelopes(self, tenant_id: str, *, vault_id: str | None = None) -> list[VaultEnvelopeRecord]:
        with self._lock:
            if vault_id is not None:
                rows = self._conn.execute(
                    """
                    SELECT record_json FROM open_notion_e2ee_vault_envelopes_f18
                    WHERE tenant_id = ? AND vault_id = ?
                    ORDER BY created_at ASC
                    """,
                    (tenant_id, vault_id),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT record_json FROM open_notion_e2ee_vault_envelopes_f18
                    WHERE tenant_id = ?
                    ORDER BY created_at ASC
                    """,
                    (tenant_id,),
                ).fetchall()
            return [VaultEnvelopeRecord.model_validate_json(str(row["record_json"])) for row in rows]

    def get_idempotency_record(self, tenant_id: str, idempotency_key: str) -> tuple[str, str] | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT request_fingerprint, entry_id
                FROM open_notion_e2ee_idempotency_f18
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
            if row is None:
                return None
            return str(row["request_fingerprint"]), str(row["entry_id"])

    def save_idempotency_record(
        self,
        tenant_id: str,
        idempotency_key: str,
        request_fingerprint: str,
        entry_id: str,
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO open_notion_e2ee_idempotency_f18 (
                    tenant_id, idempotency_key, request_fingerprint, entry_id, created_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (tenant_id, idempotency_key, request_fingerprint, entry_id, utc_now_iso()),
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()
