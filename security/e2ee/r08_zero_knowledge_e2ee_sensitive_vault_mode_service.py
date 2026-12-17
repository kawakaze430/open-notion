from __future__ import annotations

import json
import base64
import hashlib
import threading
from collections import deque
from typing import Any
from uuid import uuid4

from .auth import AuthPrincipal, HmacBearerAuthenticator
from .contracts import (
    FEATURE_ID,
    REBAC_CACHED_P99_SLA_MS,
    AuditAction,
    CloudEventEnvelope,
    IdempotencyConflictError,
    OtelMetricsSnapshot,
    RebacCheckRequest,
    RebacCheckResponse,
    RebacPermission,
    RebacPermissionDeniedError,
    RebacUnavailableFailClosedError,
    TenantIsolationError,
    VaultEntryStatus,
    VaultNotFoundError,
    ZeroKnowledgeViolationError,
    utc_now_iso,
)
from .r08_zero_knowledge_e2ee_sensitive_vault_mode_adapter import SQLiteFallbackStateStore, ZanzibarRebacThinAdapter
from .r08_zero_knowledge_e2ee_sensitive_vault_mode_schema import (
    AuditVerificationReport,
    VaultEnvelopeRecord,
    VaultRotateKeyRequest,
    VaultSealRequest,
)


def _compute_request_fingerprint(request: VaultSealRequest) -> str:
    canonical = json.dumps(request.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def format_cloudevent_sse(event: CloudEventEnvelope) -> str:
    """Serialize a CloudEvent 1.0 envelope into a Server-Sent Events frame."""
    payload = event.model_dump_json()
    return f"id: {event.id}\nevent: {event.type}\ndata: {payload}\n\n"


class ZeroKnowledgeVaultService:
    """Core service for R07-F18 (R08 Zero-Knowledge E2EE Sensitive Vault Mode)."""

    def __init__(
        self,
        *,
        authenticator: HmacBearerAuthenticator | None = None,
        rebac_adapter: ZanzibarRebacThinAdapter | None = None,
        state_store: SQLiteFallbackStateStore | None = None,
        max_event_buffer: int = 256,
    ) -> None:
        self.authenticator = authenticator or HmacBearerAuthenticator()
        self.rebac_adapter = rebac_adapter or ZanzibarRebacThinAdapter()
        self.state_store = state_store or SQLiteFallbackStateStore(":memory:")

        self._metrics_lock = threading.RLock()
        self._vault_entries_sealed = 0
        self._vault_entries_accessed = 0
        self._plaintext_rejections = 0
        self._idempotency_replays = 0
        self._idempotency_conflicts = 0
        self._tenant_idor_blocks = 0
        self._events: deque[CloudEventEnvelope] = deque(maxlen=max_event_buffer)

    def _emit_event(self, *, tenant_id: str, subject: str, data: dict[str, Any]) -> CloudEventEnvelope:
        event = CloudEventEnvelope(tenantid=tenant_id, subject=subject, data=data)
        with self._metrics_lock:
            self._events.append(event)
        return event

    def _enforce_tenant_or_audit(self, principal: AuthPrincipal, target_tenant_id: str, vault_id: str) -> None:
        try:
            self.authenticator.enforce_tenant_boundary(principal, target_tenant_id)
        except TenantIsolationError:
            with self._metrics_lock:
                self._tenant_idor_blocks += 1
            self.state_store.append_audit_entry(
                tenant_id=principal.tenant_id,
                vault_id=vault_id,
                actor_id=principal.subject_id,
                action=AuditAction.TENANT_IDOR_BLOCKED,
                decision="deny",
                details={"target_tenant_id": target_tenant_id},
            )
            raise

    def _authorize_vault_action(
        self,
        principal: AuthPrincipal,
        *,
        vault_id: str,
        permission: RebacPermission,
        entry_id: str | None = None,
    ) -> RebacCheckResponse:
        if not self.authenticator.has_rbac_permission(principal, permission):
            self.state_store.append_audit_entry(
                tenant_id=principal.tenant_id,
                vault_id=vault_id,
                entry_id=entry_id,
                actor_id=principal.subject_id,
                action=AuditAction.REBAC_DENIED,
                decision="deny",
                details={"reason": "rbac_role_missing_permission", "permission": permission.value},
            )
            raise RebacPermissionDeniedError(
                f"Principal '{principal.subject_id}' lacks RBAC permission '{permission.value}'"
            )

        check_req = RebacCheckRequest(
            tenant_id=principal.tenant_id,
            subject_id=principal.subject_id,
            object_type="e2ee_vault",
            object_id=vault_id,
            permission=permission,
        )
        try:
            rebac_res = self.rebac_adapter.check_permission(check_req)
        except RebacUnavailableFailClosedError:
            self.state_store.append_audit_entry(
                tenant_id=principal.tenant_id,
                vault_id=vault_id,
                entry_id=entry_id,
                actor_id=principal.subject_id,
                action=AuditAction.REBAC_FAIL_CLOSED,
                decision="deny_fail_closed",
                details={"permission": permission.value},
            )
            raise

        if not rebac_res.allowed:
            self.state_store.append_audit_entry(
                tenant_id=principal.tenant_id,
                vault_id=vault_id,
                entry_id=entry_id,
                actor_id=principal.subject_id,
                action=AuditAction.REBAC_DENIED,
                decision="deny",
                details={"permission": permission.value, "reason": rebac_res.reason},
            )
            raise RebacPermissionDeniedError(
                f"Zanzibar ReBAC denied '{permission.value}' on vault '{vault_id}' ({rebac_res.reason})"
            )
        return rebac_res

    def record_plaintext_rejection(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        reason: str,
        vault_id: str = "unknown",
    ) -> None:
        """Record a zero-knowledge rejection without ever persisting the rejected payload."""
        with self._metrics_lock:
            self._plaintext_rejections += 1
        self.state_store.append_audit_entry(
            tenant_id=tenant_id,
            vault_id=vault_id,
            actor_id=actor_id,
            action=AuditAction.PLAINTEXT_REJECTED,
            decision="reject",
            details={"reason": reason},
        )

    def seal_vault_entry(
        self,
        principal: AuthPrincipal,
        request: VaultSealRequest,
        *,
        idempotency_key: str | None = None,
    ) -> tuple[VaultEnvelopeRecord, CloudEventEnvelope]:
        self._enforce_tenant_or_audit(principal, request.tenant_id, request.vault_id)
        self._authorize_vault_action(principal, vault_id=request.vault_id, permission=RebacPermission.VAULT_WRITE)

        fingerprint = _compute_request_fingerprint(request)
        normalized_idem = idempotency_key.strip() if idempotency_key and idempotency_key.strip() else None

        if normalized_idem is not None:
            existing = self.state_store.get_idempotency_record(principal.tenant_id, normalized_idem)
            if existing is not None:
                stored_fingerprint, existing_entry_id = existing
                if stored_fingerprint != fingerprint:
                    with self._metrics_lock:
                        self._idempotency_conflicts += 1
                    raise IdempotencyConflictError(
                        f"Idempotency-Key '{normalized_idem}' was already used with a different payload"
                    )
                cached_record = self.state_store.get_vault_envelope(existing_entry_id)
                if cached_record is None:
                    raise VaultNotFoundError(f"Cached idempotent vault entry '{existing_entry_id}' not found")
                replayed_record = cached_record.model_copy(update={"replayed": True})
                with self._metrics_lock:
                    self._idempotency_replays += 1
                event = self._emit_event(
                    tenant_id=principal.tenant_id,
                    subject=f"vault/{replayed_record.vault_id}/entry/{replayed_record.entry_id}",
                    data={
                        "action": "vault.sealed.replayed",
                        "entry_id": replayed_record.entry_id,
                        "vault_id": replayed_record.vault_id,
                        "replayed": True,
                        "feature_id": FEATURE_ID,
                    },
                )
                return replayed_record, event

        ciphertext_bytes = base64.b64decode(request.ciphertext_b64, validate=True)
        ciphertext_sha256 = hashlib.sha256(ciphertext_bytes).hexdigest()
        entry_id = f"zkv_{uuid4().hex}"
        now_iso = utc_now_iso()

        audit_entry = self.state_store.append_audit_entry(
            tenant_id=principal.tenant_id,
            vault_id=request.vault_id,
            entry_id=entry_id,
            actor_id=principal.subject_id,
            action=AuditAction.VAULT_SEALED,
            decision="allow",
            details={
                "resource_id": request.resource_id,
                "cipher_algorithm": request.cipher_algorithm.value,
                "key_id": request.wrapped_dek.key_id,
                "key_version": request.wrapped_dek.key_version,
                "ciphertext_sha256": ciphertext_sha256,
            },
        )

        record = VaultEnvelopeRecord(
            entry_id=entry_id,
            tenant_id=principal.tenant_id,
            vault_id=request.vault_id,
            resource_id=request.resource_id,
            status=VaultEntryStatus.ACTIVE,
            cipher_algorithm=request.cipher_algorithm,
            ciphertext_b64=request.ciphertext_b64,
            iv_nonce_b64=request.iv_nonce_b64,
            aad_sha256=request.aad_sha256,
            ciphertext_sha256=ciphertext_sha256,
            wrapped_dek=request.wrapped_dek,
            zero_knowledge_verified=True,
            server_key_custody=False,
            classification_tag=request.classification_tag,
            metadata_labels=request.metadata_labels,
            created_by=principal.subject_id,
            created_at=now_iso,
            updated_at=now_iso,
            idempotency_key=normalized_idem,
            audit_chain_hash=audit_entry.entry_hash,
            replayed=False,
        )
        self.state_store.save_vault_envelope(record)
        if normalized_idem is not None:
            self.state_store.save_idempotency_record(principal.tenant_id, normalized_idem, fingerprint, entry_id)

        with self._metrics_lock:
            self._vault_entries_sealed += 1

        event = self._emit_event(
            tenant_id=principal.tenant_id,
            subject=f"vault/{record.vault_id}/entry/{record.entry_id}",
            data={
                "action": AuditAction.VAULT_SEALED.value,
                "entry_id": record.entry_id,
                "vault_id": record.vault_id,
                "cipher_algorithm": record.cipher_algorithm.value,
                "key_version": record.wrapped_dek.key_version,
                "audit_chain_hash": record.audit_chain_hash,
                "feature_id": FEATURE_ID,
            },
        )
        return record, event

    def get_vault_entry(self, principal: AuthPrincipal, entry_id: str) -> VaultEnvelopeRecord:
        record = self.state_store.get_vault_envelope(entry_id)
        if record is None:
            raise VaultNotFoundError(f"Vault entry '{entry_id}' not found")

        self._enforce_tenant_or_audit(principal, record.tenant_id, record.vault_id)
        self._authorize_vault_action(
            principal,
            vault_id=record.vault_id,
            permission=RebacPermission.VAULT_READ,
            entry_id=entry_id,
        )

        self.state_store.append_audit_entry(
            tenant_id=principal.tenant_id,
            vault_id=record.vault_id,
            entry_id=record.entry_id,
            actor_id=principal.subject_id,
            action=AuditAction.VAULT_ACCESSED,
            decision="allow",
            details={"status": record.status.value},
        )
        with self._metrics_lock:
            self._vault_entries_accessed += 1
        return record

    def list_vault_entries(self, principal: AuthPrincipal, *, vault_id: str | None = None) -> list[VaultEnvelopeRecord]:
        if vault_id is not None:
            self._authorize_vault_action(principal, vault_id=vault_id, permission=RebacPermission.VAULT_READ)
            return self.state_store.list_vault_envelopes(principal.tenant_id, vault_id=vault_id)

        # Ensure ReBAC backend is reachable even if tenant currently has 0 entries (fail-closed).
        self._authorize_vault_action(principal, vault_id="*", permission=RebacPermission.VAULT_READ)
        return self.state_store.list_vault_envelopes(principal.tenant_id)

    def rotate_vault_key(
        self,
        principal: AuthPrincipal,
        entry_id: str,
        request: VaultRotateKeyRequest,
    ) -> tuple[VaultEnvelopeRecord, CloudEventEnvelope]:
        record = self.state_store.get_vault_envelope(entry_id)
        if record is None:
            raise VaultNotFoundError(f"Vault entry '{entry_id}' not found")

        self._enforce_tenant_or_audit(principal, request.tenant_id, record.vault_id)
        self._enforce_tenant_or_audit(principal, record.tenant_id, record.vault_id)
        self._authorize_vault_action(
            principal,
            vault_id=record.vault_id,
            permission=RebacPermission.VAULT_ROTATE,
            entry_id=entry_id,
        )

        if request.wrapped_dek.key_version <= record.wrapped_dek.key_version:
            raise ZeroKnowledgeViolationError(
                f"New wrapped_dek.key_version ({request.wrapped_dek.key_version}) must exceed "
                f"current version ({record.wrapped_dek.key_version})"
            )

        new_ct = request.new_ciphertext_b64 or record.ciphertext_b64
        new_iv = request.new_iv_nonce_b64 or record.iv_nonce_b64
        new_aad = request.new_aad_sha256 or record.aad_sha256
        new_ct_sha256 = hashlib.sha256(base64.b64decode(new_ct, validate=True)).hexdigest()
        now_iso = utc_now_iso()

        audit_entry = self.state_store.append_audit_entry(
            tenant_id=principal.tenant_id,
            vault_id=record.vault_id,
            entry_id=record.entry_id,
            actor_id=principal.subject_id,
            action=AuditAction.VAULT_KEY_ROTATED,
            decision="allow",
            details={
                "old_key_version": record.wrapped_dek.key_version,
                "new_key_version": request.wrapped_dek.key_version,
                "rotation_reason": request.rotation_reason,
            },
        )

        updated = record.model_copy(
            update={
                "status": VaultEntryStatus.ROTATED,
                "wrapped_dek": request.wrapped_dek,
                "ciphertext_b64": new_ct,
                "iv_nonce_b64": new_iv,
                "aad_sha256": new_aad,
                "ciphertext_sha256": new_ct_sha256,
                "updated_at": now_iso,
                "audit_chain_hash": audit_entry.entry_hash,
                "replayed": False,
            }
        )
        self.state_store.save_vault_envelope(updated)

        event = self._emit_event(
            tenant_id=principal.tenant_id,
            subject=f"vault/{updated.vault_id}/entry/{updated.entry_id}",
            data={
                "action": AuditAction.VAULT_KEY_ROTATED.value,
                "entry_id": updated.entry_id,
                "vault_id": updated.vault_id,
                "key_version": updated.wrapped_dek.key_version,
                "audit_chain_hash": updated.audit_chain_hash,
                "feature_id": FEATURE_ID,
            },
        )
        return updated, event

    def revoke_vault_entry(
        self,
        principal: AuthPrincipal,
        entry_id: str,
    ) -> tuple[VaultEnvelopeRecord, CloudEventEnvelope]:
        record = self.state_store.get_vault_envelope(entry_id)
        if record is None:
            raise VaultNotFoundError(f"Vault entry '{entry_id}' not found")

        self._enforce_tenant_or_audit(principal, record.tenant_id, record.vault_id)
        self._authorize_vault_action(
            principal,
            vault_id=record.vault_id,
            permission=RebacPermission.VAULT_WRITE,
            entry_id=entry_id,
        )

        audit_entry = self.state_store.append_audit_entry(
            tenant_id=principal.tenant_id,
            vault_id=record.vault_id,
            entry_id=record.entry_id,
            actor_id=principal.subject_id,
            action=AuditAction.VAULT_REVOKED,
            decision="allow",
            details={"previous_status": record.status.value},
        )
        revoked = record.model_copy(
            update={
                "status": VaultEntryStatus.REVOKED,
                "updated_at": utc_now_iso(),
                "audit_chain_hash": audit_entry.entry_hash,
                "replayed": False,
            }
        )
        self.state_store.save_vault_envelope(revoked)

        event = self._emit_event(
            tenant_id=principal.tenant_id,
            subject=f"vault/{revoked.vault_id}/entry/{revoked.entry_id}",
            data={
                "action": AuditAction.VAULT_REVOKED.value,
                "entry_id": revoked.entry_id,
                "vault_id": revoked.vault_id,
                "audit_chain_hash": revoked.audit_chain_hash,
                "feature_id": FEATURE_ID,
            },
        )
        return revoked, event

    def check_rebac(self, principal: AuthPrincipal, request: RebacCheckRequest) -> RebacCheckResponse:
        self._enforce_tenant_or_audit(principal, request.tenant_id, request.object_id)
        return self.rebac_adapter.check_permission(request)

    def verify_audit_ledger(self, principal: AuthPrincipal) -> AuditVerificationReport:
        if not self.authenticator.has_rbac_permission(principal, RebacPermission.VAULT_AUDIT):
            raise RebacPermissionDeniedError(
                f"Principal '{principal.subject_id}' lacks RBAC permission '{RebacPermission.VAULT_AUDIT.value}'"
            )
        return self.state_store.verify_audit_chain(principal.tenant_id)

    def get_metrics_snapshot(self) -> OtelMetricsSnapshot:
        p50_ms, p99_ms = self.rebac_adapter.get_cached_latency_percentiles()
        with self._metrics_lock:
            return OtelMetricsSnapshot(
                vault_entries_sealed=self._vault_entries_sealed,
                vault_entries_accessed=self._vault_entries_accessed,
                plaintext_rejections=self._plaintext_rejections,
                idempotency_replays=self._idempotency_replays,
                idempotency_conflicts=self._idempotency_conflicts,
                tenant_idor_blocks=self._tenant_idor_blocks,
                rebac_checks_total=self.rebac_adapter.checks_total,
                rebac_cache_hits=self.rebac_adapter.cache_hits,
                rebac_cache_misses=self.rebac_adapter.cache_misses,
                rebac_fail_closed_denials=self.rebac_adapter.fail_closed_denials,
                rebac_cached_p50_ms=p50_ms,
                rebac_cached_p99_ms=p99_ms,
                rebac_sla_compliant=p99_ms < REBAC_CACHED_P99_SLA_MS,
                audit_entries_total=self.state_store.count_audit_entries(),
                backend_state=self.rebac_adapter.backend_state,
            )

    def iter_sse_events(self, principal: AuthPrincipal, *, limit: int = 20) -> list[str]:
        with self._metrics_lock:
            tenant_events = [ev for ev in self._events if ev.tenantid == principal.tenant_id]
        selected = tenant_events[-limit:] if limit > 0 else tenant_events
        return [format_cloudevent_sse(ev) for ev in selected]
