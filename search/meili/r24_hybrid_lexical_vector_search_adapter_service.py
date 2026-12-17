from __future__ import annotations

import re
import json
import math
import time
import uuid
import threading
from collections import Counter
from collections.abc import Iterator, Sequence
from datetime import UTC, datetime
from typing import Any

from .auth import LocalRBACPolicy, Permission, Principal
from .contracts import (
    CLOUDEVENT_SOURCE,
    CLOUDEVENT_TYPE,
    CONTRACT_VERSION,
    HYBRID_SEARCH_SLA_P95_MS,
    is_semver_compatible,
)
from .r24_hybrid_lexical_vector_search_adapter_adapter import (
    MeiliHybridSearchAdapter,
    SQLiteFallbackStateStore,
    quantize_vector_int8,
    quantized_cosine_similarity,
)
from .r24_hybrid_lexical_vector_search_adapter_schema import (
    GENESIS_HASH,
    ActionType,
    AdapterOperationRequest,
    AuditEntry,
    AuditVerificationResult,
    CheckpointStatus,
    CloudEventEnvelope,
    DocumentUpsertRequest,
    HealthCheckResponse,
    HybridSearchQuery,
    HybridSearchResponse,
    IdempotencyConflictError,
    IndexedDocument,
    NotFoundDomainError,
    OTelMetricsSnapshot,
    SearchHit,
    SearchMode,
    SyncCheckpointRecord,
    SyncCheckpointRequest,
    TenantIsolationError,
    ValidationDomainError,
    compute_audit_chain_hash,
    compute_payload_hash,
)

_TOKEN_RE = re.compile(r"[a-z0-9]+")
_MAX_LATENCY_SAMPLES = 2000


def tokenize_text(text: str) -> list[str]:
    """Extract normalized lowercase alphanumeric tokens for BM25 lexical scoring."""
    return _TOKEN_RE.findall(text.lower())


def compute_bm25_scores(
    query: str,
    documents: Sequence[IndexedDocument],
    *,
    k1: float = 1.5,
    b: float = 0.75,
) -> dict[str, float]:
    """Compute Okapi BM25 lexical relevance scores over pre-filtered tenant documents."""
    query_tokens = tokenize_text(query)
    if not query_tokens or not documents:
        return {}

    doc_tokens_map: dict[str, list[str]] = {}
    doc_freq: Counter[str] = Counter()
    total_len = 0

    for doc in documents:
        title_tokens = tokenize_text(doc.title)
        body_tokens = tokenize_text(doc.body)
        tag_tokens = tokenize_text(" ".join(doc.tags))
        combined = title_tokens + title_tokens + body_tokens + tag_tokens
        doc_tokens_map[doc.document_id] = combined
        total_len += len(combined)
        for token in set(combined):
            doc_freq[token] += 1

    num_docs = len(documents)
    avg_doc_len = total_len / num_docs if num_docs > 0 else 1.0
    if avg_doc_len <= 0.0:
        avg_doc_len = 1.0

    scores: dict[str, float] = {}
    unique_query_tokens = list(dict.fromkeys(query_tokens))
    for doc in documents:
        tokens = doc_tokens_map[doc.document_id]
        doc_len = len(tokens)
        if doc_len == 0:
            continue
        tf_counts = Counter(tokens)
        score = 0.0
        for q_tok in unique_query_tokens:
            tf = tf_counts.get(q_tok, 0)
            if tf == 0:
                continue
            df = doc_freq.get(q_tok, 0)
            idf = math.log(1.0 + (num_docs - df + 0.5) / (df + 0.5))
            denom = tf + k1 * (1.0 - b + b * (doc_len / avg_doc_len))
            score += idf * ((tf * (k1 + 1.0)) / denom)
        if score > 0.0:
            scores[doc.document_id] = round(score, 6)
    return scores


def compute_quantized_ann_scores(
    query_embedding: Sequence[float] | None,
    documents: Sequence[IndexedDocument],
) -> dict[str, float]:
    """Compute int8-quantized cosine similarity scores across pre-filtered tenant documents."""
    if not query_embedding or not documents:
        return {}
    q_vec, q_scale = quantize_vector_int8(query_embedding)
    scores: dict[str, float] = {}
    for doc in documents:
        if not doc.embedding_int8:
            continue
        sim = quantized_cosine_similarity(q_vec, q_scale, doc.embedding_int8, doc.embedding_scale)
        if sim > 0.0:
            scores[doc.document_id] = round(sim, 6)
    return scores


def fuse_rrf(
    lexical_scores: dict[str, float],
    vector_scores: dict[str, float],
    *,
    rrf_k: int = 60,
    lexical_weight: float = 0.5,
    vector_weight: float = 0.5,
) -> list[tuple[str, float, int | None, int | None]]:
    """Fuse lexical and vector rankings with weighted Reciprocal Rank Fusion (1 / (k + rank))."""
    lex_ranked = sorted(lexical_scores.items(), key=lambda item: (-item[1], item[0]))
    vec_ranked = sorted(vector_scores.items(), key=lambda item: (-item[1], item[0]))

    lex_ranks: dict[str, int] = {doc_id: idx for idx, (doc_id, _) in enumerate(lex_ranked, start=1)}
    vec_ranks: dict[str, int] = {doc_id: idx for idx, (doc_id, _) in enumerate(vec_ranked, start=1)}

    all_doc_ids = set(lex_ranks) | set(vec_ranks)
    fused: list[tuple[str, float, int | None, int | None]] = []
    for doc_id in all_doc_ids:
        l_rank = lex_ranks.get(doc_id)
        v_rank = vec_ranks.get(doc_id)
        score = 0.0
        if l_rank is not None and lexical_weight > 0.0:
            score += lexical_weight * (1.0 / (rrf_k + l_rank))
        if v_rank is not None and vector_weight > 0.0:
            score += vector_weight * (1.0 / (rrf_k + v_rank))
        if score > 0.0:
            fused.append((doc_id, round(score, 8), l_rank, v_rank))

    fused.sort(
        key=lambda row: (
            -row[1],
            -lexical_scores.get(row[0], 0.0),
            -vector_scores.get(row[0], 0.0),
            row[0],
        )
    )
    return fused


def _percentile(samples: Sequence[float], pct: float) -> float:
    if not samples:
        return 0.0
    ordered = sorted(samples)
    idx = min(len(ordered) - 1, max(0, int(math.ceil((pct / 100.0) * len(ordered))) - 1))
    return round(ordered[idx], 4)


def _build_snippet(body: str, max_len: int = 160) -> str:
    compact = " ".join(body.split())
    if len(compact) <= max_len:
        return compact
    return compact[: max_len - 3].rstrip() + "..."


class HybridSearchAdapterService:
    """Core domain service for R07-F14 hybrid lexical-vector search and sync checkpoints."""

    def __init__(
        self,
        *,
        store: SQLiteFallbackStateStore,
        adapter: MeiliHybridSearchAdapter,
        rbac: LocalRBACPolicy,
    ) -> None:
        self._store = store
        self._adapter = adapter
        self._rbac = rbac
        self._metrics_lock = threading.RLock()
        self._total_searches = 0
        self._total_indexed_documents = 0
        self._total_checkpoints = 0
        self._degraded_fallback_count = 0
        self._idempotency_replays = 0
        self._sla_breach_count = 0
        self._latency_samples_ms: list[float] = []

    @property
    def store(self) -> SQLiteFallbackStateStore:
        return self._store

    @property
    def adapter(self) -> MeiliHybridSearchAdapter:
        return self._adapter

    @property
    def rbac(self) -> LocalRBACPolicy:
        return self._rbac

    def _now_iso(self) -> str:
        return datetime.now(UTC).isoformat()

    def _record_latency(self, latency_ms: float) -> bool:
        sla_met = latency_ms < HYBRID_SEARCH_SLA_P95_MS
        with self._metrics_lock:
            self._latency_samples_ms.append(latency_ms)
            if len(self._latency_samples_ms) > _MAX_LATENCY_SAMPLES:
                self._latency_samples_ms = self._latency_samples_ms[-_MAX_LATENCY_SAMPLES:]
            if not sla_met:
                self._sla_breach_count += 1
        return sla_met

    def _check_idempotency(
        self,
        tenant_id: str,
        idempotency_key: str | None,
        request_payload: dict[str, Any],
    ) -> tuple[str | None, tuple[dict[str, Any], int] | None]:
        if not idempotency_key:
            return (None, None)
        req_hash = compute_payload_hash(request_payload)
        existing = self._store.get_idempotency_record(tenant_id, idempotency_key)
        if existing is None:
            return (req_hash, None)
        if existing["request_hash"] != req_hash:
            raise IdempotencyConflictError(idempotency_key)
        with self._metrics_lock:
            self._idempotency_replays += 1
        return (req_hash, (dict(existing["response_payload"]), int(existing["status_code"])))

    def _save_idempotency(
        self,
        tenant_id: str,
        idempotency_key: str | None,
        request_hash: str | None,
        status_code: int,
        response_payload: dict[str, Any],
    ) -> None:
        if idempotency_key and request_hash:
            self._store.save_idempotency_record(
                tenant_id,
                idempotency_key,
                request_hash,
                status_code,
                response_payload,
            )

    def _append_audit(
        self,
        *,
        record_id: str,
        tenant_id: str,
        action: str,
        actor: str,
        payload: dict[str, Any],
    ) -> AuditEntry:
        existing = self._store.list_audit_entries(record_id)
        if existing:
            previous_hash = str(existing[-1]["entry_hash"])
            sequence = int(existing[-1]["sequence"]) + 1
        else:
            previous_hash = GENESIS_HASH
            sequence = 1

        timestamp = self._now_iso()
        payload_hash = compute_payload_hash(payload)
        entry_hash = compute_audit_chain_hash(
            previous_hash=previous_hash,
            sequence=sequence,
            record_id=record_id,
            tenant_id=tenant_id,
            action=action,
            actor=actor,
            payload_hash=payload_hash,
            timestamp=timestamp,
        )
        entry = AuditEntry(
            entry_id=str(uuid.uuid4()),
            sequence=sequence,
            record_id=record_id,
            tenant_id=tenant_id,
            action=action,
            actor=actor,
            payload_hash=payload_hash,
            previous_hash=previous_hash,
            entry_hash=entry_hash,
            timestamp=timestamp,
        )
        self._store.append_audit_entry(entry.model_dump())
        return entry

    def index_document(
        self,
        principal: Principal,
        req: DocumentUpsertRequest,
        *,
        idempotency_key: str | None = None,
    ) -> tuple[dict[str, Any], int, bool]:
        """Quantize and index a tenant-scoped document into Meilisearch/ANN + SQLite."""
        self._rbac.authorize(principal, Permission.SEARCH_WRITE, principal.tenant_id)
        request_payload = {"action": ActionType.INDEX_DOCUMENT.value, "document": req.model_dump()}
        req_hash, cached = self._check_idempotency(principal.tenant_id, idempotency_key, request_payload)
        if cached is not None:
            return (cached[0], cached[1], True)

        q_vec, q_scale = quantize_vector_int8(req.embedding)
        now_iso = self._now_iso()
        doc = IndexedDocument(
            document_id=req.document_id,
            tenant_id=principal.tenant_id,
            title=req.title,
            body=req.body,
            embedding_int8=q_vec,
            embedding_scale=q_scale,
            metadata=dict(req.metadata),
            tags=list(req.tags),
            updated_at=now_iso,
        )
        primary_ok = self._adapter.upsert_document(doc.model_dump())
        degraded = not primary_ok
        with self._metrics_lock:
            self._total_indexed_documents += 1
            if degraded:
                self._degraded_fallback_count += 1

        audit_entry = self._append_audit(
            record_id=f"doc:{principal.tenant_id}:{doc.document_id}",
            tenant_id=principal.tenant_id,
            action=ActionType.INDEX_DOCUMENT.value,
            actor=principal.subject,
            payload=doc.model_dump(),
        )
        response_payload: dict[str, Any] = {
            "document_id": doc.document_id,
            "tenant_id": doc.tenant_id,
            "quantized_dimensions": len(doc.embedding_int8),
            "embedding_scale": doc.embedding_scale,
            "degraded_mode": degraded,
            "audit_hash": audit_entry.entry_hash,
            "updated_at": doc.updated_at,
        }
        self._save_idempotency(principal.tenant_id, idempotency_key, req_hash, 201, response_payload)
        return (response_payload, 201, False)

    def hybrid_search(
        self,
        principal: Principal,
        req: HybridSearchQuery,
        *,
        idempotency_key: str | None = None,
    ) -> tuple[HybridSearchResponse, int, bool]:
        """Run tenant-isolated BM25 + int8-quantized ANN + RRF hybrid search with degraded fallback."""
        self._rbac.authorize(principal, Permission.SEARCH_READ, principal.tenant_id)
        request_payload = {"action": ActionType.HYBRID_SEARCH.value, "search": req.model_dump()}
        req_hash, cached = self._check_idempotency(principal.tenant_id, idempotency_key, request_payload)
        if cached is not None:
            return (HybridSearchResponse.model_validate(cached[0]), cached[1], True)

        start_ns = time.perf_counter_ns()
        backend_available = self._adapter.is_available()
        degraded = not backend_available
        raw_docs = self._adapter.list_tenant_documents(principal.tenant_id, req.metadata_filters)
        docs = [IndexedDocument.model_validate(d) for d in raw_docs if d.get("tenant_id") == principal.tenant_id]
        doc_by_id = {d.document_id: d for d in docs}

        if degraded:
            mode_used = SearchMode.DEGRADED_LEXICAL
            lexical_scores = compute_bm25_scores(req.query, docs)
            vector_scores: dict[str, float] = {}
            fused = fuse_rrf(
                lexical_scores,
                vector_scores,
                rrf_k=req.rrf_k,
                lexical_weight=1.0,
                vector_weight=0.0,
            )
            with self._metrics_lock:
                self._degraded_fallback_count += 1
        elif req.mode == SearchMode.LEXICAL:
            mode_used = SearchMode.LEXICAL
            lexical_scores = compute_bm25_scores(req.query, docs)
            vector_scores = {}
            fused = fuse_rrf(
                lexical_scores,
                vector_scores,
                rrf_k=req.rrf_k,
                lexical_weight=1.0,
                vector_weight=0.0,
            )
        elif req.mode == SearchMode.VECTOR:
            mode_used = SearchMode.VECTOR
            lexical_scores = {}
            vector_scores = compute_quantized_ann_scores(req.query_embedding, docs)
            fused = fuse_rrf(
                lexical_scores,
                vector_scores,
                rrf_k=req.rrf_k,
                lexical_weight=0.0,
                vector_weight=1.0,
            )
        else:
            mode_used = SearchMode.HYBRID
            lexical_scores = compute_bm25_scores(req.query, docs)
            vector_scores = compute_quantized_ann_scores(req.query_embedding, docs)
            fused = fuse_rrf(
                lexical_scores,
                vector_scores,
                rrf_k=req.rrf_k,
                lexical_weight=req.lexical_weight,
                vector_weight=req.vector_weight,
            )

        hits: list[SearchHit] = []
        for doc_id, rrf_score, l_rank, v_rank in fused[: req.top_k]:
            doc = doc_by_id[doc_id]
            hits.append(
                SearchHit(
                    document_id=doc.document_id,
                    tenant_id=doc.tenant_id,
                    title=doc.title,
                    snippet=_build_snippet(doc.body),
                    bm25_score=lexical_scores.get(doc_id, 0.0),
                    bm25_rank=l_rank,
                    vector_score=vector_scores.get(doc_id, 0.0),
                    vector_rank=v_rank,
                    rrf_score=rrf_score,
                    metadata=dict(doc.metadata),
                )
            )

        elapsed_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000.0, 4)
        sla_met = self._record_latency(elapsed_ms)
        with self._metrics_lock:
            self._total_searches += 1

        response = HybridSearchResponse(
            query=req.query,
            tenant_id=principal.tenant_id,
            mode_used=mode_used,
            degraded_mode=degraded,
            latency_ms=elapsed_ms,
            sla_target_ms=HYBRID_SEARCH_SLA_P95_MS,
            sla_met=sla_met,
            total_candidates=len(docs),
            hits=hits,
        )
        self._save_idempotency(principal.tenant_id, idempotency_key, req_hash, 200, response.model_dump())
        return (response, 200, False)

    def upsert_checkpoint(
        self,
        principal: Principal,
        req: SyncCheckpointRequest,
        *,
        idempotency_key: str | None = None,
    ) -> tuple[SyncCheckpointRecord, int, bool]:
        """Create or advance an incremental sync checkpoint with SHA-256 audit chaining."""
        self._rbac.authorize(principal, Permission.CHECKPOINT_WRITE, principal.tenant_id)
        request_payload = {"action": ActionType.SYNC_CHECKPOINT.value, "checkpoint": req.model_dump()}
        req_hash, cached = self._check_idempotency(principal.tenant_id, idempotency_key, request_payload)
        if cached is not None:
            return (SyncCheckpointRecord.model_validate(cached[0]), cached[1], True)

        record_id = req.record_id or f"chk-{uuid.uuid4().hex[:12]}"
        existing = self._store.get_checkpoint(record_id)
        if existing is not None and existing["tenant_id"] != principal.tenant_id:
            raise TenantIsolationError("Cross-tenant checkpoint modification denied")

        now_iso = self._now_iso()
        created_at = str(existing["created_at"]) if existing is not None else now_iso
        degraded = not self._adapter.is_available()
        status_value = CheckpointStatus.DEGRADED if degraded and req.status == CheckpointStatus.ACTIVE else req.status

        audit_payload = {
            "record_id": record_id,
            "tenant_id": principal.tenant_id,
            "index_name": req.index_name,
            "watermark": req.watermark,
            "cursor": req.cursor,
            "documents_synced": req.documents_synced,
            "status": status_value.value,
            "degraded_mode": degraded,
            "metadata": req.metadata,
        }
        audit_entry = self._append_audit(
            record_id=record_id,
            tenant_id=principal.tenant_id,
            action=ActionType.SYNC_CHECKPOINT.value,
            actor=principal.subject,
            payload=audit_payload,
        )
        record = SyncCheckpointRecord(
            record_id=record_id,
            tenant_id=principal.tenant_id,
            index_name=req.index_name,
            watermark=req.watermark,
            cursor=req.cursor,
            documents_synced=req.documents_synced,
            status=status_value,
            degraded_mode=degraded,
            metadata=dict(req.metadata),
            created_at=created_at,
            updated_at=now_iso,
            audit_hash=audit_entry.entry_hash,
        )
        self._store.save_checkpoint(record.model_dump())
        with self._metrics_lock:
            self._total_checkpoints += 1
            if degraded:
                self._degraded_fallback_count += 1

        status_code = 200 if existing is not None else 201
        self._save_idempotency(principal.tenant_id, idempotency_key, req_hash, status_code, record.model_dump())
        return (record, status_code, False)

    def get_checkpoint(self, principal: Principal, record_id: str) -> SyncCheckpointRecord:
        """Retrieve a sync checkpoint by ID while strictly enforcing tenant isolation."""
        self._rbac.authorize(principal, Permission.CHECKPOINT_READ)
        raw = self._store.get_checkpoint(record_id)
        if raw is None:
            raise NotFoundDomainError(f"Sync checkpoint {record_id!r} not found")
        if not principal.can_access_tenant(str(raw["tenant_id"])):
            raise TenantIsolationError("Cross-tenant access denied")
        return SyncCheckpointRecord.model_validate(raw)

    def list_checkpoints(self, principal: Principal, *, limit: int = 50) -> list[SyncCheckpointRecord]:
        """List sync checkpoints belonging strictly to principal.tenant_id."""
        self._rbac.authorize(principal, Permission.CHECKPOINT_READ, principal.tenant_id)
        rows = self._store.list_checkpoints(principal.tenant_id, limit=limit)
        return [SyncCheckpointRecord.model_validate(row) for row in rows]

    def verify_audit_chain(self, principal: Principal, record_id: str) -> AuditVerificationResult:
        """Verify SHA-256 hash-chain integrity for a tenant-owned checkpoint or record."""
        self._rbac.authorize(principal, Permission.AUDIT_VERIFY)
        checkpoint = self._store.get_checkpoint(record_id)
        entries = self._store.list_audit_entries(record_id)
        if checkpoint is None and not entries:
            raise NotFoundDomainError(f"Record {record_id!r} not found")

        owner_tenant = str(checkpoint["tenant_id"]) if checkpoint is not None else str(entries[0]["tenant_id"])
        if not principal.can_access_tenant(owner_tenant):
            raise TenantIsolationError("Cross-tenant audit verification denied")

        expected_prev = GENESIS_HASH
        head_hash: str | None = None
        for idx, raw_entry in enumerate(entries, start=1):
            entry = AuditEntry.model_validate(raw_entry)
            if entry.sequence != idx:
                return AuditVerificationResult(
                    record_id=record_id,
                    tenant_id=owner_tenant,
                    valid=False,
                    entries_checked=idx,
                    head_hash=head_hash,
                    tampered_entry_id=entry.entry_id,
                    reason=f"Sequence mismatch at entry {entry.entry_id}: expected {idx}, got {entry.sequence}",
                )
            if entry.previous_hash != expected_prev:
                return AuditVerificationResult(
                    record_id=record_id,
                    tenant_id=owner_tenant,
                    valid=False,
                    entries_checked=idx,
                    head_hash=head_hash,
                    tampered_entry_id=entry.entry_id,
                    reason="Previous hash linkage mismatch",
                )
            recomputed = compute_audit_chain_hash(
                previous_hash=entry.previous_hash,
                sequence=entry.sequence,
                record_id=entry.record_id,
                tenant_id=entry.tenant_id,
                action=entry.action,
                actor=entry.actor,
                payload_hash=entry.payload_hash,
                timestamp=entry.timestamp,
            )
            if recomputed != entry.entry_hash:
                return AuditVerificationResult(
                    record_id=record_id,
                    tenant_id=owner_tenant,
                    valid=False,
                    entries_checked=idx,
                    head_hash=head_hash,
                    tampered_entry_id=entry.entry_id,
                    reason="Entry SHA-256 hash verification failed",
                )
            expected_prev = entry.entry_hash
            head_hash = entry.entry_hash

        if checkpoint is not None and head_hash is not None and checkpoint["audit_hash"] != head_hash:
            return AuditVerificationResult(
                record_id=record_id,
                tenant_id=owner_tenant,
                valid=False,
                entries_checked=len(entries),
                head_hash=head_hash,
                tampered_entry_id=entries[-1]["entry_id"] if entries else None,
                reason="Checkpoint audit_hash does not match audit chain head",
            )

        return AuditVerificationResult(
            record_id=record_id,
            tenant_id=owner_tenant,
            valid=True,
            entries_checked=len(entries),
            head_hash=head_hash,
        )

    def execute_operation(
        self,
        principal: Principal,
        req: AdapterOperationRequest,
        *,
        idempotency_key: str | None = None,
    ) -> tuple[dict[str, Any], int, bool]:
        """Dispatch unified POST operations with SemVer contract validation."""
        try:
            compatible = is_semver_compatible(req.contract_version, CONTRACT_VERSION)
        except ValueError as exc:
            raise ValidationDomainError(str(exc)) from exc
        if not compatible:
            raise ValidationDomainError(
                f"Incompatible contract_version {req.contract_version!r}; supported {CONTRACT_VERSION!r}"
            )

        if req.action == ActionType.INDEX_DOCUMENT:
            if req.document is None:
                raise ValidationDomainError("Field 'document' is required for action 'index_document'")
            return self.index_document(principal, req.document, idempotency_key=idempotency_key)

        if req.action == ActionType.HYBRID_SEARCH:
            if req.search is None:
                raise ValidationDomainError("Field 'search' is required for action 'hybrid_search'")
            res, status_code, replayed = self.hybrid_search(principal, req.search, idempotency_key=idempotency_key)
            return (res.model_dump(), status_code, replayed)

        if req.action == ActionType.SYNC_CHECKPOINT:
            if req.checkpoint is None:
                raise ValidationDomainError("Field 'checkpoint' is required for action 'sync_checkpoint'")
            rec, status_code, replayed = self.upsert_checkpoint(
                principal, req.checkpoint, idempotency_key=idempotency_key
            )
            return (rec.model_dump(), status_code, replayed)

        raise ValidationDomainError(f"Unsupported action: {req.action!r}")

    def get_metrics_snapshot(self) -> OTelMetricsSnapshot:
        """Return an OpenTelemetry-compatible snapshot of runtime metrics."""
        with self._metrics_lock:
            samples = list(self._latency_samples_ms)
            return OTelMetricsSnapshot(
                total_searches=self._total_searches,
                total_indexed_documents=self._total_indexed_documents,
                total_checkpoints=self._total_checkpoints,
                degraded_fallback_count=self._degraded_fallback_count,
                idempotency_replays=self._idempotency_replays,
                latency_p50_ms=_percentile(samples, 50.0),
                latency_p95_ms=_percentile(samples, 95.0),
                latency_max_ms=round(max(samples), 4) if samples else 0.0,
                sla_target_ms=HYBRID_SEARCH_SLA_P95_MS,
                sla_breach_count=self._sla_breach_count,
            )

    def get_health(self) -> HealthCheckResponse:
        """Return health status including backend availability, degraded state, and metrics."""
        sqlite_ok = self._store.ping()
        backend_ok = self._adapter.is_available()
        degraded = not backend_ok
        if not sqlite_ok:
            status_str = "unhealthy"
        elif degraded:
            status_str = "degraded"
        else:
            status_str = "ok"
        return HealthCheckResponse(
            status=status_str,
            backend_available=backend_ok,
            degraded_mode=degraded,
            sqlite_ok=sqlite_ok,
            metrics=self.get_metrics_snapshot(),
        )

    def build_cloudevent(self, subject: str, data: dict[str, Any]) -> CloudEventEnvelope:
        """Build a CloudEvents 1.0 envelope for R07-F14."""
        return CloudEventEnvelope(
            id=str(uuid.uuid4()),
            source=CLOUDEVENT_SOURCE,
            type=CLOUDEVENT_TYPE,
            subject=subject,
            time=self._now_iso(),
            data=data,
        )

    def stream_sse_events(
        self,
        principal: Principal,
        *,
        record_id: str | None = None,
    ) -> Iterator[str]:
        """Yield CloudEvents 1.0 frames formatted as Server-Sent Events (SSE)."""
        self._rbac.authorize(principal, Permission.CHECKPOINT_READ, principal.tenant_id)
        if record_id is not None:
            records = [self.get_checkpoint(principal, record_id)]
        else:
            records = self.list_checkpoints(principal, limit=25)

        for rec in records:
            envelope = self.build_cloudevent(subject=rec.record_id, data=rec.model_dump())
            payload = json.dumps(envelope.model_dump(), sort_keys=True)
            yield f"id: {envelope.id}\nevent: {envelope.type}\ndata: {payload}\n\n"

        metrics_envelope = self.build_cloudevent(
            subject=f"metrics:{principal.tenant_id}",
            data=self.get_metrics_snapshot().model_dump(),
        )
        metrics_payload = json.dumps(metrics_envelope.model_dump(), sort_keys=True)
        yield f"id: {metrics_envelope.id}\nevent: {metrics_envelope.type}\ndata: {metrics_payload}\n\n"
