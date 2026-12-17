from __future__ import annotations

import json
import math
import uuid
import zlib
import hashlib
import threading
from collections.abc import Iterator
from datetime import UTC, date, datetime, timedelta
from typing import Any

from .auth import LocalRBACPolicy, Permission, Principal
from .contracts import CONTRACT_METADATA, REFERENCE_ROW_COUNT, TARGET_P95_READ_MS
from .postgres_object_store_partitioning_backup_adapter import PostgresObjectStoreAdapter, SQLiteFallbackStateStore
from .postgres_object_store_partitioning_backup_schema import (
    AuditEntry,
    BackupMode,
    BackupSnapshotManifest,
    CloudEventEnvelope,
    HashAlgorithm,
    HealthResponse,
    IdempotencyConflictError,
    IndexStrategy,
    PartitionBackupRequest,
    PartitionBackupUpdateRequest,
    PartitionCatalogRecord,
    PartitionRecordStatus,
    PartitionSlice,
    PruningSummary,
    QueryPruningSpec,
    ReadSLAAssessment,
    ReadSLAViolationError,
    RecordNotFoundError,
    StorageBackend,
    TimeGranularity,
    VerificationReport,
    canonical_json,
    sha256_hex,
)

GENESIS_AUDIT_HASH: str = "0" * 64


class OTelMetricsTracker:
    """Thread-safe OpenTelemetry-compatible metrics tracker for R07-F17."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._counters: dict[str, int] = {
            "r07_f17_partitions_planned_total": 0,
            "r07_f17_backups_created_total": 0,
            "r07_f17_verifications_total": 0,
            "r07_f17_verification_failures_total": 0,
            "r07_f17_idempotency_replays_total": 0,
            "r07_f17_idempotency_conflicts_total": 0,
            "r07_f17_degraded_fallbacks_total": 0,
            "r07_f17_sla_violations_total": 0,
        }
        self._p95_read_observations: list[float] = []

    def inc(self, name: str, amount: int = 1) -> None:
        with self._lock:
            self._counters[name] = self._counters.get(name, 0) + amount

    def observe_read_latency_ms(self, latency_ms: float) -> None:
        with self._lock:
            self._p95_read_observations.append(round(latency_ms, 3))

    def snapshot(self, catalog_count: int = 0) -> dict[str, Any]:
        with self._lock:
            obs = sorted(self._p95_read_observations)
            if obs:
                p95_idx = min(len(obs) - 1, math.ceil(0.95 * len(obs)) - 1)
                histogram = {
                    "count": len(obs),
                    "min_ms": obs[0],
                    "max_ms": obs[-1],
                    "avg_ms": round(sum(obs) / len(obs), 3),
                    "p95_ms": obs[p95_idx],
                }
            else:
                histogram = {
                    "count": 0,
                    "min_ms": 0.0,
                    "max_ms": 0.0,
                    "avg_ms": 0.0,
                    "p95_ms": 0.0,
                }
            return {
                "otel_instrumentation_scope": "com.strataiq.r07.f17.storage",
                "counters": dict(self._counters),
                "histograms": {"r07_f17_estimated_p95_read_ms": histogram},
                "gauges": {"r07_f17_catalog_records_count": catalog_count},
            }


def compute_tenant_hash_bucket(
    tenant_id: str,
    hash_algorithm: HashAlgorithm,
    hash_bucket_count: int,
) -> int:
    """Compute a deterministic Postgres hash partition bucket for tenant_id."""
    if hash_bucket_count < 1:
        raise ValueError("hash_bucket_count must be >= 1")
    encoded = tenant_id.encode("utf-8")
    if hash_algorithm == HashAlgorithm.CRC32:
        digest_int = zlib.crc32(encoded) & 0xFFFFFFFF
    else:
        digest_bytes = hashlib.sha256(encoded).digest()
        digest_int = int.from_bytes(digest_bytes[:8], byteorder="big", signed=False)
    return digest_int % hash_bucket_count


def _next_month_start(current: date) -> date:
    if current.month == 12:
        return date(current.year + 1, 1, 1)
    return date(current.year, current.month + 1, 1)


def generate_time_ranges(
    window_start: date,
    window_end: date,
    granularity: TimeGranularity,
) -> list[tuple[date, date]]:
    """Generate deterministic half-open [start, end) time-range partition boundaries."""
    if window_end < window_start:
        raise ValueError("window_end must be >= window_start")
    ranges: list[tuple[date, date]] = []
    if granularity == TimeGranularity.MONTHLY:
        cursor = date(window_start.year, window_start.month, 1)
        while cursor <= window_end:
            nxt = _next_month_start(cursor)
            ranges.append((cursor, nxt))
            cursor = nxt
    else:
        cursor = window_start
        while cursor <= window_end:
            nxt = cursor + timedelta(days=1)
            ranges.append((cursor, nxt))
            cursor = nxt
    return ranges


def build_parent_and_index_ddl(
    table_name: str,
    index_strategy: IndexStrategy,
) -> tuple[str, list[str]]:
    """Build deterministic Postgres declarative partitioning parent DDL and index DDL."""
    parent_ddl = (
        f"CREATE TABLE IF NOT EXISTS {table_name} (\n"
        "    id UUID NOT NULL,\n"
        "    tenant_id TEXT NOT NULL,\n"
        "    tenant_hash_bucket SMALLINT NOT NULL,\n"
        "    created_at TIMESTAMPTZ NOT NULL,\n"
        "    payload JSONB NOT NULL,\n"
        "    PRIMARY KEY (tenant_hash_bucket, created_at, id)\n"
        ") PARTITION BY HASH (tenant_hash_bucket);"
    )
    if index_strategy == IndexStrategy.BTREE_COVERING:
        index_ddls = [
            f"CREATE INDEX IF NOT EXISTS idx_{table_name}_tenant_created_cov "
            f"ON {table_name} USING BTREE (tenant_id, created_at DESC) INCLUDE (id);"
        ]
    elif index_strategy == IndexStrategy.BTREE:
        index_ddls = [
            f"CREATE INDEX IF NOT EXISTS idx_{table_name}_tenant_created_btree "
            f"ON {table_name} USING BTREE (tenant_id, created_at DESC);"
        ]
    else:
        index_ddls = [
            f"CREATE INDEX IF NOT EXISTS idx_{table_name}_created_brin "
            f"ON {table_name} USING BRIN (created_at) WITH (pages_per_range = 32);"
        ]
    return (parent_ddl, index_ddls)


def estimate_read_sla(
    *,
    total_rows: int,
    total_partitions: int,
    scanned_partition_count: int,
    index_strategy: IndexStrategy,
    cache_hit_ratio: float,
) -> ReadSLAAssessment:
    """Estimate P95 indexed read latency (ms) and gate against the <90ms SLA at 50M rows."""
    rows_per_partition = max(1, total_rows // max(1, total_partitions))
    tree_height = math.log2(max(2, rows_per_partition))

    if index_strategy == IndexStrategy.BTREE_COVERING:
        base_ms = 1.25 * tree_height
    elif index_strategy == IndexStrategy.BTREE:
        base_ms = 1.65 * tree_height
    else:
        base_ms = (2.40 * tree_height) + (0.000015 * rows_per_partition)

    fanout_ms = max(0, scanned_partition_count - 1) * 3.8
    miss_penalty_ms = (
        (1.0 - cache_hit_ratio) * (18.0 + 0.000008 * rows_per_partition) * max(1.0, scanned_partition_count * 0.5)
    )
    estimated_ms = round(base_ms + fanout_ms + miss_penalty_ms, 2)
    compliant = estimated_ms < TARGET_P95_READ_MS

    if compliant:
        recommendation = (
            f"Compliant: estimated {estimated_ms:.2f}ms P95 indexed read is within "
            f"the <{TARGET_P95_READ_MS:.0f}ms SLA target."
        )
    else:
        recommendation = (
            f"SLA violation: estimated {estimated_ms:.2f}ms exceeds {TARGET_P95_READ_MS:.0f}ms. "
            "Increase hash_bucket_count, switch to btree_covering, narrow time pruning, "
            "or improve buffer cache_hit_ratio."
        )

    return ReadSLAAssessment(
        target_p95_read_ms=TARGET_P95_READ_MS,
        reference_row_count=REFERENCE_ROW_COUNT,
        evaluated_row_count=total_rows,
        rows_per_partition=rows_per_partition,
        scanned_partition_count=scanned_partition_count,
        index_strategy=index_strategy,
        cache_hit_ratio=cache_hit_ratio,
        estimated_p95_read_ms=estimated_ms,
        sla_compliant=compliant,
        recommendation=recommendation,
    )


def _compute_audit_entry_hash(entry_without_hash: dict[str, Any]) -> str:
    return sha256_hex(canonical_json(entry_without_hash))


class PartitionBackupService:
    """Core domain service for R07-F17 Postgres/Object-Store Partitioning & Backup."""

    def __init__(
        self,
        adapter: PostgresObjectStoreAdapter | None = None,
        rbac_policy: LocalRBACPolicy | None = None,
        metrics: OTelMetricsTracker | None = None,
    ) -> None:
        self._adapter = adapter or PostgresObjectStoreAdapter(SQLiteFallbackStateStore())
        self._rbac = rbac_policy or LocalRBACPolicy()
        self._metrics = metrics or OTelMetricsTracker()

    @property
    def adapter(self) -> PostgresObjectStoreAdapter:
        return self._adapter

    @property
    def metrics(self) -> OTelMetricsTracker:
        return self._metrics

    def _plan_partitions_and_pruning(
        self,
        *,
        table_name: str,
        tenant_id: str,
        hash_algorithm: HashAlgorithm,
        hash_bucket_count: int,
        time_granularity: TimeGranularity,
        window_start: date,
        window_end: date,
        pruning_query: QueryPruningSpec | None,
    ) -> tuple[int, list[PartitionSlice], PruningSummary, list[str]]:
        tenant_bucket = compute_tenant_hash_bucket(tenant_id, hash_algorithm, hash_bucket_count)
        time_ranges = generate_time_ranges(window_start, window_end, time_granularity)

        effective_query = pruning_query or QueryPruningSpec(
            query_tenant_id=tenant_id,
            query_start=window_end,
            query_end=window_end,
        )
        target_bucket: int | None = None
        if effective_query.query_tenant_id is not None:
            target_bucket = compute_tenant_hash_bucket(
                effective_query.query_tenant_id,
                hash_algorithm,
                hash_bucket_count,
            )

        # Generate hash-bucket parent DDL + leaf slices for active bucket & sample neighbor buckets
        # to keep payload compact while representing full deterministic bucket x time matrix.
        ddl_statements: list[str] = []
        slices: list[PartitionSlice] = []
        scanned_names: list[str] = []
        total_matrix_partitions = hash_bucket_count * len(time_ranges)

        # Materialize leaf slices for the tenant's bucket (and target bucket if distinct)
        materialized_buckets = sorted({tenant_bucket} | ({target_bucket} if target_bucket is not None else set()))
        for bucket in materialized_buckets:
            bucket_table = f"{table_name}_h{bucket:03d}"
            ddl_statements.append(
                f"CREATE TABLE IF NOT EXISTS {bucket_table} PARTITION OF {table_name} "
                f"FOR VALUES WITH (MODULUS {hash_bucket_count}, REMAINDER {bucket}) "
                "PARTITION BY RANGE (created_at);"
            )
            for r_start, r_end in time_ranges:
                suffix = (
                    f"{r_start.year:04d}{r_start.month:02d}"
                    if time_granularity == TimeGranularity.MONTHLY
                    else f"{r_start.year:04d}{r_start.month:02d}{r_start.day:02d}"
                )
                part_name = f"{bucket_table}_p{suffix}"
                part_ddl = (
                    f"CREATE TABLE IF NOT EXISTS {part_name} PARTITION OF {bucket_table} "
                    f"FOR VALUES FROM ('{r_start.isoformat()}T00:00:00Z') "
                    f"TO ('{r_end.isoformat()}T00:00:00Z');"
                )
                ddl_statements.append(part_ddl)

                bucket_matches = target_bucket is None or bucket == target_bucket
                time_matches = True
                if effective_query.query_start is not None and r_end <= effective_query.query_start:
                    time_matches = False
                if effective_query.query_end is not None and r_start > effective_query.query_end:
                    time_matches = False
                is_pruned = not (bucket_matches and time_matches)
                if not is_pruned:
                    scanned_names.append(part_name)
                slices.append(
                    PartitionSlice(
                        partition_name=part_name,
                        hash_bucket=bucket,
                        range_start=r_start,
                        range_end=r_end,
                        ddl_sql=part_ddl,
                        pruned=is_pruned,
                    )
                )

        # Compute exact scanned count across full (hash_bucket_count x len(time_ranges)) matrix
        matched_time_count = 0
        for r_start, r_end in time_ranges:
            t_match = True
            if effective_query.query_start is not None and r_end <= effective_query.query_start:
                t_match = False
            if effective_query.query_end is not None and r_start > effective_query.query_end:
                t_match = False
            if t_match:
                matched_time_count += 1
        matched_bucket_count = 1 if target_bucket is not None else hash_bucket_count
        scanned_count = max(1, matched_bucket_count * max(1, matched_time_count))
        if matched_time_count == 0:
            scanned_count = 0
        pruned_count = max(0, total_matrix_partitions - scanned_count)
        pruning_ratio = round(pruned_count / max(1, total_matrix_partitions), 4)

        summary = PruningSummary(
            total_partitions=total_matrix_partitions,
            scanned_partition_count=scanned_count,
            pruned_partition_count=pruned_count,
            pruning_ratio=pruning_ratio,
            target_hash_bucket=target_bucket,
            scanned_partitions=scanned_names,
        )
        return (tenant_bucket, slices, summary, ddl_statements)

    def _create_backup_snapshot(
        self,
        *,
        record_id: str,
        tenant_id: str,
        table_name: str,
        backup_mode: BackupMode,
        s3_bucket: str,
        s3_prefix: str,
        retention_days: int,
        total_rows: int,
        partitions: list[PartitionSlice],
        now_dt: datetime,
    ) -> tuple[BackupSnapshotManifest, bool, str | None]:
        snapshot_id = f"snap-{uuid.uuid4().hex[:12]}"
        clean_prefix = s3_prefix.strip("/")
        s3_uri = f"s3://{s3_bucket}/{clean_prefix}/{tenant_id}/{record_id}/{snapshot_id}.tar.zst"
        pitr_earliest = (now_dt - timedelta(days=retention_days)).isoformat()
        pitr_target = now_dt.isoformat()
        lsn_seed = int(sha256_hex(f"{record_id}:{snapshot_id}")[:8], 16)
        wal_lsn_start = f"0/{lsn_seed:08X}"
        wal_lsn_end = f"0/{(lsn_seed + 4096):08X}"
        estimated_size_bytes = max(4096, total_rows * 256)

        manifest_payload = {
            "snapshot_id": snapshot_id,
            "record_id": record_id,
            "tenant_id": tenant_id,
            "table_name": table_name,
            "backup_mode": backup_mode.value,
            "s3_uri": s3_uri,
            "wal_lsn_start": wal_lsn_start,
            "wal_lsn_end": wal_lsn_end,
            "pitr_earliest_utc": pitr_earliest,
            "pitr_target_utc": pitr_target,
            "partition_names": [p.partition_name for p in partitions],
        }
        manifest_bytes = canonical_json(manifest_payload).encode("utf-8")
        checksum = sha256_hex(manifest_bytes)

        stored_in_fallback, fallback_reason = self._adapter.put_snapshot(s3_uri, manifest_bytes, checksum)
        verified_ok, _obs, _src = self._adapter.verify_snapshot(s3_uri, checksum)

        rpo_seconds = 5 if backup_mode != BackupMode.S3_SNAPSHOT else 300
        estimated_rto_seconds = max(30, min(900, int(estimated_size_bytes / (50 * 1024 * 1024)) + 45))

        manifest = BackupSnapshotManifest(
            snapshot_id=snapshot_id,
            backup_mode=backup_mode,
            s3_uri=s3_uri,
            wal_lsn_start=wal_lsn_start,
            wal_lsn_end=wal_lsn_end,
            pitr_earliest_utc=pitr_earliest,
            pitr_target_utc=pitr_target,
            retention_days=retention_days,
            estimated_size_bytes=estimated_size_bytes,
            checksum_sha256=checksum,
            restore_verified=verified_ok,
            estimated_rto_seconds=estimated_rto_seconds,
            rpo_seconds=rpo_seconds,
            stored_in_fallback=stored_in_fallback,
        )
        return (manifest, stored_in_fallback, fallback_reason)

    def _append_audit(
        self,
        *,
        record_id: str,
        tenant_id: str,
        actor_id: str,
        event_type: str,
        payload_for_hash: dict[str, Any],
    ) -> AuditEntry:
        existing = self._adapter.fallback_store.list_audit_entries(record_id)
        sequence = len(existing) + 1
        prev_hash = str(existing[-1]["entry_hash"]) if existing else GENESIS_AUDIT_HASH
        timestamp = datetime.now(tz=UTC).isoformat()
        payload_hash = sha256_hex(canonical_json(payload_for_hash))
        body = {
            "sequence": sequence,
            "record_id": record_id,
            "tenant_id": tenant_id,
            "actor_id": actor_id,
            "event_type": event_type,
            "timestamp": timestamp,
            "payload_hash": payload_hash,
            "prev_hash": prev_hash,
        }
        entry_hash = _compute_audit_entry_hash(body)
        entry = AuditEntry.model_validate({**body, "entry_hash": entry_hash})
        self._adapter.fallback_store.append_audit_entry(entry.model_dump(mode="json"))
        return entry

    def create_partition_backup_plan(
        self,
        principal: Principal,
        request: PartitionBackupRequest,
        *,
        idempotency_key: str | None = None,
    ) -> PartitionCatalogRecord:
        target_tenant = request.tenant_id or principal.tenant_id
        self._rbac.authorize(principal, Permission.PARTITION_WRITE, resource_tenant_id=target_tenant)
        self._rbac.authorize(principal, Permission.BACKUP_EXECUTE, resource_tenant_id=target_tenant)

        normalized_payload = request.model_dump(mode="json")
        normalized_payload["tenant_id"] = target_tenant
        request_fingerprint = sha256_hex(canonical_json(normalized_payload))

        if idempotency_key:
            existing_idem = self._adapter.fallback_store.get_idempotency_entry(target_tenant, idempotency_key)
            if existing_idem is not None:
                if existing_idem["request_fingerprint"] != request_fingerprint:
                    self._metrics.inc("r07_f17_idempotency_conflicts_total")
                    msg = f"Idempotency-Key '{idempotency_key}' was already used with a different request payload."
                    raise IdempotencyConflictError(msg)
                cached = self._adapter.get_record(existing_idem["record_id"])
                if cached is not None:
                    self._metrics.inc("r07_f17_idempotency_replays_total")
                    replayed = PartitionCatalogRecord.model_validate(cached)
                    return replayed.model_copy(update={"idempotent_replay": True})

        parent_ddl, index_ddls = build_parent_and_index_ddl(request.table_name, request.index_strategy)
        tenant_bucket, slices, pruning_summary, partition_ddls = self._plan_partitions_and_pruning(
            table_name=request.table_name,
            tenant_id=target_tenant,
            hash_algorithm=request.hash_algorithm,
            hash_bucket_count=request.hash_bucket_count,
            time_granularity=request.time_granularity,
            window_start=request.window_start,
            window_end=request.window_end,
            pruning_query=request.pruning_query,
        )

        read_sla = estimate_read_sla(
            total_rows=request.total_rows,
            total_partitions=pruning_summary.total_partitions,
            scanned_partition_count=max(1, pruning_summary.scanned_partition_count),
            index_strategy=request.index_strategy,
            cache_hit_ratio=request.cache_hit_ratio,
        )
        self._metrics.observe_read_latency_ms(read_sla.estimated_p95_read_ms)
        if not read_sla.sla_compliant:
            self._metrics.inc("r07_f17_sla_violations_total")
            if request.enforce_read_sla:
                raise ReadSLAViolationError(read_sla.recommendation)

        now_dt = datetime.now(tz=UTC)
        now_iso = now_dt.isoformat()
        record_id = f"part-{uuid.uuid4().hex[:16]}"

        backup_manifest, s3_degraded, s3_reason = self._create_backup_snapshot(
            record_id=record_id,
            tenant_id=target_tenant,
            table_name=request.table_name,
            backup_mode=request.backup_mode,
            s3_bucket=request.s3_bucket,
            s3_prefix=request.s3_prefix,
            retention_days=request.pitr_retention_days,
            total_rows=request.total_rows,
            partitions=slices,
            now_dt=now_dt,
        )

        all_ddls = [parent_ddl, *index_ddls, *partition_ddls]
        draft_record_dict: dict[str, Any] = {
            "record_id": record_id,
            "tenant_id": target_tenant,
            "table_name": request.table_name,
            "status": PartitionRecordStatus.APPLIED.value,
            "hash_algorithm": request.hash_algorithm.value,
            "hash_bucket_count": request.hash_bucket_count,
            "tenant_hash_bucket": tenant_bucket,
            "time_granularity": request.time_granularity.value,
            "window_start": request.window_start.isoformat(),
            "window_end": request.window_end.isoformat(),
            "total_rows": request.total_rows,
            "index_strategy": request.index_strategy.value,
            "cache_hit_ratio": request.cache_hit_ratio,
            "parent_ddl_sql": parent_ddl,
            "index_ddl_sql": index_ddls,
            "partitions": [s.model_dump(mode="json") for s in slices],
            "pruning_summary": pruning_summary.model_dump(mode="json"),
            "read_sla": read_sla.model_dump(mode="json"),
            "backup_manifest": backup_manifest.model_dump(mode="json"),
            "storage_backend": StorageBackend.POSTGRES_S3.value,
            "degraded_mode": False,
            "fallback_reason": None,
            "idempotency_key": idempotency_key,
            "idempotent_replay": False,
            "audit_head_hash": GENESIS_AUDIT_HASH,
            "created_at": now_iso,
            "updated_at": now_iso,
            "metadata": dict(request.metadata),
        }

        storage_backend, pg_degraded, pg_reason = self._adapter.execute_ddl_and_save_record(
            record_id=record_id,
            tenant_id=target_tenant,
            payload=draft_record_dict,
            ddl_statements=all_ddls,
        )
        degraded = pg_degraded or s3_degraded
        reasons = [r for r in (pg_reason, s3_reason) if r]
        fallback_reason = "; ".join(reasons) if reasons else None
        if degraded:
            storage_backend = StorageBackend.SQLITE_LOCAL_FALLBACK
            self._metrics.inc("r07_f17_degraded_fallbacks_total")

        audit_entry = self._append_audit(
            record_id=record_id,
            tenant_id=target_tenant,
            actor_id=principal.subject,
            event_type="partition_backup.created",
            payload_for_hash={
                "table_name": request.table_name,
                "tenant_hash_bucket": tenant_bucket,
                "backup_checksum_sha256": backup_manifest.checksum_sha256,
                "estimated_p95_read_ms": read_sla.estimated_p95_read_ms,
                "degraded_mode": degraded,
            },
        )

        final_status = PartitionRecordStatus.DEGRADED if degraded else PartitionRecordStatus.APPLIED
        record = PartitionCatalogRecord(
            record_id=record_id,
            tenant_id=target_tenant,
            table_name=request.table_name,
            status=final_status,
            hash_algorithm=request.hash_algorithm,
            hash_bucket_count=request.hash_bucket_count,
            tenant_hash_bucket=tenant_bucket,
            time_granularity=request.time_granularity,
            window_start=request.window_start,
            window_end=request.window_end,
            total_rows=request.total_rows,
            index_strategy=request.index_strategy,
            cache_hit_ratio=request.cache_hit_ratio,
            parent_ddl_sql=parent_ddl,
            index_ddl_sql=index_ddls,
            partitions=slices,
            pruning_summary=pruning_summary,
            read_sla=read_sla,
            backup_manifest=backup_manifest,
            storage_backend=storage_backend,
            degraded_mode=degraded,
            fallback_reason=fallback_reason,
            idempotency_key=idempotency_key,
            idempotent_replay=False,
            audit_head_hash=audit_entry.entry_hash,
            created_at=now_iso,
            updated_at=now_iso,
            metadata=dict(request.metadata),
        )

        # Persist final record with audit_head_hash and status to both primary and fallback
        self._adapter.execute_ddl_and_save_record(
            record_id=record_id, tenant_id=target_tenant, payload=record.model_dump(mode="json"), ddl_statements=[]
        )
        if idempotency_key:
            self._adapter.fallback_store.save_idempotency_entry(
                target_tenant,
                idempotency_key,
                request_fingerprint,
                record_id,
            )

        self._metrics.inc("r07_f17_partitions_planned_total")
        self._metrics.inc("r07_f17_backups_created_total")
        return record

    def get_record(self, principal: Principal, record_id: str) -> PartitionCatalogRecord:
        raw = self._adapter.get_record(record_id)
        if raw is None:
            raise RecordNotFoundError(f"Partition catalog record '{record_id}' not found.")
        record = PartitionCatalogRecord.model_validate(raw)
        self._rbac.authorize(principal, Permission.PARTITION_READ, resource_tenant_id=record.tenant_id)
        return record

    def list_records(self, principal: Principal) -> list[PartitionCatalogRecord]:
        self._rbac.authorize(principal, Permission.PARTITION_READ, resource_tenant_id=principal.tenant_id)
        raw_items = self._adapter.list_records(principal.tenant_id)
        return [PartitionCatalogRecord.model_validate(item) for item in raw_items]

    def update_record(
        self,
        principal: Principal,
        record_id: str,
        update: PartitionBackupUpdateRequest,
    ) -> PartitionCatalogRecord:
        existing = self.get_record(principal, record_id)
        self._rbac.authorize(principal, Permission.PARTITION_WRITE, resource_tenant_id=existing.tenant_id)

        new_index = update.index_strategy or existing.index_strategy
        new_cache = update.cache_hit_ratio if update.cache_hit_ratio is not None else existing.cache_hit_ratio
        new_retention = (
            update.pitr_retention_days
            if update.pitr_retention_days is not None
            else existing.backup_manifest.retention_days
        )
        enforce_sla = update.enforce_read_sla if update.enforce_read_sla is not None else True

        parent_ddl, index_ddls = build_parent_and_index_ddl(existing.table_name, new_index)
        _bucket, slices, pruning_summary, _ddls = self._plan_partitions_and_pruning(
            table_name=existing.table_name,
            tenant_id=existing.tenant_id,
            hash_algorithm=existing.hash_algorithm,
            hash_bucket_count=existing.hash_bucket_count,
            time_granularity=existing.time_granularity,
            window_start=existing.window_start,
            window_end=existing.window_end,
            pruning_query=update.pruning_query,
        )
        read_sla = estimate_read_sla(
            total_rows=existing.total_rows,
            total_partitions=pruning_summary.total_partitions,
            scanned_partition_count=max(1, pruning_summary.scanned_partition_count),
            index_strategy=new_index,
            cache_hit_ratio=new_cache,
        )
        self._metrics.observe_read_latency_ms(read_sla.estimated_p95_read_ms)
        if not read_sla.sla_compliant:
            self._metrics.inc("r07_f17_sla_violations_total")
            if enforce_sla:
                raise ReadSLAViolationError(read_sla.recommendation)

        now_dt = datetime.now(tz=UTC)
        backup_manifest = existing.backup_manifest
        if update.trigger_backup_refresh or update.pitr_retention_days is not None:
            self._rbac.authorize(principal, Permission.BACKUP_EXECUTE, resource_tenant_id=existing.tenant_id)
            s3_parts = existing.backup_manifest.s3_uri.replace("s3://", "").split("/", 1)
            bucket = s3_parts[0]
            backup_manifest, _s3_deg, _s3_reason = self._create_backup_snapshot(
                record_id=existing.record_id,
                tenant_id=existing.tenant_id,
                table_name=existing.table_name,
                backup_mode=existing.backup_manifest.backup_mode,
                s3_bucket=bucket,
                s3_prefix="open_notion/pg_snapshots",
                retention_days=new_retention,
                total_rows=existing.total_rows,
                partitions=slices,
                now_dt=now_dt,
            )
            self._metrics.inc("r07_f17_backups_created_total")

        merged_metadata = dict(existing.metadata)
        if update.metadata is not None:
            merged_metadata.update(update.metadata)

        audit_entry = self._append_audit(
            record_id=existing.record_id,
            tenant_id=existing.tenant_id,
            actor_id=principal.subject,
            event_type="partition_backup.updated",
            payload_for_hash={
                "index_strategy": new_index.value,
                "cache_hit_ratio": new_cache,
                "backup_checksum_sha256": backup_manifest.checksum_sha256,
                "estimated_p95_read_ms": read_sla.estimated_p95_read_ms,
            },
        )

        updated = existing.model_copy(
            update={
                "index_strategy": new_index,
                "cache_hit_ratio": new_cache,
                "parent_ddl_sql": parent_ddl,
                "index_ddl_sql": index_ddls,
                "partitions": slices,
                "pruning_summary": pruning_summary,
                "read_sla": read_sla,
                "backup_manifest": backup_manifest,
                "audit_head_hash": audit_entry.entry_hash,
                "updated_at": now_dt.isoformat(),
                "metadata": merged_metadata,
            }
        )
        self._adapter.fallback_store.save_record(
            updated.record_id,
            updated.tenant_id,
            updated.model_dump(mode="json"),
        )
        return updated

    def delete_record(self, principal: Principal, record_id: str) -> None:
        existing = self.get_record(principal, record_id)
        self._rbac.authorize(principal, Permission.PARTITION_WRITE, resource_tenant_id=existing.tenant_id)
        self._append_audit(
            record_id=existing.record_id,
            tenant_id=existing.tenant_id,
            actor_id=principal.subject,
            event_type="partition_backup.deleted",
            payload_for_hash={"record_id": existing.record_id, "table_name": existing.table_name},
        )
        self._adapter.delete_record(existing.record_id, existing.tenant_id)

    def get_audit_trail(self, principal: Principal, record_id: str) -> list[AuditEntry]:
        existing = self.get_record(principal, record_id)
        self._rbac.authorize(principal, Permission.AUDIT_READ, resource_tenant_id=existing.tenant_id)
        raw_entries = self._adapter.fallback_store.list_audit_entries(existing.record_id)
        return [AuditEntry.model_validate(item) for item in raw_entries]

    def verify_record_integrity(self, principal: Principal, record_id: str) -> VerificationReport:
        """Verify SHA-256 audit hash chain, S3/fallback backup checksum, and PITR restorability."""
        record = self.get_record(principal, record_id)
        self._rbac.authorize(principal, Permission.BACKUP_VERIFY, resource_tenant_id=record.tenant_id)
        self._metrics.inc("r07_f17_verifications_total")

        raw_entries = self._adapter.fallback_store.list_audit_entries(record.record_id)
        tampered_indices: list[int] = []
        details: list[str] = []
        expected_prev = GENESIS_AUDIT_HASH

        if not raw_entries:
            details.append("Audit trail is empty for this record.")

        for idx, raw_entry in enumerate(raw_entries):
            entry_prev = str(raw_entry.get("prev_hash", ""))
            entry_hash = str(raw_entry.get("entry_hash", ""))
            body = {
                "sequence": raw_entry.get("sequence"),
                "record_id": raw_entry.get("record_id"),
                "tenant_id": raw_entry.get("tenant_id"),
                "actor_id": raw_entry.get("actor_id"),
                "event_type": raw_entry.get("event_type"),
                "timestamp": raw_entry.get("timestamp"),
                "payload_hash": raw_entry.get("payload_hash"),
                "prev_hash": entry_prev,
            }
            recomputed = _compute_audit_entry_hash(body)
            if entry_prev != expected_prev or recomputed != entry_hash:
                tampered_indices.append(idx)
                details.append(f"Audit chain mismatch at index {idx} (sequence={raw_entry.get('sequence')}).")
            expected_prev = entry_hash

        if raw_entries and expected_prev != record.audit_head_hash:
            tampered_indices.append(len(raw_entries) - 1)
            details.append("Catalog audit_head_hash does not match latest audit entry hash.")

        audit_chain_valid = bool(raw_entries) and not tampered_indices

        checksum_valid, observed_checksum, source_name = self._adapter.verify_snapshot(
            record.backup_manifest.s3_uri,
            record.backup_manifest.checksum_sha256,
        )
        if not checksum_valid:
            details.append(
                f"Backup snapshot checksum mismatch via {source_name}: "
                f"expected={record.backup_manifest.checksum_sha256}, observed={observed_checksum}."
            )

        pitr_restorable = (
            checksum_valid
            and record.backup_manifest.pitr_earliest_utc <= record.backup_manifest.pitr_target_utc
            and bool(record.backup_manifest.wal_lsn_start)
            and bool(record.backup_manifest.wal_lsn_end)
        )
        if not pitr_restorable:
            details.append("PITR restore preconditions failed.")

        overall_valid = audit_chain_valid and checksum_valid and pitr_restorable
        if not overall_valid:
            self._metrics.inc("r07_f17_verification_failures_total")
        else:
            details.append(f"Audit chain ({len(raw_entries)} entries) and snapshot ({source_name}) verified.")

        return VerificationReport(
            record_id=record.record_id,
            tenant_id=record.tenant_id,
            verified_at=datetime.now(tz=UTC).isoformat(),
            valid=overall_valid,
            audit_chain_valid=audit_chain_valid,
            backup_checksum_valid=checksum_valid,
            pitr_restorable=pitr_restorable,
            checked_entries=len(raw_entries),
            tampered_indices=sorted(set(tampered_indices)),
            expected_checksum_sha256=record.backup_manifest.checksum_sha256,
            observed_checksum_sha256=observed_checksum,
            details=details,
        )

    def build_cloudevent(
        self,
        record: PartitionCatalogRecord,
        action: str = "partition_backup.snapshot",
    ) -> CloudEventEnvelope:
        return CloudEventEnvelope(
            id=f"ce-{uuid.uuid4().hex[:16]}",
            subject=f"{record.tenant_id}/{record.record_id}",
            data={
                "action": action,
                "record_id": record.record_id,
                "tenant_id": record.tenant_id,
                "table_name": record.table_name,
                "status": record.status.value,
                "estimated_p95_read_ms": record.read_sla.estimated_p95_read_ms,
                "sla_compliant": record.read_sla.sla_compliant,
                "backup_checksum_sha256": record.backup_manifest.checksum_sha256,
                "degraded_mode": record.degraded_mode,
            },
        )

    @staticmethod
    def format_sse_event(envelope: CloudEventEnvelope) -> str:
        serialized = json.dumps(envelope.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
        return f"id: {envelope.id}\nevent: {envelope.type}\ndata: {serialized}\n\n"

    def stream_cloudevents_sse(
        self,
        principal: Principal,
        record_id: str | None = None,
    ) -> Iterator[str]:
        if record_id is not None:
            records = [self.get_record(principal, record_id)]
        else:
            records = self.list_records(principal)
        for rec in records:
            yield self.format_sse_event(self.build_cloudevent(rec))

    def health_snapshot(self) -> HealthResponse:
        backend, degraded, reason = self._adapter.health_status()
        record_count = self._adapter.fallback_store.count_records()
        return HealthResponse(
            status="degraded" if degraded else "ok",
            feature_id=CONTRACT_METADATA.feature_id,
            contract_version=CONTRACT_METADATA.version,
            storage_backend=backend,
            degraded_mode=degraded,
            fallback_reason=reason,
            metrics=self._metrics.snapshot(catalog_count=record_count),
        )
