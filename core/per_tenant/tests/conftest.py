from __future__ import annotations

import uuid
import threading
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

try:
    import django
    from django.conf import settings as django_settings

    if not django_settings.configured:
        django_settings.configure(
            SECRET_KEY="test-r07-f03-secret",
            ROOT_URLCONF="core.per_tenant.urls",
            ALLOWED_HOSTS=["*"],
            INSTALLED_APPS=[
                "django.contrib.contenttypes",
                "django.contrib.auth",
                "rest_framework",
                "drf_spectacular",
            ],
            REST_FRAMEWORK={
                "DEFAULT_SCHEMA_CLASS": "drf_spectacular.openapi.AutoSchema",
                "UNAUTHENTICATED_USER": None,
            },
        )
    django.setup()
except ImportError:
    pass

from core.per_tenant.auth import LocalRBACPolicy, Permission, Principal
from core.per_tenant.per_tenant_ai_cost_margin_finops_adapter import (
    PerTenantFinOpsAdapter,
    RealtimeSessionHub,
    SQLiteFallbackStateStore,
)
from core.per_tenant.per_tenant_ai_cost_margin_finops_schema import (
    DOMAIN_EVENT_TYPE,
    GENESIS_AUDIT_CHECKSUM,
    DomainEventEnvelope,
    FinOpsCompactedSnapshot,
    FinOpsDeltaEntry,
    FinOpsSyncRequest,
    ModelCostBreakdown,
    OpenNotionCoreF03StateRecord,
    StateStatus,
    StateTransitionRecord,
)
from core.per_tenant.per_tenant_ai_cost_margin_finops_service import (
    BoundedOTelSpanBuffer,
    LocalFeatureFlagEvaluator,
    PerTenantFinOpsService,
    compute_audit_checksum,
    compute_payload_sha256,
    compute_snapshot_checksum,
)

TENANT_ALPHA = "tenant-alpha"
TENANT_BETA = "tenant-beta"

TOKEN_ALPHA_WRITER = "tok-alpha-writer-r07-f03"
TOKEN_ALPHA_READER = "tok-alpha-reader-r07-f03"
TOKEN_ALPHA_ADMIN = "tok-alpha-admin-r07-f03"
TOKEN_BETA_WRITER = "tok-beta-writer-r07-f03"


class InMemoryPersistence:
    """Thread-safe in-memory StatePersistenceProtocol implementation for unit/service tests."""

    def __init__(self, *, degraded: bool = False) -> None:
        self._lock = threading.RLock()
        self._records: dict[tuple[str, str], OpenNotionCoreF03StateRecord] = {}
        self._by_idem: dict[tuple[str, str], OpenNotionCoreF03StateRecord] = {}
        self._events: list[DomainEventEnvelope] = []
        self._degraded = degraded
        self.last_allow_fallback: bool | None = None

    def save_record(
        self,
        record: OpenNotionCoreF03StateRecord,
        *,
        allow_fallback: bool | None = None,
    ) -> tuple[OpenNotionCoreF03StateRecord, bool]:
        self.last_allow_fallback = allow_fallback
        with self._lock:
            stored = record.model_copy(
                update={"degraded_fallback_used": self._degraded or record.degraded_fallback_used}
            )
            self._records[(stored.tenant_id, stored.id)] = stored
            self._by_idem[(stored.tenant_id, stored.idempotency_key)] = stored
            return stored, self._degraded

    def get_by_idempotency_key(
        self,
        tenant_id: str,
        idempotency_key: str,
        *,
        allow_fallback: bool | None = None,
    ) -> tuple[OpenNotionCoreF03StateRecord | None, bool]:
        self.last_allow_fallback = allow_fallback
        with self._lock:
            return self._by_idem.get((tenant_id, idempotency_key)), self._degraded

    def get_by_id(
        self,
        tenant_id: str,
        record_id: str,
        *,
        allow_fallback: bool | None = None,
    ) -> tuple[OpenNotionCoreF03StateRecord | None, bool]:
        self.last_allow_fallback = allow_fallback
        with self._lock:
            return self._records.get((tenant_id, record_id)), self._degraded

    def list_by_tenant(
        self,
        tenant_id: str,
        *,
        limit: int = 50,
        offset: int = 0,
        allow_fallback: bool | None = None,
    ) -> list[OpenNotionCoreF03StateRecord]:
        self.last_allow_fallback = allow_fallback
        with self._lock:
            items = [r for r in self._records.values() if r.tenant_id == tenant_id]
            items.sort(key=lambda r: r.lamport_clock, reverse=True)
            return items[offset : offset + limit]

    def publish_domain_event(
        self,
        event: DomainEventEnvelope,
        *,
        allow_fallback: bool | None = None,
    ) -> None:
        self.last_allow_fallback = allow_fallback
        with self._lock:
            self._events.append(event)

    def healthz_probe(self) -> dict[str, Any]:
        return {
            "status": "degraded" if self._degraded else "ok",
            "degraded_mode": self._degraded,
        }


def make_delta_entry(
    *,
    delta_id: str | None = None,
    node_id: str = "node-a1",
    lamport_clock: int = 1,
    vector_clock: dict[str, int] | None = None,
    model_id: str = "gpt-4o",
    provider: str = "openai",
    input_tokens: int = 1200,
    output_tokens: int = 400,
    cost_usd: float = 0.0125,
    revenue_usd: float = 0.05,
    operation_type: str = "inference",
    metadata: dict[str, Any] | None = None,
) -> FinOpsDeltaEntry:
    """Build a valid FinOpsDeltaEntry for tests."""
    return FinOpsDeltaEntry(
        delta_id=delta_id or f"delta-{uuid.uuid4().hex[:10]}",
        node_id=node_id,
        lamport_clock=lamport_clock,
        vector_clock=vector_clock if vector_clock is not None else {node_id: lamport_clock},
        model_id=model_id,
        provider=provider,
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        cost_usd=cost_usd,
        revenue_usd=revenue_usd,
        operation_type=operation_type,
        metadata=dict(metadata) if metadata is not None else {},
    )


def make_sync_request(
    *,
    schema_version: str = "v2",
    sync_batch_id: str | None = None,
    deltas: list[FinOpsDeltaEntry] | None = None,
    client_vector_clock: dict[str, int] | None = None,
    force_compact: bool = False,
    stream: bool = False,
) -> FinOpsSyncRequest:
    """Build a valid FinOpsSyncRequest."""
    return FinOpsSyncRequest(
        schema_version=schema_version,
        sync_batch_id=sync_batch_id or f"batch-{uuid.uuid4().hex[:10]}",
        deltas=deltas if deltas is not None else [make_delta_entry()],
        client_vector_clock=dict(client_vector_clock) if client_vector_clock is not None else {},
        force_compact=force_compact,
        stream=stream,
    )


def make_pending_record(
    *,
    tenant_id: str = TENANT_ALPHA,
    idempotency_key: str = "idem-pending-001",
    record_id: str | None = None,
    node_id: str = "node-pending-1",
    cost_usd: float = 0.025,
    revenue_usd: float = 0.10,
) -> OpenNotionCoreF03StateRecord:
    """Create a synthetic PENDING record with real snapshot_checksum and valid audit_checksum."""
    rec_id = record_id or f"rec-{uuid.uuid4().hex[:12]}"
    delta = make_delta_entry(
        delta_id=f"delta-{rec_id}",
        node_id=node_id,
        lamport_clock=1,
        vector_clock={node_id: 1},
        cost_usd=cost_usd,
        revenue_usd=revenue_usd,
    )
    request = make_sync_request(
        sync_batch_id=f"batch-{rec_id}",
        deltas=[delta],
    )
    margin_usd = round(revenue_usd - cost_usd, 6)
    margin_pct = round((margin_usd / revenue_usd) * 100.0, 4) if revenue_usd > 0 else 0.0
    breakdown = ModelCostBreakdown(
        model_id=delta.model_id,
        provider=delta.provider,
        delta_count=1,
        input_tokens=delta.input_tokens,
        output_tokens=delta.output_tokens,
        cost_usd=cost_usd,
        revenue_usd=revenue_usd,
        gross_margin_usd=margin_usd,
        gross_margin_pct=margin_pct,
    )
    snapshot_body: dict[str, Any] = {
        "tenant_id": tenant_id,
        "lamport_clock": 1,
        "vector_clock": {node_id: 1},
        "total_deltas_applied": 1,
        "compacted_delta_count": 0,
        "total_input_tokens": delta.input_tokens,
        "total_output_tokens": delta.output_tokens,
        "total_cost_usd": cost_usd,
        "total_revenue_usd": revenue_usd,
        "gross_margin_usd": margin_usd,
        "gross_margin_pct": margin_pct,
        "per_model_breakdown": [breakdown.model_dump(mode="json")],
    }
    real_snapshot_checksum = compute_snapshot_checksum(snapshot_body)
    snapshot = FinOpsCompactedSnapshot(
        tenant_id=tenant_id,
        lamport_clock=1,
        vector_clock={node_id: 1},
        total_deltas_applied=1,
        compacted_delta_count=0,
        total_input_tokens=delta.input_tokens,
        total_output_tokens=delta.output_tokens,
        total_cost_usd=cost_usd,
        total_revenue_usd=revenue_usd,
        gross_margin_usd=margin_usd,
        gross_margin_pct=margin_pct,
        per_model_breakdown=[breakdown],
        snapshot_checksum=real_snapshot_checksum,
    )

    request_dict: dict[str, Any] = request.model_dump(mode="json")
    payload_sha256 = compute_payload_sha256(request_dict)
    now_iso = datetime.now(UTC).isoformat()
    audit_checksum = compute_audit_checksum(
        GENESIS_AUDIT_CHECKSUM,
        tenant_id,
        rec_id,
        StateStatus.PENDING,
        payload_sha256,
        1,
    )
    transition = StateTransitionRecord(
        from_status=None,
        to_status=StateStatus.PENDING,
        timestamp=now_iso,
        previous_audit_checksum=GENESIS_AUDIT_CHECKSUM,
        audit_checksum=audit_checksum,
        reason="synthetic_pending_record",
    )
    domain_event = DomainEventEnvelope(
        event_id=f"evt-{rec_id}",
        event_type=DOMAIN_EVENT_TYPE,
        spec_version="1.0.0",
        tenant_id=tenant_id,
        record_id=rec_id,
        correlation_id=f"corr-{rec_id}",
        occurred_at=now_iso,
        payload={
            "status": StateStatus.PENDING.value,
            "audit_checksum": audit_checksum,
            "payload_sha256": payload_sha256,
            "lamport_clock": 1,
            "vector_clock": {node_id: 1},
            "snapshot_checksum": real_snapshot_checksum,
        },
    )
    return OpenNotionCoreF03StateRecord(
        id=rec_id,
        tenant_id=tenant_id,
        idempotency_key=idempotency_key,
        status=StateStatus.PENDING,
        payload_json={
            "request": request_dict,
            "snapshot": snapshot.model_dump(mode="json"),
            "domain_event": domain_event.model_dump(mode="json"),
        },
        payload_sha256=payload_sha256,
        audit_checksum=audit_checksum,
        previous_audit_checksum=GENESIS_AUDIT_CHECKSUM,
        version=1,
        lamport_clock=1,
        vector_clock={node_id: 1},
        degraded_fallback_used=False,
        correlation_id=f"corr-{rec_id}",
        transitions=[transition],
        created_at=now_iso,
        updated_at=now_iso,
    )


@pytest.fixture
def rbac_policy() -> LocalRBACPolicy:
    """Return a LocalRBACPolicy populated with standard test principals."""
    policy = LocalRBACPolicy()
    policy.register_token(
        TOKEN_ALPHA_WRITER,
        Principal(
            subject_id="usr-alpha-writer",
            tenant_id=TENANT_ALPHA,
            roles=("finops_writer",),
            permissions=(Permission.FINOPS_READ, Permission.FINOPS_WRITE),
        ),
    )
    policy.register_token(
        TOKEN_ALPHA_READER,
        Principal(
            subject_id="usr-alpha-reader",
            tenant_id=TENANT_ALPHA,
            roles=("finops_reader",),
            permissions=(Permission.FINOPS_READ,),
        ),
    )
    policy.register_token(
        TOKEN_ALPHA_ADMIN,
        Principal(
            subject_id="usr-alpha-admin",
            tenant_id=TENANT_ALPHA,
            roles=("finops_admin",),
            permissions=(Permission.FINOPS_ADMIN,),
        ),
    )
    policy.register_token(
        TOKEN_BETA_WRITER,
        Principal(
            subject_id="usr-beta-writer",
            tenant_id=TENANT_BETA,
            roles=("finops_writer",),
            permissions=(Permission.FINOPS_READ, Permission.FINOPS_WRITE),
        ),
    )
    return policy


@pytest.fixture
def sqlite_store(tmp_path: Path) -> Iterator[SQLiteFallbackStateStore]:
    """Return an isolated SQLiteFallbackStateStore backed by tmp_path."""
    store = SQLiteFallbackStateStore(db_path=tmp_path / "r07_f03_test.sqlite3")
    yield store
    store.close()


@pytest.fixture
def in_memory_persistence() -> InMemoryPersistence:
    """Return a fresh InMemoryPersistence implementing StatePersistenceProtocol."""
    return InMemoryPersistence()


@pytest.fixture
def otel_buffer() -> BoundedOTelSpanBuffer:
    """Return a fresh BoundedOTelSpanBuffer."""
    return BoundedOTelSpanBuffer()


@pytest.fixture
def flag_evaluator() -> LocalFeatureFlagEvaluator:
    """Return a fresh LocalFeatureFlagEvaluator."""
    return LocalFeatureFlagEvaluator()


@pytest.fixture
def session_hub() -> RealtimeSessionHub:
    """Return a fresh RealtimeSessionHub."""
    return RealtimeSessionHub()


@pytest.fixture
def adapter(sqlite_store: SQLiteFallbackStateStore) -> PerTenantFinOpsAdapter:
    """Return a PerTenantFinOpsAdapter wired to the test SQLite store."""
    return PerTenantFinOpsAdapter(fallback_store=sqlite_store)


@pytest.fixture
def finops_service(
    in_memory_persistence: InMemoryPersistence,
    otel_buffer: BoundedOTelSpanBuffer,
    flag_evaluator: LocalFeatureFlagEvaluator,
    session_hub: RealtimeSessionHub,
) -> PerTenantFinOpsService:
    """Return a fully wired PerTenantFinOpsService."""
    return PerTenantFinOpsService(
        persistence=in_memory_persistence,
        otel_buffer=otel_buffer,
        flag_evaluator=flag_evaluator,
        session_hub=session_hub,
    )
