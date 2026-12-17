"""Core billing, windowed usage metering, cached entitlements, and telemetry service for R07-F20."""

from __future__ import annotations

import time
import threading
from collections import deque
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from .auth import HMACTokenAuthenticator
from .contracts import (
    DEFAULT_PLAN_SPECS,
    BillingWindowGranularity,
    CloudEventEnvelope,
    MeterDimension,
    OTelMetricsSnapshot,
    PlanTier,
    StripeSyncStatus,
    SubscriptionStatus,
    build_cloud_event,
)
from .stripe_usage_metering_self_serve_billing_adapter import (
    InMemoryStripeBillingAdapter,
    SQLiteFallbackStateStore,
    StripeUnavailableError,
    canonical_json,
    compute_sha256_hex,
)
from .stripe_usage_metering_self_serve_billing_schema import (
    AuditIntegrityReport,
    AuditTrailEntry,
    BillingSummaryResponse,
    EntitlementCheckRequest,
    EntitlementCheckResult,
    EntitlementRecord,
    PlanChangeRequest,
    PlanChangeResult,
    UsageIngestionResult,
    UsageRecordInput,
    WindowedUsageBucket,
)


class BillingServiceError(Exception):
    """Domain error with HTTP status metadata."""

    def __init__(self, detail: str, *, status_code: int, code: str) -> None:
        super().__init__(detail)
        self.detail = detail
        self.status_code = status_code
        self.code = code


class IdempotencyConflictError(BillingServiceError):
    """Raised when an Idempotency-Key is reused with a different request payload (HTTP 409)."""

    def __init__(self, idempotency_key: str) -> None:
        super().__init__(
            f"Idempotency-Key '{idempotency_key}' was already used with a different request payload.",
            status_code=409,
            code="idempotency_conflict",
        )


class ValidationBillingError(BillingServiceError):
    """Raised on domain validation errors (HTTP 400)."""

    def __init__(self, detail: str) -> None:
        super().__init__(detail, status_code=400, code="validation_error")


def compute_billing_window(
    ts: datetime,
    granularity: BillingWindowGranularity,
) -> tuple[datetime, datetime]:
    """Compute half-open UTC billing window [start, end) for a timestamp and granularity."""
    utc_ts = ts.replace(tzinfo=UTC) if ts.tzinfo is None else ts.astimezone(UTC)

    if granularity == BillingWindowGranularity.HOURLY:
        start = utc_ts.replace(minute=0, second=0, microsecond=0)
        return start, start + timedelta(hours=1)

    if granularity == BillingWindowGranularity.DAILY:
        start = utc_ts.replace(hour=0, minute=0, second=0, microsecond=0)
        return start, start + timedelta(days=1)

    start = utc_ts.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    if start.month == 12:
        end = start.replace(year=start.year + 1, month=1)
    else:
        end = start.replace(month=start.month + 1)
    return start, end


class CachedEntitlementEvaluator:
    """In-memory TTL cache targeting <10ms entitlement and quota evaluations."""

    def __init__(self, *, ttl_seconds: float = 30.0) -> None:
        self._lock = threading.RLock()
        self._ttl_seconds = max(1.0, ttl_seconds)
        self._entitlements: dict[str, tuple[float, EntitlementRecord]] = {}
        self._usage_totals: dict[tuple[str, str, str], tuple[float, float]] = {}

    def get_entitlement(self, tenant_id: str) -> EntitlementRecord | None:
        """Return cached EntitlementRecord if present and unexpired."""
        now = time.monotonic()
        with self._lock:
            entry = self._entitlements.get(tenant_id)
            if entry is None:
                return None
            expires_at, record = entry
            if now >= expires_at:
                del self._entitlements[tenant_id]
                return None
            return record

    def put_entitlement(self, record: EntitlementRecord) -> None:
        """Cache a tenant's EntitlementRecord."""
        expires_at = time.monotonic() + self._ttl_seconds
        with self._lock:
            self._entitlements[record.tenant_id] = (expires_at, record)

    def get_usage(
        self,
        tenant_id: str,
        dimension: MeterDimension,
        granularity: BillingWindowGranularity,
    ) -> float | None:
        """Return cached aggregated usage total if unexpired."""
        key = (tenant_id, dimension.value, granularity.value)
        now = time.monotonic()
        with self._lock:
            entry = self._usage_totals.get(key)
            if entry is None:
                return None
            expires_at, total = entry
            if now >= expires_at:
                del self._usage_totals[key]
                return None
            return total

    def put_usage(
        self,
        tenant_id: str,
        dimension: MeterDimension,
        granularity: BillingWindowGranularity,
        total_quantity: float,
    ) -> None:
        """Cache aggregated usage total for a tenant, dimension, and granularity."""
        key = (tenant_id, dimension.value, granularity.value)
        expires_at = time.monotonic() + self._ttl_seconds
        with self._lock:
            self._usage_totals[key] = (expires_at, total_quantity)

    def invalidate_usage(self, tenant_id: str, dimension: MeterDimension) -> None:
        """Invalidate cached usage totals across granularities for a tenant and dimension."""
        with self._lock:
            stale_keys = [key for key in self._usage_totals if key[0] == tenant_id and key[1] == dimension.value]
            for key in stale_keys:
                del self._usage_totals[key]

    def size(self) -> int:
        """Return number of cached tenant entitlement records."""
        with self._lock:
            return len(self._entitlements)


class OTelMetricsCollector:
    """Thread-safe OpenTelemetry-compatible metrics collector for R07-F20."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._counters: dict[str, int] = {
            "usage_records_ingested": 0,
            "entitlement_checks_total": 0,
            "entitlement_cache_hits": 0,
            "entitlement_cache_misses": 0,
            "plan_changes_total": 0,
            "stripe_sync_success": 0,
            "stripe_sync_fallback": 0,
            "idempotency_replays": 0,
            "idempotency_conflicts": 0,
            "audit_verifications_total": 0,
        }
        self._gauges: dict[str, float] = {
            "entitlement_cache_size": 0.0,
            "degraded_mode_active": 0.0,
        }
        self._entitlement_latencies_ms: deque[float] = deque(maxlen=1000)

    def increment(self, name: str, delta: int = 1) -> None:
        """Increment a named counter."""
        with self._lock:
            self._counters[name] = self._counters.get(name, 0) + delta

    def set_gauge(self, name: str, value: float) -> None:
        """Set a named gauge value."""
        with self._lock:
            self._gauges[name] = value

    def record_entitlement_latency(self, duration_ms: float) -> None:
        """Record an entitlement evaluation latency sample in milliseconds."""
        with self._lock:
            self._entitlement_latencies_ms.append(duration_ms)

    def snapshot(self) -> OTelMetricsSnapshot:
        """Produce an immutable OTelMetricsSnapshot."""
        with self._lock:
            samples = sorted(self._entitlement_latencies_ms)
            if samples:
                p95_idx = min(len(samples) - 1, int(len(samples) * 0.95))
                latency_hist = {
                    "count": float(len(samples)),
                    "min_ms": round(samples[0], 4),
                    "max_ms": round(samples[-1], 4),
                    "avg_ms": round(sum(samples) / len(samples), 4),
                    "p95_ms": round(samples[p95_idx], 4),
                }
            else:
                latency_hist = {
                    "count": 0.0,
                    "min_ms": 0.0,
                    "max_ms": 0.0,
                    "avg_ms": 0.0,
                    "p95_ms": 0.0,
                }
            return OTelMetricsSnapshot(
                collected_at=datetime.now(UTC).isoformat(),
                counters=dict(self._counters),
                gauges=dict(self._gauges),
                histograms={"entitlement_check_latency_ms": latency_hist},
            )


class StripeUsageMeteringSelfServeBillingService:
    """Core service for windowed usage metering, Stripe sync, entitlements, and audit trail."""

    def __init__(
        self,
        *,
        store: SQLiteFallbackStateStore | None = None,
        stripe_client: InMemoryStripeBillingAdapter | None = None,
        authenticator: HMACTokenAuthenticator | None = None,
        cache_ttl_seconds: float = 30.0,
    ) -> None:
        self._lock = threading.RLock()
        self.store = store or SQLiteFallbackStateStore()
        self.stripe_client = stripe_client or InMemoryStripeBillingAdapter()
        self.authenticator = authenticator or HMACTokenAuthenticator()
        self.cache = CachedEntitlementEvaluator(ttl_seconds=cache_ttl_seconds)
        self.metrics = OTelMetricsCollector()
        self._events_by_tenant: dict[str, deque[CloudEventEnvelope]] = {}

    def get_or_create_entitlement(self, tenant_id: str) -> EntitlementRecord:
        """Fetch a tenant's entitlement or provision the default FREE tier."""
        cached = self.cache.get_entitlement(tenant_id)
        if cached is not None:
            return cached

        with self._lock:
            existing = self.store.get_entitlement(tenant_id)
            if existing is not None:
                self.cache.put_entitlement(existing)
                self.metrics.set_gauge("entitlement_cache_size", float(self.cache.size()))
                return existing

            spec = DEFAULT_PLAN_SPECS[PlanTier.FREE]
            now_iso = datetime.now(UTC).isoformat()
            record = EntitlementRecord(
                entitlement_id=f"ent_{uuid4().hex[:16]}",
                tenant_id=tenant_id,
                plan_tier=PlanTier.FREE,
                subscription_status=SubscriptionStatus.ACTIVE,
                stripe_customer_id=f"cus_free_{tenant_id}",
                stripe_subscription_id=f"sub_free_{tenant_id}",
                stripe_price_id=spec.stripe_price_id,
                monthly_price_cents=spec.monthly_price_cents,
                quotas=dict(spec.quotas),
                features=dict(spec.features),
                degraded_mode=not self.stripe_client.health_check(),
                updated_at=now_iso,
                version=1,
            )
            self.store.save_entitlement(record)
            self.cache.put_entitlement(record)
            self.metrics.set_gauge("entitlement_cache_size", float(self.cache.size()))
            return record

    def record_usage(
        self,
        request: UsageRecordInput,
        *,
        actor: str = "system",
        idempotency_key: str | None = None,
    ) -> UsageIngestionResult:
        """Aggregate usage into a billing window, sync to Stripe (or fallback), and audit."""
        request_fingerprint = compute_sha256_hex(
            canonical_json(
                {
                    "operation": "record_usage",
                    "tenant_id": request.tenant_id,
                    "dimension": request.dimension.value,
                    "quantity": request.quantity,
                    "window_granularity": request.window_granularity.value,
                    "timestamp": request.timestamp.isoformat() if request.timestamp else None,
                    "subscription_item_id": request.subscription_item_id,
                    "metadata": request.metadata,
                }
            )
        )

        with self._lock:
            if idempotency_key:
                existing_idem = self.store.get_idempotency_record(request.tenant_id, idempotency_key)
                if existing_idem is not None:
                    stored_hash, stored_payload = existing_idem
                    if stored_hash != request_fingerprint:
                        self.metrics.increment("idempotency_conflicts")
                        raise IdempotencyConflictError(idempotency_key)
                    self.metrics.increment("idempotency_replays")
                    replayed_dict = dict(stored_payload)
                    replayed_dict["replayed"] = True
                    return UsageIngestionResult.model_validate(replayed_dict)

            entitlement = self.get_or_create_entitlement(request.tenant_id)
            event_ts = request.timestamp or datetime.now(UTC)
            window_start, window_end = compute_billing_window(event_ts, request.window_granularity)
            window_start_iso = window_start.isoformat()
            window_end_iso = window_end.isoformat()
            bucket_id = (
                f"{request.tenant_id}:{request.dimension.value}:{request.window_granularity.value}:{window_start_iso}"
            )

            existing_bucket = self.store.get_usage_bucket(bucket_id)
            new_total = (
                existing_bucket.total_quantity + request.quantity if existing_bucket is not None else request.quantity
            )
            new_count = (existing_bucket.record_count + 1) if existing_bucket is not None else 1

            sub_item_id = (
                request.subscription_item_id or f"si_{entitlement.stripe_subscription_id}_{request.dimension.value}"
            )
            degraded_mode = False
            stripe_usage_record_id: str | None = None
            sync_status = StripeSyncStatus.SYNCED

            try:
                receipt = self.stripe_client.sync_usage_record(
                    tenant_id=request.tenant_id,
                    subscription_item_id=sub_item_id,
                    dimension=request.dimension,
                    quantity=request.quantity,
                    window_start=window_start_iso,
                    idempotency_key=idempotency_key,
                )
                stripe_usage_record_id = receipt.usage_record_id
                self.metrics.increment("stripe_sync_success")
                self.metrics.set_gauge("degraded_mode_active", 0.0)
            except StripeUnavailableError:
                degraded_mode = True
                sync_status = StripeSyncStatus.PENDING_FALLBACK
                self.metrics.increment("stripe_sync_fallback")
                self.metrics.set_gauge("degraded_mode_active", 1.0)

            now_iso = datetime.now(UTC).isoformat()
            bucket = WindowedUsageBucket(
                bucket_id=bucket_id,
                tenant_id=request.tenant_id,
                dimension=request.dimension,
                window_granularity=request.window_granularity,
                window_start=window_start_iso,
                window_end=window_end_iso,
                total_quantity=new_total,
                record_count=new_count,
                stripe_sync_status=sync_status,
                stripe_usage_record_id=stripe_usage_record_id,
                updated_at=now_iso,
            )
            self.store.upsert_usage_bucket(bucket)
            self.cache.invalidate_usage(request.tenant_id, request.dimension)
            self.metrics.increment("usage_records_ingested")

            cloud_event = build_cloud_event(
                subject=f"tenant/{request.tenant_id}/usage/{request.dimension.value}",
                data={
                    "event_action": "usage_recorded",
                    "tenant_id": request.tenant_id,
                    "bucket_id": bucket.bucket_id,
                    "dimension": request.dimension.value,
                    "window_granularity": request.window_granularity.value,
                    "delta_quantity": request.quantity,
                    "total_quantity": bucket.total_quantity,
                    "stripe_sync_status": bucket.stripe_sync_status.value,
                    "degraded_mode": degraded_mode,
                },
            )
            self._record_event(request.tenant_id, cloud_event)
            self.store.append_audit_entry(
                event_id=cloud_event.id,
                tenant_id=request.tenant_id,
                actor=actor,
                action="usage.record",
                payload=cloud_event.data,
                created_at=now_iso,
            )

            result = UsageIngestionResult(
                bucket=bucket,
                entitlement=entitlement,
                idempotency_key=idempotency_key,
                replayed=False,
                degraded_mode=degraded_mode,
                cloud_event=cloud_event,
            )
            if idempotency_key:
                self.store.save_idempotency_record(
                    request.tenant_id,
                    idempotency_key,
                    request_fingerprint,
                    result.model_dump(mode="json"),
                    now_iso,
                )
            return result

    def change_plan(
        self,
        request: PlanChangeRequest,
        *,
        actor: str = "system",
        idempotency_key: str | None = None,
    ) -> PlanChangeResult:
        """Upgrade or downgrade a tenant's self-serve plan tier and sync with Stripe."""
        request_fingerprint = compute_sha256_hex(
            canonical_json(
                {
                    "operation": "change_plan",
                    "tenant_id": request.tenant_id,
                    "target_tier": request.target_tier.value,
                    "stripe_customer_id": request.stripe_customer_id,
                    "payment_method_id": request.payment_method_id,
                    "prorate": request.prorate,
                    "reason": request.reason,
                }
            )
        )

        with self._lock:
            if idempotency_key:
                existing_idem = self.store.get_idempotency_record(request.tenant_id, idempotency_key)
                if existing_idem is not None:
                    stored_hash, stored_payload = existing_idem
                    if stored_hash != request_fingerprint:
                        self.metrics.increment("idempotency_conflicts")
                        raise IdempotencyConflictError(idempotency_key)
                    self.metrics.increment("idempotency_replays")
                    replayed_dict = dict(stored_payload)
                    replayed_dict["replayed"] = True
                    return PlanChangeResult.model_validate(replayed_dict)

            current = self.get_or_create_entitlement(request.tenant_id)
            previous_tier = current.plan_tier
            spec = DEFAULT_PLAN_SPECS[request.target_tier]
            now_iso = datetime.now(UTC).isoformat()

            degraded_mode = False
            stripe_invoice_id: str | None = None
            customer_id = request.stripe_customer_id or current.stripe_customer_id
            subscription_id = current.stripe_subscription_id
            sub_status = SubscriptionStatus.ACTIVE

            try:
                receipt = self.stripe_client.upsert_subscription(
                    tenant_id=request.tenant_id,
                    target_tier=request.target_tier,
                    price_id=spec.stripe_price_id,
                    customer_id=customer_id,
                    prorate=request.prorate,
                    idempotency_key=idempotency_key,
                )
                customer_id = receipt.customer_id
                subscription_id = receipt.subscription_id
                stripe_invoice_id = receipt.invoice_id
                sub_status = receipt.status
                self.metrics.set_gauge("degraded_mode_active", 0.0)
            except StripeUnavailableError:
                degraded_mode = True
                sub_status = SubscriptionStatus.DEGRADED_LOCAL
                self.metrics.increment("stripe_sync_fallback")
                self.metrics.set_gauge("degraded_mode_active", 1.0)

            updated = EntitlementRecord(
                entitlement_id=current.entitlement_id,
                tenant_id=request.tenant_id,
                plan_tier=request.target_tier,
                subscription_status=sub_status,
                stripe_customer_id=customer_id,
                stripe_subscription_id=subscription_id,
                stripe_price_id=spec.stripe_price_id,
                monthly_price_cents=spec.monthly_price_cents,
                quotas=dict(spec.quotas),
                features=dict(spec.features),
                degraded_mode=degraded_mode,
                updated_at=now_iso,
                version=current.version + 1,
            )
            self.store.save_entitlement(updated)
            self.cache.put_entitlement(updated)
            self.metrics.increment("plan_changes_total")
            self.metrics.set_gauge("entitlement_cache_size", float(self.cache.size()))

            cloud_event = build_cloud_event(
                subject=f"tenant/{request.tenant_id}/plan/{request.target_tier.value}",
                data={
                    "event_action": "plan_changed",
                    "tenant_id": request.tenant_id,
                    "previous_tier": previous_tier.value,
                    "target_tier": request.target_tier.value,
                    "stripe_subscription_id": subscription_id,
                    "stripe_invoice_id": stripe_invoice_id,
                    "degraded_mode": degraded_mode,
                    "version": updated.version,
                },
            )
            self._record_event(request.tenant_id, cloud_event)
            self.store.append_audit_entry(
                event_id=cloud_event.id,
                tenant_id=request.tenant_id,
                actor=actor,
                action="plan.change",
                payload=cloud_event.data,
                created_at=now_iso,
            )

            result = PlanChangeResult(
                entitlement=updated,
                previous_tier=previous_tier,
                stripe_invoice_id=stripe_invoice_id,
                idempotency_key=idempotency_key,
                replayed=False,
                degraded_mode=degraded_mode,
                cloud_event=cloud_event,
            )
            if idempotency_key:
                self.store.save_idempotency_record(
                    request.tenant_id,
                    idempotency_key,
                    request_fingerprint,
                    result.model_dump(mode="json"),
                    now_iso,
                )
            return result

    def check_entitlement(self, request: EntitlementCheckRequest) -> EntitlementCheckResult:
        """Evaluate plan feature flags and dimension quotas with <10ms cached fast path."""
        started = time.perf_counter()
        self.metrics.increment("entitlement_checks_total")

        cached_entitlement = self.cache.get_entitlement(request.tenant_id)
        cache_hit = cached_entitlement is not None
        if cached_entitlement is None:
            self.metrics.increment("entitlement_cache_misses")
            entitlement = self.get_or_create_entitlement(request.tenant_id)
        else:
            self.metrics.increment("entitlement_cache_hits")
            entitlement = cached_entitlement

        feature_enabled: bool | None = None
        if request.feature_flag is not None:
            feature_enabled = bool(entitlement.features.get(request.feature_flag, False))
            if not feature_enabled:
                elapsed_ms = (time.perf_counter() - started) * 1000.0
                self.metrics.record_entitlement_latency(elapsed_ms)
                return EntitlementCheckResult(
                    tenant_id=request.tenant_id,
                    plan_tier=entitlement.plan_tier,
                    allowed=False,
                    reason=f"Feature '{request.feature_flag}' is not enabled on {entitlement.plan_tier.value} plan.",
                    dimension=request.dimension,
                    current_usage=0.0,
                    quota_limit=None,
                    remaining_quota=None,
                    feature_flag=request.feature_flag,
                    feature_enabled=False,
                    cache_hit=cache_hit,
                    degraded_mode=entitlement.degraded_mode or not self.stripe_client.health_check(),
                    evaluation_ms=round(elapsed_ms, 4),
                    checked_at=datetime.now(UTC).isoformat(),
                )

        current_usage = 0.0
        quota_limit: float | None = None
        remaining_quota: float | None = None
        allowed = True
        reason = "entitlement_allowed"

        if request.dimension is not None:
            quota_limit = entitlement.quotas.get(request.dimension.value)
            cached_usage = self.cache.get_usage(
                request.tenant_id,
                request.dimension,
                request.window_granularity,
            )
            if cached_usage is None:
                buckets = self.store.list_usage_buckets(
                    request.tenant_id,
                    dimension=request.dimension,
                    window_granularity=request.window_granularity,
                )
                if not buckets and request.window_granularity == BillingWindowGranularity.MONTHLY:
                    buckets = self.store.list_usage_buckets(
                        request.tenant_id,
                        dimension=request.dimension,
                    )
                current_usage = sum(bucket.total_quantity for bucket in buckets)
                self.cache.put_usage(
                    request.tenant_id,
                    request.dimension,
                    request.window_granularity,
                    current_usage,
                )
            else:
                current_usage = cached_usage

            if quota_limit is not None:
                projected = current_usage + request.requested_quantity
                remaining_quota = max(0.0, quota_limit - current_usage)
                if projected > quota_limit:
                    allowed = False
                    reason = (
                        f"Quota exceeded for '{request.dimension.value}': "
                        f"projected {projected:.2f} > limit {quota_limit:.2f}."
                    )

        elapsed_ms = (time.perf_counter() - started) * 1000.0
        self.metrics.record_entitlement_latency(elapsed_ms)
        return EntitlementCheckResult(
            tenant_id=request.tenant_id,
            plan_tier=entitlement.plan_tier,
            allowed=allowed,
            reason=reason,
            dimension=request.dimension,
            current_usage=current_usage,
            quota_limit=quota_limit,
            remaining_quota=remaining_quota,
            feature_flag=request.feature_flag,
            feature_enabled=feature_enabled,
            cache_hit=cache_hit,
            degraded_mode=entitlement.degraded_mode or not self.stripe_client.health_check(),
            evaluation_ms=round(elapsed_ms, 4),
            checked_at=datetime.now(UTC).isoformat(),
        )

    def replay_pending_stripe_syncs(self, tenant_id: str, *, actor: str = "system") -> int:
        """Replay locally queued PENDING_FALLBACK usage buckets to Stripe after recovery."""
        with self._lock:
            pending = self.store.list_usage_buckets(
                tenant_id,
                sync_status=StripeSyncStatus.PENDING_FALLBACK,
            )
            entitlement = self.get_or_create_entitlement(tenant_id)
            synced_count = 0
            for bucket in pending:
                sub_item_id = f"si_{entitlement.stripe_subscription_id}_{bucket.dimension.value}"
                try:
                    receipt = self.stripe_client.sync_usage_record(
                        tenant_id=tenant_id,
                        subscription_item_id=sub_item_id,
                        dimension=bucket.dimension,
                        quantity=bucket.total_quantity,
                        window_start=bucket.window_start,
                        idempotency_key=f"replay:{bucket.bucket_id}:{bucket.record_count}",
                    )
                except StripeUnavailableError:
                    self.metrics.set_gauge("degraded_mode_active", 1.0)
                    break

                now_iso = datetime.now(UTC).isoformat()
                updated_bucket = WindowedUsageBucket(
                    bucket_id=bucket.bucket_id,
                    tenant_id=bucket.tenant_id,
                    dimension=bucket.dimension,
                    window_granularity=bucket.window_granularity,
                    window_start=bucket.window_start,
                    window_end=bucket.window_end,
                    total_quantity=bucket.total_quantity,
                    record_count=bucket.record_count,
                    stripe_sync_status=StripeSyncStatus.SYNCED,
                    stripe_usage_record_id=receipt.usage_record_id,
                    updated_at=now_iso,
                )
                self.store.upsert_usage_bucket(updated_bucket)
                self.metrics.increment("stripe_sync_success")
                synced_count += 1

                cloud_event = build_cloud_event(
                    subject=f"tenant/{tenant_id}/sync/{bucket.dimension.value}",
                    data={
                        "event_action": "fallback_sync_replayed",
                        "tenant_id": tenant_id,
                        "bucket_id": bucket.bucket_id,
                        "stripe_usage_record_id": receipt.usage_record_id,
                    },
                )
                self._record_event(tenant_id, cloud_event)
                self.store.append_audit_entry(
                    event_id=cloud_event.id,
                    tenant_id=tenant_id,
                    actor=actor,
                    action="stripe.replay_sync",
                    payload=cloud_event.data,
                    created_at=now_iso,
                )

            if self.stripe_client.health_check():
                self.metrics.set_gauge("degraded_mode_active", 0.0)
                if entitlement.degraded_mode:
                    recovered = EntitlementRecord(
                        entitlement_id=entitlement.entitlement_id,
                        tenant_id=entitlement.tenant_id,
                        plan_tier=entitlement.plan_tier,
                        subscription_status=SubscriptionStatus.ACTIVE,
                        stripe_customer_id=entitlement.stripe_customer_id,
                        stripe_subscription_id=entitlement.stripe_subscription_id,
                        stripe_price_id=entitlement.stripe_price_id,
                        monthly_price_cents=entitlement.monthly_price_cents,
                        quotas=dict(entitlement.quotas),
                        features=dict(entitlement.features),
                        degraded_mode=False,
                        updated_at=datetime.now(UTC).isoformat(),
                        version=entitlement.version + 1,
                    )
                    self.store.save_entitlement(recovered)
                    self.cache.put_entitlement(recovered)
            return synced_count

    def get_summary(self, tenant_id: str) -> BillingSummaryResponse:
        """Return full billing entitlement, usage windows, fallback status, and OTel metrics."""
        entitlement = self.get_or_create_entitlement(tenant_id)
        buckets = self.store.list_usage_buckets(tenant_id)
        pending_count = self.store.count_pending_sync_buckets(tenant_id)
        degraded = entitlement.degraded_mode or not self.stripe_client.health_check() or pending_count > 0
        return BillingSummaryResponse(
            tenant_id=tenant_id,
            entitlement=entitlement,
            usage_buckets=buckets,
            degraded_mode=degraded,
            pending_sync_count=pending_count,
            otel_metrics=self.metrics.snapshot(),
        )

    def verify_audit_integrity(self, tenant_id: str | None = None) -> AuditIntegrityReport:
        """Verify SHA-256 hash-chain integrity of the billing audit trail."""
        self.metrics.increment("audit_verifications_total")
        return self.store.verify_audit_chain(tenant_id=tenant_id)

    def list_audit_entries(self, tenant_id: str) -> list[AuditTrailEntry]:
        """List audit trail entries for a tenant."""
        return self.store.list_audit_entries(tenant_id=tenant_id)

    def get_metrics_snapshot(self) -> OTelMetricsSnapshot:
        """Return current OTel-compatible metrics snapshot."""
        self.metrics.set_gauge("entitlement_cache_size", float(self.cache.size()))
        return self.metrics.snapshot()

    def list_recent_cloud_events(self, tenant_id: str, *, limit: int = 20) -> list[CloudEventEnvelope]:
        """Return recent CloudEvents for a tenant for SSE streaming."""
        with self._lock:
            queue = self._events_by_tenant.get(tenant_id)
            if not queue:
                return []
            return list(queue)[-limit:]

    def _record_event(self, tenant_id: str, event: CloudEventEnvelope) -> None:
        with self._lock:
            queue = self._events_by_tenant.setdefault(tenant_id, deque(maxlen=200))
            queue.append(event)
