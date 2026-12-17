from __future__ import annotations

import re
import hmac
import time
import uuid
import hashlib
import ipaddress
import threading
from collections import OrderedDict, deque
from collections.abc import AsyncIterator, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from core.zero_pii.zero_pii_edge_ingress_scrubbing_adapter import ZeroPiiEdgeScrubbingAdapter
from core.zero_pii.zero_pii_edge_ingress_scrubbing_schema import (
    DOMAIN_EVENT_TYPE,
    GENESIS_CHECKSUM,
    OTEL_BUFFER_MAXLEN,
    AuditTransition,
    CloudEventEnvelope,
    DeliveryStatus,
    HealthStatusResponse,
    IdempotencyConflictError,
    IntegrityVerificationResponse,
    PiiCategory,
    RecordNotFoundError,
    RedactionEntry,
    RedactionMode,
    ScrubbingReport,
    ScrubbingStatus,
    ScrubIngressRequest,
    ScrubRecordResponse,
    TargetDeliveryResult,
    ZeroPiiError,
    canonical_json_bytes,
    compute_audit_checksum,
    compute_sha256_hex,
)

_BEARER_PATTERN = re.compile(
    r"\bBearer\s+[A-Za-z0-9\-._~+/]{8,}=*",
    re.IGNORECASE,
)
_API_KEY_PATTERN = re.compile(
    r"\b(?:"
    r"sk_(?:live|test)_[A-Za-z0-9]{12,}"
    r"|pk_(?:live|test)_[A-Za-z0-9]{12,}"
    r"|gh[pousr]_[A-Za-z0-9]{16,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|AIza[0-9A-Za-z\-_]{35}"
    r"|xox[baprs]-[0-9A-Za-z\-]{10,}"
    r"|api[_-]?key[=:]\s*[A-Za-z0-9\-._]{12,}"
    r")\b",
    re.IGNORECASE,
)
_EMAIL_PATTERN = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_CREDIT_CARD_CANDIDATE_PATTERN = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
_SSN_PATTERN = re.compile(r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
_IPV6_CANDIDATE_PATTERN = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])")
_IPV4_PATTERN = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
)
_PHONE_PATTERN = re.compile(
    r"(?<!\w)(?:"
    r"(?:\+?1[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}"
    r"|\+[1-9]\d{1,2}[-.\s]?\d{2,4}[-.\s]?\d{3,4}[-.\s]?\d{3,4}"
    r")(?!\w)"
)

_SENSITIVE_TOKEN_KEYS: frozenset[str] = frozenset(
    {
        "api_key",
        "apikey",
        "access_token",
        "auth_token",
        "bearer_token",
        "secret_key",
        "private_key",
        "authorization",
    }
)


def _utc_now_iso() -> str:
    return datetime.now(tz=UTC).isoformat()


def is_valid_luhn(candidate: str) -> bool:
    """Validate a credit card digit string using the Luhn checksum algorithm."""
    digits = [int(ch) for ch in candidate if ch.isdigit()]
    if len(digits) < 13 or len(digits) > 19:
        return False
    checksum = 0
    parity = len(digits) % 2
    for idx, digit in enumerate(digits):
        if idx % 2 == parity:
            doubled = digit * 2
            checksum += doubled - 9 if doubled > 9 else doubled
        else:
            checksum += digit
    return checksum % 10 == 0


def _is_valid_ipv6(candidate: str) -> bool:
    if ":" not in candidate or len(candidate) < 3:
        return False
    # Exclude plain HH:MM:SS timestamps (exact 2 colons with no :: shorthand)
    if candidate.count(":") == 2 and "::" not in candidate:
        return False
    try:
        ipaddress.IPv6Address(candidate)
        return True
    except ValueError:
        return False


class BoundedOTelSpanBuffer:
    """Thread-safe bounded OpenTelemetry span ring buffer (SES-3)."""

    def __init__(self, maxlen: int = OTEL_BUFFER_MAXLEN) -> None:
        if maxlen < 1:
            raise ValueError("maxlen must be >= 1")
        self._maxlen = maxlen
        self._lock = threading.RLock()
        self._spans: deque[dict[str, Any]] = deque(maxlen=maxlen)

    @property
    def maxlen(self) -> int:
        return self._maxlen

    def record_span(
        self,
        *,
        name: str,
        status: str,
        duration_ms: float,
        attributes: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        span = {
            "trace_id": uuid.uuid4().hex,
            "span_id": uuid.uuid4().hex[:16],
            "name": name,
            "status": status,
            "duration_ms": round(max(0.0, duration_ms), 3),
            "attributes": dict(attributes) if attributes else {},
            "timestamp": _utc_now_iso(),
        }
        with self._lock:
            self._spans.append(span)
        return span

    def snapshot(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._spans)

    def size(self) -> int:
        with self._lock:
            return len(self._spans)

    def clear(self) -> None:
        with self._lock:
            self._spans.clear()


class LocalFeatureFlagEvaluator:
    """Static local feature flag evaluator for contracts.flags.eval.v1 (SES-3)."""

    DEFAULT_FLAGS: dict[str, bool] = {
        "zero_pii.enable_luhn_cc_detection": True,
        "zero_pii.enable_pseudonymization": True,
        "zero_pii.enable_degraded_sqlite_fallback": True,
        "zero_pii.enable_sse_streaming": True,
    }

    def __init__(self, overrides: dict[str, bool] | None = None) -> None:
        self._lock = threading.RLock()
        self._flags: dict[str, bool] = dict(self.DEFAULT_FLAGS)
        if overrides:
            self._flags.update(overrides)

    def is_enabled(self, flag_name: str, tenant_id: str | None = None) -> bool:
        del tenant_id
        with self._lock:
            return bool(self._flags.get(flag_name, False))

    def set_override(self, flag_name: str, enabled: bool) -> None:
        with self._lock:
            self._flags[flag_name] = bool(enabled)

    def evaluate_all(self, tenant_id: str | None = None) -> dict[str, bool]:
        del tenant_id
        with self._lock:
            return dict(self._flags)


@dataclass
class _RefCountedLockEntry:
    lock: threading.RLock
    ref_count: int = 0


class RefCountedKeyLockManager:
    """Ref-counted LRU key lock table for tenant-isolated idempotency serialization."""

    def __init__(self, max_entries: int = 4096) -> None:
        self._max_entries = max(16, max_entries)
        self._guard = threading.RLock()
        self._entries: OrderedDict[tuple[str, str], _RefCountedLockEntry] = OrderedDict()

    @contextmanager
    def acquire(self, key: tuple[str, str]) -> Iterator[None]:
        with self._guard:
            entry = self._entries.get(key)
            if entry is None:
                entry = _RefCountedLockEntry(lock=threading.RLock(), ref_count=0)
                self._entries[key] = entry
            else:
                self._entries.move_to_end(key)
            entry.ref_count += 1

        entry.lock.acquire()
        try:
            yield
        finally:
            entry.lock.release()
            with self._guard:
                entry.ref_count -= 1
                self._evict_idle_locked()

    def _evict_idle_locked(self) -> None:
        if len(self._entries) <= self._max_entries:
            return
        to_remove: list[tuple[str, str]] = []
        for candidate_key, candidate_entry in self._entries.items():
            if len(self._entries) - len(to_remove) <= self._max_entries:
                break
            if candidate_entry.ref_count == 0:
                to_remove.append(candidate_key)
        for candidate_key in to_remove:
            self._entries.pop(candidate_key, None)


class ZeroPiiScrubber:
    """Deterministic recursive JSON PII scrubber with redaction and pseudonymization."""

    def __init__(
        self,
        *,
        pseudonym_salt: str = "strataiq-r07-f07-zero-pii-v1",
        enable_luhn_cc: bool = True,
    ) -> None:
        self._pseudonym_salt = pseudonym_salt
        self._enable_luhn_cc = enable_luhn_cc

    def _format_replacement(
        self,
        raw_value: str,
        category: PiiCategory,
        mode: RedactionMode,
        tenant_id: str,
    ) -> str:
        if mode == RedactionMode.PSEUDONYMIZE:
            key = f"{self._pseudonym_salt}:{tenant_id}:{category.value}".encode()
            digest = hmac.new(key, raw_value.encode("utf-8"), hashlib.sha256).hexdigest()[:16]
            return f"PSEUDO_{category.value}_{digest}"
        return f"[REDACTED:{category.value}]"

    def _scrub_string(
        self,
        text: str,
        *,
        field_path: str,
        field_key: str | None,
        mode: RedactionMode,
        tenant_id: str,
        entries: list[RedactionEntry],
        counts: dict[str, int],
    ) -> str:
        if not text:
            return text

        current = text
        local_counts: dict[PiiCategory, int] = {}

        def _record(cat: PiiCategory) -> None:
            local_counts[cat] = local_counts.get(cat, 0) + 1

        # 1. Bearer tokens
        def _replace_bearer(match: re.Match[str]) -> str:
            _record(PiiCategory.BEARER_TOKEN)
            return self._format_replacement(match.group(0), PiiCategory.BEARER_TOKEN, mode, tenant_id)

        current = _BEARER_PATTERN.sub(_replace_bearer, current)

        # 2. API keys
        def _replace_api_key(match: re.Match[str]) -> str:
            _record(PiiCategory.API_KEY)
            return self._format_replacement(match.group(0), PiiCategory.API_KEY, mode, tenant_id)

        current = _API_KEY_PATTERN.sub(_replace_api_key, current)

        # Sensitive token key fallback when raw secret value has no known prefix
        if (
            field_key is not None
            and field_key.lower() in _SENSITIVE_TOKEN_KEYS
            and not local_counts
            and len(current.strip()) >= 8
            and not current.startswith("[REDACTED:")
            and not current.startswith("PSEUDO_")
        ):
            cat = (
                PiiCategory.BEARER_TOKEN
                if "bearer" in field_key.lower() or field_key.lower() == "authorization"
                else PiiCategory.API_KEY
            )
            _record(cat)
            current = self._format_replacement(current, cat, mode, tenant_id)

        # 3. Emails
        def _replace_email(match: re.Match[str]) -> str:
            _record(PiiCategory.EMAIL)
            return self._format_replacement(match.group(0), PiiCategory.EMAIL, mode, tenant_id)

        current = _EMAIL_PATTERN.sub(_replace_email, current)

        # 4. Credit cards (Luhn-checked)
        if self._enable_luhn_cc:

            def _replace_cc(match: re.Match[str]) -> str:
                raw_match = match.group(0)
                if not is_valid_luhn(raw_match):
                    return raw_match
                _record(PiiCategory.CREDIT_CARD)
                return self._format_replacement(raw_match, PiiCategory.CREDIT_CARD, mode, tenant_id)

            current = _CREDIT_CARD_CANDIDATE_PATTERN.sub(_replace_cc, current)

        # 5. SSNs
        def _replace_ssn(match: re.Match[str]) -> str:
            _record(PiiCategory.SSN)
            return self._format_replacement(match.group(0), PiiCategory.SSN, mode, tenant_id)

        current = _SSN_PATTERN.sub(_replace_ssn, current)

        # 6. IPv6 addresses
        def _replace_ipv6(match: re.Match[str]) -> str:
            raw_match = match.group(0)
            if not _is_valid_ipv6(raw_match):
                return raw_match
            _record(PiiCategory.IPV6)
            return self._format_replacement(raw_match, PiiCategory.IPV6, mode, tenant_id)

        current = _IPV6_CANDIDATE_PATTERN.sub(_replace_ipv6, current)

        # 7. IPv4 addresses
        def _replace_ipv4(match: re.Match[str]) -> str:
            _record(PiiCategory.IPV4)
            return self._format_replacement(match.group(0), PiiCategory.IPV4, mode, tenant_id)

        current = _IPV4_PATTERN.sub(_replace_ipv4, current)

        # 8. Phone numbers
        def _replace_phone(match: re.Match[str]) -> str:
            _record(PiiCategory.PHONE)
            return self._format_replacement(match.group(0), PiiCategory.PHONE, mode, tenant_id)

        current = _PHONE_PATTERN.sub(_replace_phone, current)

        for cat, cnt in local_counts.items():
            counts[cat.value] = counts.get(cat.value, 0) + cnt
            entries.append(
                RedactionEntry(
                    field_path=field_path,
                    category=cat,
                    count=cnt,
                    mode=mode,
                )
            )
        return current

    def _walk(
        self,
        value: Any,
        *,
        path: str,
        field_key: str | None,
        mode: RedactionMode,
        tenant_id: str,
        entries: list[RedactionEntry],
        counts: dict[str, int],
    ) -> Any:
        if isinstance(value, str):
            return self._scrub_string(
                value,
                field_path=path,
                field_key=field_key,
                mode=mode,
                tenant_id=tenant_id,
                entries=entries,
                counts=counts,
            )
        if isinstance(value, dict):
            scrubbed_dict: dict[str, Any] = {}
            for raw_k, raw_v in value.items():
                key_str = str(raw_k)
                child_path = f"{path}.{key_str}"
                clean_k = self._scrub_string(
                    key_str,
                    field_path=f"{child_path}#key",
                    field_key=None,
                    mode=mode,
                    tenant_id=tenant_id,
                    entries=entries,
                    counts=counts,
                )
                scrubbed_dict[clean_k] = self._walk(
                    raw_v,
                    path=child_path,
                    field_key=key_str,
                    mode=mode,
                    tenant_id=tenant_id,
                    entries=entries,
                    counts=counts,
                )
            return scrubbed_dict
        if isinstance(value, list):
            return [
                self._walk(
                    item,
                    path=f"{path}[{idx}]",
                    field_key=field_key,
                    mode=mode,
                    tenant_id=tenant_id,
                    entries=entries,
                    counts=counts,
                )
                for idx, item in enumerate(value)
            ]
        if isinstance(value, tuple):
            return [
                self._walk(
                    item,
                    path=f"{path}[{idx}]",
                    field_key=field_key,
                    mode=mode,
                    tenant_id=tenant_id,
                    entries=entries,
                    counts=counts,
                )
                for idx, item in enumerate(value)
            ]
        return value

    def scrub_payload(
        self,
        payload: dict[str, Any],
        *,
        tenant_id: str,
        mode: RedactionMode = RedactionMode.REDACT,
    ) -> tuple[dict[str, Any], ScrubbingReport]:
        """Deterministically scrub nested JSON payload and return (scrubbed, report)."""
        start = time.perf_counter()
        entries: list[RedactionEntry] = []
        counts: dict[str, int] = {}
        scrubbed = self._walk(
            payload,
            path="$",
            field_key=None,
            mode=mode,
            tenant_id=tenant_id,
            entries=entries,
            counts=counts,
        )
        duration_ms = round((time.perf_counter() - start) * 1000.0, 3)
        unique_paths = list(dict.fromkeys(entry.field_path for entry in entries))
        report = ScrubbingReport(
            total_redactions=sum(counts.values()),
            counts_by_category=counts,
            redacted_paths=unique_paths,
            entries=entries,
            scrub_duration_ms=duration_ms,
        )
        return scrubbed, report


class ZeroPiiEdgeScrubbingService:
    """Core orchestrator for Zero-PII Edge Ingress Scrubbing (R07-F07 / OWN-14)."""

    def __init__(
        self,
        *,
        adapter: ZeroPiiEdgeScrubbingAdapter | None = None,
        otel_buffer: BoundedOTelSpanBuffer | None = None,
        feature_flags: LocalFeatureFlagEvaluator | None = None,
        pseudonym_salt: str = "strataiq-r07-f07-zero-pii-v1",
    ) -> None:
        self.adapter = adapter or ZeroPiiEdgeScrubbingAdapter()
        self.otel_buffer = otel_buffer or BoundedOTelSpanBuffer(maxlen=OTEL_BUFFER_MAXLEN)
        self.feature_flags = feature_flags or LocalFeatureFlagEvaluator()
        self._pseudonym_salt = pseudonym_salt
        self._key_locks = RefCountedKeyLockManager()

    def _compute_request_fingerprint(self, request: ScrubIngressRequest) -> str:
        material = {
            "source": request.source,
            "subject": request.subject,
            "payload": request.payload,
            "redaction_mode": request.redaction_mode.value,
            "targets": [t.model_dump(mode="json") for t in request.targets],
            "metadata": request.metadata,
        }
        return compute_sha256_hex(canonical_json_bytes(material))

    def _deserialize_record(
        self,
        row: dict[str, Any],
        *,
        replayed: bool = False,
    ) -> ScrubRecordResponse:
        data = dict(row["payload_data"])
        data["id"] = row["id"]
        data["tenant_id"] = row["tenant_id"]
        data["idempotency_key"] = row["idempotency_key"]
        data["status"] = row["status"]
        data["audit_checksum"] = row["audit_checksum"]
        data["request_fingerprint"] = row["request_fingerprint"]
        data["created_at"] = row["created_at"]
        data["updated_at"] = row["updated_at"]
        data["replayed"] = replayed
        return ScrubRecordResponse.model_validate(data)

    def _append_transition(
        self,
        *,
        audit_trail: list[AuditTransition],
        record_id: str,
        tenant_id: str,
        from_status: str,
        to_status: ScrubbingStatus,
        payload_digest: str,
    ) -> str:
        previous_checksum = audit_trail[-1].audit_checksum if audit_trail else GENESIS_CHECKSUM
        checksum = compute_audit_checksum(
            previous_checksum=previous_checksum,
            record_id=record_id,
            tenant_id=tenant_id,
            status=to_status.value,
            payload_digest=payload_digest,
        )
        audit_trail.append(
            AuditTransition(
                from_status=from_status,
                to_status=to_status.value,
                timestamp=_utc_now_iso(),
                payload_digest=payload_digest,
                previous_checksum=previous_checksum,
                audit_checksum=checksum,
            )
        )
        return checksum

    def execute_scrub_and_dispatch(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        request: ScrubIngressRequest,
    ) -> tuple[ScrubRecordResponse, int]:
        """Scrub PII deterministically, persist with SHA-256 chain, and dispatch CloudEvents."""
        start = time.perf_counter()
        fingerprint = self._compute_request_fingerprint(request)

        with self._key_locks.acquire((tenant_id, idempotency_key)):
            existing = self.adapter.get_by_idempotency_key(tenant_id, idempotency_key)
            if existing is not None:
                if existing["request_fingerprint"] != fingerprint:
                    self.otel_buffer.record_span(
                        name="zero_pii.ingress.conflict",
                        status="ERROR",
                        duration_ms=(time.perf_counter() - start) * 1000.0,
                        attributes={"tenant_id": tenant_id},
                    )
                    raise IdempotencyConflictError(
                        details={"idempotency_key": idempotency_key},
                    )
                replay_resp = self._deserialize_record(existing, replayed=True)
                self.otel_buffer.record_span(
                    name="zero_pii.ingress.replay",
                    status="OK",
                    duration_ms=(time.perf_counter() - start) * 1000.0,
                    attributes={"tenant_id": tenant_id, "record_id": replay_resp.id},
                )
                return replay_resp, 200

            record_id = f"zpii_{uuid.uuid4().hex[:20]}"
            created_at = _utc_now_iso()
            audit_trail: list[AuditTransition] = []

            # State 1: PENDING (uses one-way fingerprint, never raw PII)
            self._append_transition(
                audit_trail=audit_trail,
                record_id=record_id,
                tenant_id=tenant_id,
                from_status=GENESIS_CHECKSUM,
                to_status=ScrubbingStatus.PENDING,
                payload_digest=fingerprint,
            )

            # State 2: SCRUBBING
            effective_mode = request.redaction_mode
            if effective_mode == RedactionMode.PSEUDONYMIZE and not self.feature_flags.is_enabled(
                "zero_pii.enable_pseudonymization",
                tenant_id=tenant_id,
            ):
                effective_mode = RedactionMode.REDACT

            scrubber = ZeroPiiScrubber(
                pseudonym_salt=self._pseudonym_salt,
                enable_luhn_cc=self.feature_flags.is_enabled(
                    "zero_pii.enable_luhn_cc_detection",
                    tenant_id=tenant_id,
                ),
            )
            scrubbed_payload, report = scrubber.scrub_payload(
                request.payload,
                tenant_id=tenant_id,
                mode=effective_mode,
            )
            scrubbed_digest = compute_sha256_hex(canonical_json_bytes(scrubbed_payload))
            self._append_transition(
                audit_trail=audit_trail,
                record_id=record_id,
                tenant_id=tenant_id,
                from_status=ScrubbingStatus.PENDING.value,
                to_status=ScrubbingStatus.SCRUBBING,
                payload_digest=scrubbed_digest,
            )

            # State 3: ENQUEUED + CloudEvents 1.0 envelope (scrubbed data ONLY)
            cloud_event = CloudEventEnvelope(
                id=record_id,
                source=request.source,
                type=DOMAIN_EVENT_TYPE,
                subject=request.subject,
                time=created_at,
                tenantid=tenant_id,
                idempotencykey=idempotency_key,
                data={
                    "scrubbed_payload": scrubbed_payload,
                    "scrubbing_report": report.model_dump(mode="json"),
                    "metadata": request.metadata,
                },
            )
            self._append_transition(
                audit_trail=audit_trail,
                record_id=record_id,
                tenant_id=tenant_id,
                from_status=ScrubbingStatus.SCRUBBING.value,
                to_status=ScrubbingStatus.ENQUEUED,
                payload_digest=scrubbed_digest,
            )

            allow_fallback = request.allow_degraded_fallback and self.feature_flags.is_enabled(
                "zero_pii.enable_degraded_sqlite_fallback",
                tenant_id=tenant_id,
            )

            deliveries: list[TargetDeliveryResult] = []
            any_degraded = False
            for target in request.targets:
                delivery_result = self.adapter.dispatch_to_target(
                    tenant_id=tenant_id,
                    record_id=record_id,
                    target=target,
                    cloud_event=cloud_event,
                    allow_degraded_fallback=allow_fallback,
                )
                deliveries.append(delivery_result)
                if delivery_result.status == DeliveryStatus.DEGRADED_QUEUED:
                    any_degraded = True

            # Determine preliminary state before storage persistence
            final_status = ScrubbingStatus.DEGRADED_COMPLETED if any_degraded else ScrubbingStatus.COMPLETED
            dispatch_lag_ms = round((time.perf_counter() - start) * 1000.0, 3)
            updated_at = _utc_now_iso()

            final_checksum = self._append_transition(
                audit_trail=audit_trail,
                record_id=record_id,
                tenant_id=tenant_id,
                from_status=ScrubbingStatus.ENQUEUED.value,
                to_status=final_status,
                payload_digest=scrubbed_digest,
            )

            payload_data: dict[str, Any] = {
                "scrubbed_payload": scrubbed_payload,
                "scrubbing_report": report.model_dump(mode="json"),
                "deliveries": [d.model_dump(mode="json") for d in deliveries],
                "cloud_event": cloud_event.model_dump(mode="json"),
                "audit_trail": [t.model_dump(mode="json") for t in audit_trail],
                "degraded": any_degraded,
                "dispatch_lag_ms": dispatch_lag_ms,
            }
            storage_record: dict[str, Any] = {
                "id": record_id,
                "tenant_id": tenant_id,
                "idempotency_key": idempotency_key,
                "status": final_status.value,
                "payload_data": payload_data,
                "audit_checksum": final_checksum,
                "request_fingerprint": fingerprint,
                "created_at": created_at,
                "updated_at": updated_at,
            }
            storage_degraded = self.adapter.save_state(
                storage_record,
                allow_degraded_fallback=allow_fallback,
            )
            if storage_degraded and final_status != ScrubbingStatus.DEGRADED_COMPLETED:
                # Re-chain terminal transition to DEGRADED_COMPLETED and update fallback store
                any_degraded = True
                audit_trail.pop()
                final_status = ScrubbingStatus.DEGRADED_COMPLETED
                final_checksum = self._append_transition(
                    audit_trail=audit_trail,
                    record_id=record_id,
                    tenant_id=tenant_id,
                    from_status=ScrubbingStatus.ENQUEUED.value,
                    to_status=final_status,
                    payload_digest=scrubbed_digest,
                )
                payload_data["audit_trail"] = [t.model_dump(mode="json") for t in audit_trail]
                payload_data["degraded"] = True
                storage_record["status"] = final_status.value
                storage_record["audit_checksum"] = final_checksum
                storage_record["updated_at"] = _utc_now_iso()
                self.adapter.fallback_store.upsert_state(storage_record)

            response = ScrubRecordResponse(
                id=record_id,
                tenant_id=tenant_id,
                idempotency_key=idempotency_key,
                status=final_status,
                audit_checksum=final_checksum,
                request_fingerprint=fingerprint,
                scrubbed_payload=scrubbed_payload,
                scrubbing_report=report,
                deliveries=deliveries,
                cloud_event=cloud_event,
                audit_trail=audit_trail,
                replayed=False,
                degraded=any_degraded,
                dispatch_lag_ms=dispatch_lag_ms,
                created_at=created_at,
                updated_at=storage_record["updated_at"],
            )
            self.otel_buffer.record_span(
                name="zero_pii.ingress.execute",
                status="DEGRADED" if any_degraded else "OK",
                duration_ms=dispatch_lag_ms,
                attributes={
                    "tenant_id": tenant_id,
                    "record_id": record_id,
                    "total_redactions": report.total_redactions,
                    "targets_count": len(deliveries),
                },
            )
            return response, 201

    def stream_scrub(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        request: ScrubIngressRequest,
    ) -> Iterator[str]:
        """Yield SSE progress frames and the final CloudEvent domain frame."""
        yield (
            "event: progress\n"
            f"data: {canonical_json_bytes({'stage': 'SCRUBBING', 'tenant_id': tenant_id}).decode('utf-8')}\n\n"
        )
        try:
            response, status_code = self.execute_scrub_and_dispatch(
                tenant_id=tenant_id,
                idempotency_key=idempotency_key,
                request=request,
            )
            payload = {
                "http_status": status_code,
                "record": response.model_dump(mode="json"),
            }
            yield (f"event: {DOMAIN_EVENT_TYPE}\ndata: {canonical_json_bytes(payload).decode('utf-8')}\n\n")
        except ZeroPiiError as exc:
            yield (f"event: error\ndata: {canonical_json_bytes(exc.to_dict()).decode('utf-8')}\n\n")

    async def astream_scrub(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        request: ScrubIngressRequest,
    ) -> AsyncIterator[str]:
        """Async generator yielding SSE frames for ASGI streaming responses."""
        for chunk in self.stream_scrub(
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            request=request,
        ):
            yield chunk

    def get_record(self, tenant_id: str, record_id: str) -> ScrubRecordResponse:
        row = self.adapter.get_by_id(tenant_id, record_id)
        if row is None:
            raise RecordNotFoundError(record_id)
        return self._deserialize_record(row, replayed=False)

    def list_records(
        self,
        tenant_id: str,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> list[ScrubRecordResponse]:
        rows = self.adapter.list_by_tenant(tenant_id, limit=limit, offset=offset)
        return [self._deserialize_record(row, replayed=False) for row in rows]

    def verify_record_integrity(
        self,
        tenant_id: str,
        record_id: str,
    ) -> IntegrityVerificationResponse:
        """Recompute and verify the chained SHA-256 audit checksum and payload digest."""
        row = self.adapter.get_by_id(tenant_id, record_id)
        if row is None:
            raise RecordNotFoundError(record_id)

        payload_data = row["payload_data"]
        stored_checksum = str(row["audit_checksum"])
        raw_trail = payload_data.get("audit_trail", [])
        if not raw_trail:
            return IntegrityVerificationResponse(
                record_id=record_id,
                tenant_id=tenant_id,
                valid=False,
                expected_checksum="",
                stored_checksum=stored_checksum,
                transitions_verified=0,
                reason="Missing audit_trail in stored record.",
            )

        scrubbed_payload = payload_data.get("scrubbed_payload", {})
        current_payload_digest = compute_sha256_hex(canonical_json_bytes(scrubbed_payload))
        previous = GENESIS_CHECKSUM
        verified_count = 0

        for idx, raw_transition in enumerate(raw_trail):
            transition = AuditTransition.model_validate(raw_transition)
            if transition.previous_checksum != previous:
                return IntegrityVerificationResponse(
                    record_id=record_id,
                    tenant_id=tenant_id,
                    valid=False,
                    expected_checksum=previous,
                    stored_checksum=stored_checksum,
                    transitions_verified=verified_count,
                    reason=f"Broken chain link at transition index {idx}.",
                )
            expected = compute_audit_checksum(
                previous_checksum=previous,
                record_id=record_id,
                tenant_id=tenant_id,
                status=transition.to_status,
                payload_digest=transition.payload_digest,
            )
            if expected != transition.audit_checksum:
                return IntegrityVerificationResponse(
                    record_id=record_id,
                    tenant_id=tenant_id,
                    valid=False,
                    expected_checksum=expected,
                    stored_checksum=stored_checksum,
                    transitions_verified=verified_count,
                    reason=f"Checksum mismatch at transition index {idx}.",
                )
            if (
                transition.to_status
                in {
                    ScrubbingStatus.SCRUBBING.value,
                    ScrubbingStatus.ENQUEUED.value,
                    ScrubbingStatus.COMPLETED.value,
                    ScrubbingStatus.DEGRADED_COMPLETED.value,
                }
                and transition.payload_digest != current_payload_digest
            ):
                return IntegrityVerificationResponse(
                    record_id=record_id,
                    tenant_id=tenant_id,
                    valid=False,
                    expected_checksum=expected,
                    stored_checksum=stored_checksum,
                    transitions_verified=verified_count,
                    reason="Stored scrubbed_payload digest does not match audit trail.",
                )
            previous = expected
            verified_count += 1

        if previous != stored_checksum:
            return IntegrityVerificationResponse(
                record_id=record_id,
                tenant_id=tenant_id,
                valid=False,
                expected_checksum=previous,
                stored_checksum=stored_checksum,
                transitions_verified=verified_count,
                reason="Terminal audit_checksum column does not match recomputed chain.",
            )

        return IntegrityVerificationResponse(
            record_id=record_id,
            tenant_id=tenant_id,
            valid=True,
            expected_checksum=previous,
            stored_checksum=stored_checksum,
            transitions_verified=verified_count,
            reason=None,
        )

    def healthz(self) -> HealthStatusResponse:
        circuits = self.adapter.circuit_registry.snapshot()
        any_open = any(info["state"] != "CLOSED" for info in circuits.values())
        return HealthStatusResponse(
            status="degraded" if any_open else "ok",
            storage_backend=self.adapter.storage_backend_name,
            otel_buffered_spans=self.otel_buffer.size(),
            feature_flags=self.feature_flags.evaluate_all(),
            target_circuits=circuits,
        )
