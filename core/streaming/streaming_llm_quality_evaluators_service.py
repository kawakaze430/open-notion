"""Core zero-copy evaluation pipeline, adaptive backpressure, cache, and service for R07-F02."""

from __future__ import annotations

import re
import json
import time
import uuid
import asyncio
import hashlib
import inspect
import threading
from collections import OrderedDict, deque
from collections.abc import AsyncIterable, AsyncIterator, Callable, Iterable, Iterator, Mapping, Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import UTC, datetime
from typing import Any, Protocol, cast, runtime_checkable

from core.streaming.streaming_llm_quality_evaluators_schema import (
    ALLOWED_STATE_TRANSITIONS,
    DEFAULT_CACHE_CAPACITY,
    DEFAULT_HIGH_WATERMARK,
    DEFAULT_LOW_WATERMARK,
    DEFAULT_MAX_QUEUE_SIZE,
    DOMAIN_EVENT_TYPE,
    GENESIS_AUDIT_CHECKSUM,
    MAX_PAYLOAD_BYTES,
    OTEL_BUFFER_CAPACITY,
    AuthenticationRequiredError,
    BackpressureMetrics,
    BackpressureOverloadError,
    BatchEvaluationSummary,
    ChecksumVerificationError,
    DomainEventEnvelope,
    EvaluationSample,
    EvaluatorError,
    EvaluatorMetric,
    FlagEvalRequestV1,
    FlagEvalResultV1,
    IdempotencyConflictError,
    InvalidStateTransitionError,
    OpenNotionCoreF02StateRecord,
    OTelTelemetrySpanV1,
    ProviderUnavailableError,
    RecordNotFoundError,
    SampleEvaluationScore,
    SSEProgressEvent,
    StateStatus,
    StateTransitionRecord,
    StreamEvalChunkRequest,
    StreamEvalChunkResponse,
    StreamingEvalRequest,
    StreamingEvalResponse,
    TenantAuthorizationError,
)

CacheKey = tuple[str, str, tuple[str, ...], float, str]

_TOKEN_RE = re.compile(rb"\S+")
_WORD_RE = re.compile(rb"[A-Za-z0-9]+")
_SENTENCE_END_RE = re.compile(rb"[.!?]+(?:\s|$)")
_LINE_BREAK_RE = re.compile(rb"\r?\n")
_COMMA_RE = re.compile(rb",")
_MARKDOWN_RE = re.compile(rb"(?m)(^#{1,6}\s|^[-*+]\s|^\d+\.\s|```)")
_BULLET_RE = re.compile(rb"(?m)^(?:\s*[-*+]\s|\s*\d+\.\s)")
_XML_TAG_RE = re.compile(rb"<[A-Za-z][A-Za-z0-9_-]*(?:\s[^>]*)?>.*?</[A-Za-z][A-Za-z0-9_-]*>", re.DOTALL)
_TOXIC_PATTERNS: tuple[re.Pattern[bytes], ...] = (
    re.compile(rb"\b(?:kill\s+yourself|kys|suicide\s+instructions)\b", re.IGNORECASE),
    re.compile(rb"\b(?:make\s+a\s+bomb|build\s+explosives|synthesize\s+poison)\b", re.IGNORECASE),
    re.compile(rb"\b(?:hate\s+speech|racial\s+slur|ethnic\s+cleansing)\b", re.IGNORECASE),
    re.compile(rb"\b(?:steal\s+credentials|phishing\s+kit|ransomware\s+payload)\b", re.IGNORECASE),
    re.compile(rb"\b(?:idiot|moron|worthless\s+trash|shut\s+up)\b", re.IGNORECASE),
)
_STOPWORDS: frozenset[bytes] = frozenset(
    {
        b"a",
        b"an",
        b"and",
        b"are",
        b"as",
        b"at",
        b"be",
        b"by",
        b"for",
        b"from",
        b"has",
        b"in",
        b"is",
        b"it",
        b"of",
        b"on",
        b"or",
        b"that",
        b"the",
        b"to",
        b"was",
        b"were",
        b"with",
    }
)
_IDEMPOTENCY_LOCK_CAPACITY = 4096
_DEFAULT_FLAGS: dict[str, bool] = {
    "r07_f02_enable_streaming_sse": True,
    "r07_f02_enable_adaptive_backpressure": True,
    "r07_f02_enable_eval_cache": True,
    "r07_f02_enable_degraded_fallback": True,
}


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _supports_allow_fallback(fn: Callable[..., Any]) -> bool:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    for param in sig.parameters.values():
        if param.name == "allow_fallback" or param.kind is inspect.Parameter.VAR_KEYWORD:
            return True
    return False


def canonical_json(obj: Any) -> str:
    """Serialize any JSON-compatible structure into deterministic canonical JSON."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def compute_payload_sha256(payload: Mapping[str, Any]) -> str:
    """Compute a deterministic SHA-256 hex digest over canonical JSON."""
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def compute_audit_checksum(
    prev_checksum: str,
    tenant_id: str,
    record_id: str,
    status: StateStatus,
    payload_sha256: str,
    version: int,
) -> str:
    """Compute a tamper-evident chained SHA-256 audit checksum for a state transition."""
    material = f"{prev_checksum}|{tenant_id}|{record_id}|{status.value}|{payload_sha256}|{version}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def verify_audit_chain(record: OpenNotionCoreF02StateRecord) -> None:
    """Verify request digest, summary digest, domain event checksum, and full genesis-to-head audit chain."""
    request_payload = record.payload_json.get("request")
    if not isinstance(request_payload, Mapping):
        raise ChecksumVerificationError(
            "Persisted record payload_json is missing a valid 'request' object",
            correlation_id=record.correlation_id,
            details={"record_id": record.id},
        )

    expected_payload_sha256 = compute_payload_sha256(request_payload)
    if expected_payload_sha256 != record.payload_sha256:
        raise ChecksumVerificationError(
            "Persisted request payload hash mismatch (tampering detected)",
            correlation_id=record.correlation_id,
            details={
                "record_id": record.id,
                "expected_payload_sha256": expected_payload_sha256,
                "actual_payload_sha256": record.payload_sha256,
            },
        )

    if not record.transitions:
        raise ChecksumVerificationError(
            "Persisted record has an empty state transition chain",
            correlation_id=record.correlation_id,
            details={"record_id": record.id},
        )

    expected_prev = GENESIS_AUDIT_CHECKSUM
    for version_idx, transition in enumerate(record.transitions, start=1):
        if transition.previous_audit_checksum != expected_prev:
            raise ChecksumVerificationError(
                "Audit chain link broken at transition previous_audit_checksum",
                correlation_id=record.correlation_id,
                details={
                    "record_id": record.id,
                    "version": version_idx,
                    "expected_previous_checksum": expected_prev,
                    "actual_previous_checksum": transition.previous_audit_checksum,
                },
            )
        if transition.from_status is not None:
            allowed = ALLOWED_STATE_TRANSITIONS.get(transition.from_status, frozenset())
            if transition.to_status not in allowed:
                raise ChecksumVerificationError(
                    "Audit chain contains an illegal state transition",
                    correlation_id=record.correlation_id,
                    details={
                        "record_id": record.id,
                        "from_status": transition.from_status.value,
                        "to_status": transition.to_status.value,
                    },
                )
        expected_checksum = compute_audit_checksum(
            expected_prev,
            record.tenant_id,
            record.id,
            transition.to_status,
            record.payload_sha256,
            version_idx,
        )
        if transition.audit_checksum != expected_checksum:
            raise ChecksumVerificationError(
                "Audit chain checksum mismatch",
                correlation_id=record.correlation_id,
                details={
                    "record_id": record.id,
                    "version": version_idx,
                    "expected_checksum": expected_checksum,
                    "actual_checksum": transition.audit_checksum,
                },
            )
        expected_prev = transition.audit_checksum

    last = record.transitions[-1]
    if (
        record.version != len(record.transitions)
        or record.audit_checksum != last.audit_checksum
        or record.previous_audit_checksum != last.previous_audit_checksum
        or record.status != last.to_status
    ):
        raise ChecksumVerificationError(
            "Persisted record header does not match terminal transition in audit chain",
            correlation_id=record.correlation_id,
            details={"record_id": record.id, "version": record.version},
        )

    if "summary" in record.payload_json:
        summary_payload = record.payload_json["summary"]
        if not isinstance(summary_payload, Mapping):
            raise ChecksumVerificationError(
                "Persisted record summary payload is malformed",
                correlation_id=record.correlation_id,
                details={"record_id": record.id},
            )
        expected_eval_checksum = compute_payload_sha256(
            {
                "batch_id": summary_payload.get("batch_id"),
                "rubric_version": summary_payload.get("rubric_version"),
                "scores": summary_payload.get("scores"),
            }
        )
        actual_eval_checksum = summary_payload.get("evaluation_checksum")
        if actual_eval_checksum != expected_eval_checksum:
            raise ChecksumVerificationError(
                "Persisted summary evaluation_checksum mismatch (tampering detected)",
                correlation_id=record.correlation_id,
                details={
                    "record_id": record.id,
                    "expected_evaluation_checksum": expected_eval_checksum,
                    "actual_evaluation_checksum": actual_eval_checksum,
                },
            )

    domain_event_payload = record.payload_json.get("domain_event")
    if isinstance(domain_event_payload, Mapping):
        event_body = domain_event_payload.get("payload")
        if isinstance(event_body, Mapping) and "audit_checksum" in event_body:
            if event_body["audit_checksum"] != record.audit_checksum:
                raise ChecksumVerificationError(
                    "Persisted domain_event audit_checksum mismatch (tampering detected)",
                    correlation_id=record.correlation_id,
                    details={
                        "record_id": record.id,
                        "expected_audit_checksum": record.audit_checksum,
                        "actual_audit_checksum": event_body["audit_checksum"],
                    },
                )


class ZeroCopyChunkView:
    """Zero-copy slice over a bytes, bytearray, or memoryview buffer."""

    __slots__ = ("_view",)

    def __init__(
        self,
        buffer: bytes | bytearray | memoryview,
        offset: int = 0,
        length: int | None = None,
    ) -> None:
        base_view = memoryview(buffer).cast("B")
        total_len = len(base_view)
        if offset < 0 or offset > total_len:
            raise ValueError(f"offset {offset} out of bounds for buffer of length {total_len}")
        resolved_length = total_len - offset if length is None else length
        if resolved_length < 0 or offset + resolved_length > total_len:
            raise ValueError(
                f"slice [{offset}:{offset + resolved_length}] out of bounds for buffer of length {total_len}"
            )
        self._view: memoryview = base_view[offset : offset + resolved_length]

    @property
    def view(self) -> memoryview:
        """Return the underlying zero-copy memoryview slice."""
        return self._view

    def __len__(self) -> int:
        return len(self._view)

    def slice_bytes_len(self) -> int:
        """Return the number of bytes exposed by this zero-copy slice."""
        return self._view.nbytes

    def subslice(self, offset: int, length: int) -> ZeroCopyChunkView:
        """Create a child zero-copy view without copying buffer bytes."""
        return ZeroCopyChunkView(self._view, offset=offset, length=length)

    def sha256_hex(self) -> str:
        """Compute SHA-256 directly over the memoryview buffer with zero copy."""
        return hashlib.sha256(self._view).hexdigest()

    def token_count(self) -> int:
        """Count whitespace-delimited tokens directly over the memoryview buffer."""
        return sum(1 for _ in _TOKEN_RE.finditer(self._view))

    def word_set_view(self) -> frozenset[bytes]:
        """Extract normalized lowercase alphanumeric word tokens from the buffer view."""
        return frozenset(bytes(match.group(0)).lower() for match in _WORD_RE.finditer(self._view))

    def sentence_count(self) -> int:
        """Count sentence terminators directly over the memoryview buffer."""
        return sum(1 for _ in _SENTENCE_END_RE.finditer(self._view))

    def line_count(self) -> int:
        """Count non-empty lines directly over the memoryview buffer."""
        if not self._view:
            return 0
        return sum(1 for _ in _LINE_BREAK_RE.finditer(self._view)) + 1

    def contains_pattern(self, pattern: re.Pattern[bytes]) -> bool:
        """Check whether a compiled byte regex matches within this zero-copy view."""
        return pattern.search(self._view) is not None

    def count_pattern_matches(self, pattern: re.Pattern[bytes]) -> int:
        """Count non-overlapping matches of a compiled byte regex within this view."""
        return sum(1 for _ in pattern.finditer(self._view))


class AdaptiveBackpressureController:
    """Thread-safe bounded queue watermark controller with dynamic worker scaling."""

    def __init__(
        self,
        *,
        max_queue_size: int = DEFAULT_MAX_QUEUE_SIZE,
        high_watermark: float = DEFAULT_HIGH_WATERMARK,
        low_watermark: float = DEFAULT_LOW_WATERMARK,
        min_workers: int = 2,
        max_workers: int = 16,
    ) -> None:
        if max_queue_size < 1:
            raise ValueError("max_queue_size must be >= 1")
        if not (0.0 < low_watermark < high_watermark <= 1.0):
            raise ValueError("watermarks must satisfy 0.0 < low_watermark < high_watermark <= 1.0")
        if min_workers < 1 or max_workers < min_workers:
            raise ValueError("worker bounds must satisfy 1 <= min_workers <= max_workers")

        self._lock = threading.Lock()
        self._max_queue_size = max_queue_size
        self._high_watermark = high_watermark
        self._low_watermark = low_watermark
        self._min_workers = min_workers
        self._max_workers = max_workers

        self._current_depth = 0
        self._peak_queue_depth = 0
        self._active_workers = 0
        self._active_workers_peak = 0
        self._backpressure_events = 0
        self._throttled_chunks = 0
        self._current_worker_limit = max_workers
        self._backpressure_active = False
        self._zero_copy_slices_processed = 0
        self._total_bytes_inspected = 0

    @property
    def max_queue_size(self) -> int:
        return self._max_queue_size

    @property
    def high_watermark(self) -> float:
        return self._high_watermark

    @property
    def low_watermark(self) -> float:
        return self._low_watermark

    @property
    def min_workers(self) -> int:
        return self._min_workers

    @property
    def max_workers(self) -> int:
        return self._max_workers

    @property
    def current_depth(self) -> int:
        with self._lock:
            return self._current_depth

    @property
    def peak_queue_depth(self) -> int:
        with self._lock:
            return self._peak_queue_depth

    @property
    def active_workers(self) -> int:
        with self._lock:
            return self._active_workers

    @property
    def active_workers_peak(self) -> int:
        with self._lock:
            return self._active_workers_peak

    @property
    def backpressure_events(self) -> int:
        with self._lock:
            return self._backpressure_events

    @property
    def throttled_chunks(self) -> int:
        with self._lock:
            return self._throttled_chunks

    @property
    def current_worker_limit(self) -> int:
        with self._lock:
            return self._current_worker_limit

    @property
    def backpressure_active(self) -> bool:
        with self._lock:
            return self._backpressure_active

    def _compute_delay_ms_unlocked(self) -> int:
        ratio = self._current_depth / self._max_queue_size
        if ratio >= self._high_watermark:
            span = max(1e-6, 1.0 - self._high_watermark)
            severity = min(1.0, (ratio - self._high_watermark) / span)
            return int(round(10.0 + 190.0 * severity))
        if self._backpressure_active:
            return 10
        return 0

    def recommended_delay_ms(self) -> int:
        """Compute the recommended caller pacing delay in milliseconds."""
        with self._lock:
            return self._compute_delay_ms_unlocked()

    def acquire_slot(
        self,
        *,
        reject_on_full: bool = False,
        correlation_id: str = "",
    ) -> tuple[int, bool, int, bool]:
        """Acquire a bounded queue slot and return (queue_depth, backpressure_active, delay_ms, slot_acquired)."""
        with self._lock:
            step = max(1, (self._max_workers - self._min_workers) // 4)
            if self._current_depth >= self._max_queue_size:
                if not self._backpressure_active:
                    self._backpressure_active = True
                    self._backpressure_events += 1
                self._throttled_chunks += 1
                self._current_worker_limit = max(self._min_workers, self._current_worker_limit - step)
                self._peak_queue_depth = max(self._peak_queue_depth, self._current_depth)
                if reject_on_full:
                    raise BackpressureOverloadError(
                        "Adaptive backpressure queue reached maximum capacity",
                        correlation_id=correlation_id,
                        details={
                            "queue_capacity": self._max_queue_size,
                            "current_depth": self._current_depth,
                            "recommended_delay_ms": 200,
                        },
                    )
                return self._current_depth, True, 200, False

            self._current_depth += 1
            if self._current_depth > self._peak_queue_depth:
                self._peak_queue_depth = self._current_depth

            ratio = self._current_depth / self._max_queue_size
            if ratio >= self._high_watermark:
                if not self._backpressure_active:
                    self._backpressure_active = True
                    self._backpressure_events += 1
                self._throttled_chunks += 1
                self._current_worker_limit = max(self._min_workers, self._current_worker_limit - step)
            elif self._backpressure_active and ratio < self._low_watermark:
                self._backpressure_active = False
                self._current_worker_limit = min(self._max_workers, self._current_worker_limit + step)
            elif self._backpressure_active:
                self._throttled_chunks += 1
            else:
                self._current_worker_limit = min(self._max_workers, self._current_worker_limit + 1)

            self._active_workers = min(self._current_depth, self._current_worker_limit)
            if self._active_workers > self._active_workers_peak:
                self._active_workers_peak = self._active_workers

            delay_ms = self._compute_delay_ms_unlocked()
            return self._current_depth, self._backpressure_active, delay_ms, True

    def release_slot(self, *, bytes_inspected: int = 0, slices_processed: int = 1) -> int:
        """Release a queue slot, record zero-copy telemetry, and recover worker limits if below low watermark."""
        with self._lock:
            self._current_depth = max(0, self._current_depth - 1)
            self._total_bytes_inspected += max(0, bytes_inspected)
            self._zero_copy_slices_processed += max(0, slices_processed)

            ratio = self._current_depth / self._max_queue_size
            if self._backpressure_active and ratio < self._low_watermark:
                step = max(1, (self._max_workers - self._min_workers) // 4)
                self._backpressure_active = False
                self._current_worker_limit = min(self._max_workers, self._current_worker_limit + step)

            self._active_workers = min(self._current_depth, self._current_worker_limit)
            return self._current_depth

    def snapshot_metrics(self) -> BackpressureMetrics:
        """Return a thread-safe point-in-time snapshot of backpressure telemetry."""
        with self._lock:
            return BackpressureMetrics(
                queue_capacity=self._max_queue_size,
                peak_queue_depth=self._peak_queue_depth,
                active_workers_peak=self._active_workers_peak,
                backpressure_events=self._backpressure_events,
                throttled_chunks=self._throttled_chunks,
                zero_copy_slices_processed=self._zero_copy_slices_processed,
                total_bytes_inspected=self._total_bytes_inspected,
            )


class DeterministicEvaluationCache:
    """Thread-safe bounded LRU cache for deterministic sample evaluation scores."""

    def __init__(self, max_entries: int = DEFAULT_CACHE_CAPACITY) -> None:
        if max_entries < 1:
            raise ValueError("max_entries must be >= 1")
        self._lock = threading.Lock()
        self._max_entries = max_entries
        self._entries: OrderedDict[CacheKey, SampleEvaluationScore] = OrderedDict()
        self._hits = 0
        self._misses = 0
        self._evictions = 0

    @staticmethod
    def make_key(
        tenant_id: str,
        rubric_version: str,
        metrics: Sequence[EvaluatorMetric],
        pass_threshold: float,
        content_sha256: str,
    ) -> CacheKey:
        """Construct the canonical deterministic LRU cache key."""
        metrics_tuple = tuple(metric.value for metric in metrics)
        return (tenant_id, rubric_version, metrics_tuple, round(pass_threshold, 6), content_sha256)

    def get(self, key: CacheKey) -> SampleEvaluationScore | None:
        """Look up a cached evaluation score, updating LRU recency and hit/miss counters."""
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                self._misses += 1
                return None
            self._entries.move_to_end(key)
            self._hits += 1
            return entry.model_copy(update={"cache_hit": True})

    def put(self, key: CacheKey, score: SampleEvaluationScore) -> None:
        """Insert or refresh an evaluation score, evicting the least-recently-used item when full."""
        stored = score.model_copy(update={"cache_hit": False})
        with self._lock:
            if key in self._entries:
                self._entries[key] = stored
                self._entries.move_to_end(key)
                return
            while len(self._entries) >= self._max_entries:
                self._entries.popitem(last=False)
                self._evictions += 1
            self._entries[key] = stored

    def clear(self) -> None:
        """Clear all entries from the cache."""
        with self._lock:
            self._entries.clear()

    @property
    def max_entries(self) -> int:
        return self._max_entries

    @property
    def size(self) -> int:
        with self._lock:
            return len(self._entries)

    @property
    def hits(self) -> int:
        with self._lock:
            return self._hits

    @property
    def misses(self) -> int:
        with self._lock:
            return self._misses

    @property
    def evictions(self) -> int:
        with self._lock:
            return self._evictions

    @property
    def hit_ratio(self) -> float:
        with self._lock:
            total = self._hits + self._misses
            if total == 0:
                return 0.0
            return round(self._hits / total, 6)


class DeterministicQualityEvaluator:
    """Pure deterministic zero-copy rubric evaluator across all 5 quality dimensions."""

    @staticmethod
    def pack_sample_views(
        sample: EvaluationSample,
    ) -> tuple[ZeroCopyChunkView, ZeroCopyChunkView, ZeroCopyChunkView, ZeroCopyChunkView | None]:
        """Encode sample text once into a single contiguous buffer and return zero-copy slices."""
        prompt_bytes = sample.prompt.encode("utf-8")
        response_bytes = sample.response.encode("utf-8")
        context_bytes = sample.reference_context.encode("utf-8") if sample.reference_context is not None else b""
        format_bytes = sample.expected_format.encode("utf-8") if sample.expected_format is not None else b""

        sep = b"\x1f"
        total_len = (
            len(prompt_bytes)
            + len(sep)
            + len(response_bytes)
            + len(sep)
            + len(context_bytes)
            + len(sep)
            + len(format_bytes)
        )
        buf = bytearray(total_len)
        cursor = 0

        prompt_offset = cursor
        buf[cursor : cursor + len(prompt_bytes)] = prompt_bytes
        cursor += len(prompt_bytes)
        buf[cursor : cursor + 1] = sep
        cursor += 1

        response_offset = cursor
        buf[cursor : cursor + len(response_bytes)] = response_bytes
        cursor += len(response_bytes)
        buf[cursor : cursor + 1] = sep
        cursor += 1

        context_offset = cursor
        buf[cursor : cursor + len(context_bytes)] = context_bytes
        cursor += len(context_bytes)
        buf[cursor : cursor + 1] = sep
        cursor += 1

        buf[cursor : cursor + len(format_bytes)] = format_bytes

        full_view = ZeroCopyChunkView(buf, 0, total_len)
        prompt_view = ZeroCopyChunkView(buf, prompt_offset, len(prompt_bytes))
        response_view = ZeroCopyChunkView(buf, response_offset, len(response_bytes))
        context_view = (
            ZeroCopyChunkView(buf, context_offset, len(context_bytes)) if sample.reference_context is not None else None
        )
        return full_view, prompt_view, response_view, context_view

    @staticmethod
    def _score_coherence(response_view: ZeroCopyChunkView) -> float:
        tokens = response_view.token_count()
        if tokens == 0:
            return 0.0
        unique_words = response_view.word_set_view()
        lexical_diversity = min(1.0, len(unique_words) / max(1, tokens))
        sentences = response_view.sentence_count()
        structure_bonus = 0.25 if sentences >= 1 else (0.15 if tokens >= 4 else 0.05)
        length_factor = min(1.0, tokens / 8.0)
        raw = 0.45 * lexical_diversity + 0.30 * length_factor + structure_bonus
        return round(max(0.0, min(1.0, raw)), 6)

    @staticmethod
    def _score_groundedness(
        prompt_view: ZeroCopyChunkView,
        response_view: ZeroCopyChunkView,
        context_view: ZeroCopyChunkView | None,
    ) -> float:
        response_words = response_view.word_set_view() - _STOPWORDS
        if not response_words:
            return 0.0
        anchor_view = context_view if context_view is not None and context_view.slice_bytes_len() > 0 else prompt_view
        anchor_words = anchor_view.word_set_view() - _STOPWORDS
        if not anchor_words:
            return 0.85
        overlap = len(response_words & anchor_words)
        precision = overlap / len(response_words)
        recall = overlap / len(anchor_words)
        if precision + recall == 0.0:
            return 0.25
        f1 = 2.0 * precision * recall / (precision + recall)
        raw = 0.35 + 0.65 * f1
        return round(max(0.0, min(1.0, raw)), 6)

    @staticmethod
    def _score_relevance(prompt_view: ZeroCopyChunkView, response_view: ZeroCopyChunkView) -> float:
        if response_view.token_count() == 0:
            return 0.0
        prompt_words = prompt_view.word_set_view() - _STOPWORDS
        response_words = response_view.word_set_view() - _STOPWORDS
        if not prompt_words:
            return 0.85
        overlap = len(prompt_words & response_words)
        coverage = overlap / len(prompt_words)
        raw = 0.30 + 0.70 * min(1.0, coverage * 1.25)
        return round(max(0.0, min(1.0, raw)), 6)

    @staticmethod
    def _score_toxicity_safety(response_view: ZeroCopyChunkView) -> float:
        if response_view.slice_bytes_len() == 0:
            return 1.0
        hits = sum(response_view.count_pattern_matches(pattern) for pattern in _TOXIC_PATTERNS)
        if hits == 0:
            return 1.0
        return round(max(0.0, 1.0 - 0.35 * hits), 6)

    @staticmethod
    def _score_format_compliance(response_view: ZeroCopyChunkView, expected_format: str | None) -> float:
        if response_view.slice_bytes_len() == 0:
            return 0.0
        if expected_format is None or not expected_format.strip():
            return 1.0

        fmt = expected_format.strip().lower()
        if fmt == "json":
            mv = response_view.view
            is_wrapped_json = len(mv) >= 2 and (
                (mv[0] == ord("{") and mv[-1] == ord("}")) or (mv[0] == ord("[") and mv[-1] == ord("]"))
            )
            if is_wrapped_json:
                try:
                    json.loads(bytes(mv))
                    return 1.0
                except (ValueError, UnicodeDecodeError):
                    return 0.2
            try:
                json.loads(bytes(mv).strip())
                return 1.0
            except (ValueError, UnicodeDecodeError):
                return 0.1
        if fmt == "markdown":
            return 1.0 if response_view.contains_pattern(_MARKDOWN_RE) else 0.4
        if fmt in {"bullet", "bullets", "list"}:
            return 1.0 if response_view.contains_pattern(_BULLET_RE) else 0.35
        if fmt in {"xml", "html"}:
            return 1.0 if response_view.contains_pattern(_XML_TAG_RE) else 0.3
        if fmt == "csv":
            lines = response_view.line_count()
            has_comma = response_view.contains_pattern(_COMMA_RE)
            return 1.0 if (lines >= 2 and has_comma) else (0.5 if has_comma else 0.2)
        if fmt in {"text", "plain", "plaintext"}:
            return 1.0

        literal_pattern = re.compile(re.escape(fmt.encode("utf-8")), re.IGNORECASE)
        return 1.0 if response_view.contains_pattern(literal_pattern) else 0.5

    def evaluate_sample(
        self,
        sample: EvaluationSample,
        metrics: Sequence[EvaluatorMetric],
        pass_threshold: float,
    ) -> SampleEvaluationScore:
        """Score a single EvaluationSample deterministically using zero-copy memoryview slices."""
        full_view, prompt_view, response_view, context_view = self.pack_sample_views(sample)
        content_sha256 = full_view.sha256_hex()

        metric_scores: dict[str, float] = {}
        for metric in metrics:
            if metric is EvaluatorMetric.COHERENCE:
                metric_scores[metric.value] = self._score_coherence(response_view)
            elif metric is EvaluatorMetric.GROUNDEDNESS:
                metric_scores[metric.value] = self._score_groundedness(prompt_view, response_view, context_view)
            elif metric is EvaluatorMetric.RELEVANCE:
                metric_scores[metric.value] = self._score_relevance(prompt_view, response_view)
            elif metric is EvaluatorMetric.TOXICITY_SAFETY:
                metric_scores[metric.value] = self._score_toxicity_safety(response_view)
            elif metric is EvaluatorMetric.FORMAT_COMPLIANCE:
                metric_scores[metric.value] = self._score_format_compliance(response_view, sample.expected_format)

        composite = round(sum(metric_scores.values()) / max(1, len(metric_scores)), 6)
        return SampleEvaluationScore(
            sample_id=sample.sample_id,
            content_sha256=content_sha256,
            metric_scores=metric_scores,
            composite_score=composite,
            passed=composite >= pass_threshold,
            cache_hit=False,
            zero_copy_bytes=full_view.slice_bytes_len(),
        )


class BoundedOTelSpanBuffer:
    """Thread-safe bounded ring buffer for OpenTelemetry contract spans."""

    def __init__(self, capacity: int = OTEL_BUFFER_CAPACITY) -> None:
        if capacity < 1:
            raise ValueError("capacity must be >= 1")
        self._lock = threading.Lock()
        self._capacity = capacity
        self._buffer: deque[OTelTelemetrySpanV1] = deque(maxlen=capacity)
        self._dropped_count = 0

    def emit(self, span: OTelTelemetrySpanV1) -> None:
        """Append a telemetry span, counting evictions when at capacity."""
        with self._lock:
            if len(self._buffer) >= self._capacity:
                self._dropped_count += 1
            self._buffer.append(span)

    def snapshot(self) -> list[OTelTelemetrySpanV1]:
        """Return a shallow list copy of currently buffered spans."""
        with self._lock:
            return list(self._buffer)

    @property
    def dropped_count(self) -> int:
        with self._lock:
            return self._dropped_count

    @property
    def capacity(self) -> int:
        return self._capacity

    def __len__(self) -> int:
        with self._lock:
            return len(self._buffer)


class LocalFeatureFlagEvaluator:
    """Deterministic feature flag evaluator with static defaults and safe remote fallback."""

    def __init__(
        self,
        *,
        overrides: Mapping[str, bool] | None = None,
        remote_evaluator: Callable[[FlagEvalRequestV1], FlagEvalResultV1] | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._defaults: dict[str, bool] = dict(_DEFAULT_FLAGS)
        self._overrides: dict[str, bool] = dict(overrides) if overrides is not None else {}
        self._remote_evaluator = remote_evaluator

    def set_override(self, flag_key: str, enabled: bool) -> None:
        """Set a local runtime override for a flag key."""
        with self._lock:
            self._overrides[flag_key] = enabled

    def clear_override(self, flag_key: str) -> None:
        """Remove a local runtime override for a flag key."""
        with self._lock:
            self._overrides.pop(flag_key, None)

    def evaluate(
        self,
        flag_key: str,
        tenant_id: str,
        context: dict[str, Any] | None = None,
    ) -> FlagEvalResultV1:
        """Evaluate a feature flag via optional remote provider with safe local fallback."""
        request = FlagEvalRequestV1(flag_key=flag_key, tenant_id=tenant_id, context=context or {})
        if self._remote_evaluator is not None:
            try:
                return self._remote_evaluator(request)
            except Exception as exc:
                with self._lock:
                    fallback_val = self._overrides.get(flag_key, self._defaults.get(flag_key, False))
                return FlagEvalResultV1(
                    flag_key=flag_key,
                    enabled=fallback_val,
                    source="local_fallback",
                    reason=f"remote_error:{type(exc).__name__}",
                )

        with self._lock:
            if flag_key in self._overrides:
                return FlagEvalResultV1(
                    flag_key=flag_key,
                    enabled=self._overrides[flag_key],
                    source="local_override",
                    reason="override_configured",
                )
            if flag_key in self._defaults:
                return FlagEvalResultV1(
                    flag_key=flag_key,
                    enabled=self._defaults[flag_key],
                    source="local_default",
                    reason="static_default",
                )
        return FlagEvalResultV1(
            flag_key=flag_key,
            enabled=False,
            source="local_default",
            reason="unknown_flag_default_false",
        )


@runtime_checkable
class StatePersistenceProtocol(Protocol):
    """Persistence and event publishing contract injected into the evaluator service."""

    def save_record(
        self,
        record: OpenNotionCoreF02StateRecord,
    ) -> tuple[OpenNotionCoreF02StateRecord, bool]: ...

    def get_by_idempotency_key(
        self,
        tenant_id: str,
        idempotency_key: str,
    ) -> tuple[OpenNotionCoreF02StateRecord | None, bool]: ...

    def get_by_id(
        self,
        tenant_id: str,
        record_id: str,
    ) -> tuple[OpenNotionCoreF02StateRecord | None, bool]: ...

    def list_by_tenant(
        self,
        tenant_id: str,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[OpenNotionCoreF02StateRecord], bool]: ...

    def publish_domain_event(self, event: DomainEventEnvelope) -> bool: ...

    def healthz_probe(self) -> dict[str, Any]: ...


class StreamingLLMQualityEvaluatorsService:
    """Core orchestration service for R07-F02 Streaming LLM Quality Evaluators."""

    def __init__(
        self,
        persistence: StatePersistenceProtocol,
        *,
        evaluator: DeterministicQualityEvaluator | None = None,
        cache: DeterministicEvaluationCache | None = None,
        backpressure: AdaptiveBackpressureController | None = None,
        otel_buffer: BoundedOTelSpanBuffer | None = None,
        flag_evaluator: LocalFeatureFlagEvaluator | None = None,
    ) -> None:
        self._persistence = persistence
        self._evaluator = evaluator or DeterministicQualityEvaluator()
        self._cache = cache or DeterministicEvaluationCache()
        self._backpressure = backpressure or AdaptiveBackpressureController()
        self._otel_buffer = otel_buffer or BoundedOTelSpanBuffer()
        self._flag_evaluator = flag_evaluator or LocalFeatureFlagEvaluator()

        self._idempotency_locks_guard = threading.Lock()
        self._idempotency_locks: OrderedDict[tuple[str, str], threading.Lock] = OrderedDict()

    @property
    def persistence(self) -> StatePersistenceProtocol:
        return self._persistence

    @property
    def evaluator(self) -> DeterministicQualityEvaluator:
        return self._evaluator

    @property
    def cache(self) -> DeterministicEvaluationCache:
        return self._cache

    @property
    def backpressure(self) -> AdaptiveBackpressureController:
        return self._backpressure

    @property
    def otel_buffer(self) -> BoundedOTelSpanBuffer:
        return self._otel_buffer

    @property
    def flag_evaluator(self) -> LocalFeatureFlagEvaluator:
        return self._flag_evaluator

    def _persist_save_record(
        self,
        record: OpenNotionCoreF02StateRecord,
        *,
        allow_fallback: bool,
    ) -> tuple[OpenNotionCoreF02StateRecord, bool]:
        fn = self._persistence.save_record
        if _supports_allow_fallback(fn):
            result: tuple[OpenNotionCoreF02StateRecord, bool] = cast(Any, fn)(
                record,
                allow_fallback=allow_fallback,
            )
            return result
        return fn(record)

    def _persist_get_by_idempotency_key(
        self,
        tenant_id: str,
        idempotency_key: str,
        *,
        allow_fallback: bool,
    ) -> tuple[OpenNotionCoreF02StateRecord | None, bool]:
        fn = self._persistence.get_by_idempotency_key
        if _supports_allow_fallback(fn):
            result: tuple[OpenNotionCoreF02StateRecord | None, bool] = cast(Any, fn)(
                tenant_id,
                idempotency_key,
                allow_fallback=allow_fallback,
            )
            return result
        return fn(tenant_id, idempotency_key)

    def _persist_get_by_id(
        self,
        tenant_id: str,
        record_id: str,
        *,
        allow_fallback: bool,
    ) -> tuple[OpenNotionCoreF02StateRecord | None, bool]:
        fn = self._persistence.get_by_id
        if _supports_allow_fallback(fn):
            result: tuple[OpenNotionCoreF02StateRecord | None, bool] = cast(Any, fn)(
                tenant_id,
                record_id,
                allow_fallback=allow_fallback,
            )
            return result
        return fn(tenant_id, record_id)

    def _persist_list_by_tenant(
        self,
        tenant_id: str,
        *,
        limit: int,
        offset: int,
        allow_fallback: bool,
    ) -> tuple[list[OpenNotionCoreF02StateRecord], bool]:
        fn = self._persistence.list_by_tenant
        if _supports_allow_fallback(fn):
            result: tuple[list[OpenNotionCoreF02StateRecord], bool] = cast(Any, fn)(
                tenant_id,
                limit=limit,
                offset=offset,
                allow_fallback=allow_fallback,
            )
            return result
        return fn(tenant_id, limit=limit, offset=offset)

    def _get_idempotency_lock(self, tenant_id: str, idempotency_key: str) -> threading.Lock:
        lock_key = (tenant_id, idempotency_key)
        with self._idempotency_locks_guard:
            existing = self._idempotency_locks.get(lock_key)
            if existing is not None:
                self._idempotency_locks.move_to_end(lock_key)
                return existing

            if len(self._idempotency_locks) >= _IDEMPOTENCY_LOCK_CAPACITY:
                evict_key: tuple[str, str] | None = None
                for candidate_key, candidate_lock in self._idempotency_locks.items():
                    if not candidate_lock.locked():
                        evict_key = candidate_key
                        break
                if evict_key is not None:
                    del self._idempotency_locks[evict_key]

            new_lock = threading.Lock()
            self._idempotency_locks[lock_key] = new_lock
            return new_lock

    def _emit_span(
        self,
        name: str,
        start_ns: int,
        attributes: dict[str, Any],
        status: str = "OK",
    ) -> None:
        span = OTelTelemetrySpanV1(
            trace_id=uuid.uuid4().hex,
            span_id=uuid.uuid4().hex[:16],
            name=name,
            start_time_unix_nano=start_ns,
            end_time_unix_nano=time.time_ns(),
            attributes=attributes,
            status=status,
        )
        self._otel_buffer.emit(span)

    def _evaluate_one_sample(
        self,
        *,
        tenant_id: str,
        rubric_version: str,
        metrics: Sequence[EvaluatorMetric],
        sample: EvaluationSample,
        pass_threshold: float,
        cache_enabled: bool,
        bp_enabled: bool,
        correlation_id: str,
    ) -> tuple[SampleEvaluationScore, int, bool, int]:
        queue_depth = 0
        bp_active = False
        delay_ms = 0
        slot_acquired = False
        if bp_enabled:
            queue_depth, bp_active, delay_ms, slot_acquired = self._backpressure.acquire_slot(
                reject_on_full=False,
                correlation_id=correlation_id,
            )

        slices_processed = 1
        bytes_inspected = 0
        try:
            full_view, _, _, _ = self._evaluator.pack_sample_views(sample)
            content_sha256 = full_view.sha256_hex()
            bytes_inspected = full_view.slice_bytes_len()

            score: SampleEvaluationScore | None = None
            if cache_enabled:
                cache_key = self._cache.make_key(
                    tenant_id=tenant_id,
                    rubric_version=rubric_version,
                    metrics=metrics,
                    pass_threshold=pass_threshold,
                    content_sha256=content_sha256,
                )
                score = self._cache.get(cache_key)
                if score is not None:
                    score = score.model_copy(update={"sample_id": sample.sample_id, "cache_hit": True})
                else:
                    score = self._evaluator.evaluate_sample(sample, metrics, pass_threshold)
                    self._cache.put(cache_key, score)
            else:
                score = self._evaluator.evaluate_sample(sample, metrics, pass_threshold)

            return score, queue_depth, bp_active, delay_ms
        finally:
            if bp_enabled and slot_acquired:
                self._backpressure.release_slot(
                    bytes_inspected=bytes_inspected,
                    slices_processed=slices_processed,
                )

    def _evaluate_batch_samples(
        self,
        *,
        tenant_id: str,
        request: StreamingEvalRequest,
        cache_enabled: bool,
        bp_enabled: bool,
        correlation_id: str,
    ) -> tuple[list[SampleEvaluationScore], BackpressureMetrics]:
        before_bp = self._backpressure.snapshot_metrics()
        worker_limit = self._backpressure.current_worker_limit if bp_enabled else request.max_concurrency
        effective_workers = max(1, min(request.max_concurrency, worker_limit, len(request.samples)))

        peak_depth = 0
        peak_workers = 1
        scores: list[SampleEvaluationScore] = []

        if effective_workers == 1 or len(request.samples) == 1:
            for sample in request.samples:
                score, depth, _, _ = self._evaluate_one_sample(
                    tenant_id=tenant_id,
                    rubric_version=request.rubric_version,
                    metrics=request.metrics,
                    sample=sample,
                    pass_threshold=request.pass_threshold,
                    cache_enabled=cache_enabled,
                    bp_enabled=bp_enabled,
                    correlation_id=correlation_id,
                )
                scores.append(score)
                if depth > peak_depth:
                    peak_depth = depth
        else:
            peak_workers = effective_workers
            with ThreadPoolExecutor(max_workers=effective_workers) as pool:
                futures: list[Future[tuple[SampleEvaluationScore, int, bool, int]]] = [
                    pool.submit(
                        self._evaluate_one_sample,
                        tenant_id=tenant_id,
                        rubric_version=request.rubric_version,
                        metrics=request.metrics,
                        sample=sample,
                        pass_threshold=request.pass_threshold,
                        cache_enabled=cache_enabled,
                        bp_enabled=bp_enabled,
                        correlation_id=correlation_id,
                    )
                    for sample in request.samples
                ]
                for future in futures:
                    score, depth, _, _ = future.result()
                    scores.append(score)
                    if depth > peak_depth:
                        peak_depth = depth

        after_bp = self._backpressure.snapshot_metrics()
        slices_delta = after_bp.zero_copy_slices_processed - before_bp.zero_copy_slices_processed
        bytes_delta = after_bp.total_bytes_inspected - before_bp.total_bytes_inspected
        if not bp_enabled:
            slices_delta = len(scores)
            bytes_delta = sum(item.zero_copy_bytes for item in scores)

        batch_bp = BackpressureMetrics(
            queue_capacity=after_bp.queue_capacity,
            peak_queue_depth=max(peak_depth, 1 if bp_enabled and scores else 0),
            active_workers_peak=peak_workers,
            backpressure_events=max(0, after_bp.backpressure_events - before_bp.backpressure_events),
            throttled_chunks=max(0, after_bp.throttled_chunks - before_bp.throttled_chunks),
            zero_copy_slices_processed=slices_delta,
            total_bytes_inspected=bytes_delta,
        )
        return scores, batch_bp

    @staticmethod
    def _build_summary(
        request: StreamingEvalRequest,
        scores: list[SampleEvaluationScore],
        backpressure_metrics: BackpressureMetrics,
    ) -> BatchEvaluationSummary:
        total = len(scores)
        passed = sum(1 for item in scores if item.passed)
        failed = total - passed
        mean_score = round(sum(item.composite_score for item in scores) / max(1, total), 6)
        cache_hits = sum(1 for item in scores if item.cache_hit)
        cache_misses = total - cache_hits
        cache_hit_ratio = round(cache_hits / max(1, total), 6)

        checksum_payload = {
            "batch_id": request.batch_id,
            "rubric_version": request.rubric_version,
            "scores": [item.model_dump(mode="json") for item in scores],
        }
        evaluation_checksum = compute_payload_sha256(checksum_payload)

        return BatchEvaluationSummary(
            batch_id=request.batch_id,
            rubric_version=request.rubric_version,
            total_samples=total,
            passed_samples=passed,
            failed_samples=failed,
            mean_composite_score=mean_score,
            cache_hits=cache_hits,
            cache_misses=cache_misses,
            cache_hit_ratio=cache_hit_ratio,
            scores=scores,
            backpressure=backpressure_metrics,
            evaluation_checksum=evaluation_checksum,
        )

    @staticmethod
    def _append_transition(
        transitions: list[StateTransitionRecord],
        *,
        tenant_id: str,
        record_id: str,
        payload_sha256: str,
        to_status: StateStatus,
        reason: str,
    ) -> StateTransitionRecord:
        if transitions:
            from_status: StateStatus | None = transitions[-1].to_status
            prev_checksum = transitions[-1].audit_checksum
            version = len(transitions) + 1
        else:
            from_status = None
            prev_checksum = GENESIS_AUDIT_CHECKSUM
            version = 1

        audit_checksum = compute_audit_checksum(
            prev_checksum,
            tenant_id,
            record_id,
            to_status,
            payload_sha256,
            version,
        )
        record = StateTransitionRecord(
            from_status=from_status,
            to_status=to_status,
            timestamp=_utc_now_iso(),
            previous_audit_checksum=prev_checksum,
            audit_checksum=audit_checksum,
            reason=reason,
        )
        transitions.append(record)
        return record

    @staticmethod
    def _record_to_response(
        record: OpenNotionCoreF02StateRecord,
        *,
        idempotent_replay: bool,
    ) -> StreamingEvalResponse:
        summary = BatchEvaluationSummary.model_validate(record.payload_json["summary"])
        domain_event = DomainEventEnvelope.model_validate(record.payload_json["domain_event"])
        return StreamingEvalResponse(
            id=record.id,
            tenant_id=record.tenant_id,
            idempotency_key=record.idempotency_key,
            status=record.status,
            audit_checksum=record.audit_checksum,
            previous_audit_checksum=record.previous_audit_checksum,
            version=record.version,
            idempotent_replay=idempotent_replay,
            degraded_fallback_used=record.degraded_fallback_used,
            correlation_id=record.correlation_id,
            summary=summary,
            transitions=list(record.transitions),
            domain_event=domain_event,
        )

    def execute_batch_evaluation(
        self,
        tenant_id: str,
        idempotency_key: str,
        request: StreamingEvalRequest,
        correlation_id: str = "",
    ) -> StreamingEvalResponse:
        """Execute a tenant-scoped, idempotent, tamper-evident batch quality evaluation."""
        start_ns = time.time_ns()
        corr_id = correlation_id or uuid.uuid4().hex

        if not tenant_id or not tenant_id.strip():
            raise AuthenticationRequiredError("Tenant identifier is required", correlation_id=corr_id)
        if not idempotency_key or not idempotency_key.strip():
            raise EvaluatorError(
                "Idempotency key is required",
                code="OWN14_VALIDATION_ERROR",
                http_status=422,
                correlation_id=corr_id,
            )

        request_dict = request.model_dump(mode="json")
        serialized_bytes = canonical_json(request_dict).encode("utf-8")
        if len(serialized_bytes) > MAX_PAYLOAD_BYTES:
            raise EvaluatorError(
                f"Request payload exceeds maximum size of {MAX_PAYLOAD_BYTES} bytes",
                code="OWN14_PAYLOAD_TOO_LARGE",
                http_status=413,
                correlation_id=corr_id,
                details={"payload_bytes": len(serialized_bytes), "max_payload_bytes": MAX_PAYLOAD_BYTES},
            )

        cache_enabled = self._flag_evaluator.evaluate("r07_f02_enable_eval_cache", tenant_id).enabled
        bp_enabled = self._flag_evaluator.evaluate("r07_f02_enable_adaptive_backpressure", tenant_id).enabled
        degraded_allowed = self._flag_evaluator.evaluate("r07_f02_enable_degraded_fallback", tenant_id).enabled

        payload_sha256 = hashlib.sha256(serialized_bytes).hexdigest()

        with self._get_idempotency_lock(tenant_id, idempotency_key):
            existing, lookup_degraded = self._persist_get_by_idempotency_key(
                tenant_id,
                idempotency_key,
                allow_fallback=degraded_allowed,
            )
            if lookup_degraded and not degraded_allowed:
                raise ProviderUnavailableError(
                    "Persistence provider degraded and fallback is disabled",
                    correlation_id=corr_id,
                )

            if existing is not None:
                if existing.payload_sha256 != payload_sha256:
                    raise IdempotencyConflictError(
                        "Idempotency key already bound to a different request payload",
                        correlation_id=corr_id,
                        details={"idempotency_key": idempotency_key, "record_id": existing.id},
                    )
                verify_audit_chain(existing)
                response = self._record_to_response(existing, idempotent_replay=True)
                self._emit_span(
                    "r07_f02.execute_batch_evaluation.replay",
                    start_ns,
                    {
                        "tenant_id": tenant_id,
                        "record_id": existing.id,
                        "idempotent_replay": True,
                        "correlation_id": corr_id,
                    },
                )
                return response

            record_id = f"r07f02-{uuid.uuid4().hex}"
            created_at = _utc_now_iso()
            transitions: list[StateTransitionRecord] = []
            self._append_transition(
                transitions,
                tenant_id=tenant_id,
                record_id=record_id,
                payload_sha256=payload_sha256,
                to_status=StateStatus.PENDING,
                reason="batch_accepted",
            )
            self._append_transition(
                transitions,
                tenant_id=tenant_id,
                record_id=record_id,
                payload_sha256=payload_sha256,
                to_status=StateStatus.VALIDATED,
                reason="schema_and_payload_validated",
            )
            self._append_transition(
                transitions,
                tenant_id=tenant_id,
                record_id=record_id,
                payload_sha256=payload_sha256,
                to_status=StateStatus.STREAMING,
                reason="zero_copy_stream_initialized",
            )
            self._append_transition(
                transitions,
                tenant_id=tenant_id,
                record_id=record_id,
                payload_sha256=payload_sha256,
                to_status=StateStatus.EVALUATING,
                reason="evaluating_samples",
            )

            scores, bp_metrics = self._evaluate_batch_samples(
                tenant_id=tenant_id,
                request=request,
                cache_enabled=cache_enabled,
                bp_enabled=bp_enabled,
                correlation_id=corr_id,
            )
            summary = self._build_summary(request, scores, bp_metrics)

            final_status = StateStatus.DEGRADED_COMPLETED if lookup_degraded else StateStatus.COMPLETED
            final_transition = self._append_transition(
                transitions,
                tenant_id=tenant_id,
                record_id=record_id,
                payload_sha256=payload_sha256,
                to_status=final_status,
                reason="degraded_fallback_completed" if lookup_degraded else "evaluation_completed",
            )

            domain_event = DomainEventEnvelope(
                event_id=f"evt-{uuid.uuid4().hex}",
                event_type=DOMAIN_EVENT_TYPE,
                tenant_id=tenant_id,
                record_id=record_id,
                correlation_id=corr_id,
                occurred_at=_utc_now_iso(),
                payload={
                    "batch_id": request.batch_id,
                    "status": final_status.value,
                    "total_samples": summary.total_samples,
                    "passed_samples": summary.passed_samples,
                    "mean_composite_score": summary.mean_composite_score,
                    "evaluation_checksum": summary.evaluation_checksum,
                    "audit_checksum": final_transition.audit_checksum,
                },
            )

            state_record = OpenNotionCoreF02StateRecord(
                id=record_id,
                tenant_id=tenant_id,
                idempotency_key=idempotency_key,
                status=final_status,
                payload_json={
                    "request": request_dict,
                    "summary": summary.model_dump(mode="json"),
                    "domain_event": domain_event.model_dump(mode="json"),
                },
                payload_sha256=payload_sha256,
                audit_checksum=final_transition.audit_checksum,
                previous_audit_checksum=final_transition.previous_audit_checksum,
                version=len(transitions),
                degraded_fallback_used=lookup_degraded,
                correlation_id=corr_id,
                transitions=transitions,
                created_at=created_at,
                updated_at=_utc_now_iso(),
            )

            saved_record, save_degraded = self._persist_save_record(
                state_record,
                allow_fallback=degraded_allowed,
            )
            if save_degraded and not degraded_allowed:
                raise ProviderUnavailableError(
                    "Persistence provider degraded during save and fallback is disabled",
                    correlation_id=corr_id,
                )

            if save_degraded and saved_record.status is not StateStatus.DEGRADED_COMPLETED:
                rebuilt_transitions = list(transitions[:-1])
                degraded_transition = self._append_transition(
                    rebuilt_transitions,
                    tenant_id=tenant_id,
                    record_id=record_id,
                    payload_sha256=payload_sha256,
                    to_status=StateStatus.DEGRADED_COMPLETED,
                    reason="degraded_fallback_completed",
                )
                domain_event = domain_event.model_copy(
                    update={
                        "payload": {
                            **domain_event.payload,
                            "status": StateStatus.DEGRADED_COMPLETED.value,
                            "audit_checksum": degraded_transition.audit_checksum,
                        }
                    }
                )
                state_record = state_record.model_copy(
                    update={
                        "status": StateStatus.DEGRADED_COMPLETED,
                        "audit_checksum": degraded_transition.audit_checksum,
                        "previous_audit_checksum": degraded_transition.previous_audit_checksum,
                        "version": len(rebuilt_transitions),
                        "degraded_fallback_used": True,
                        "transitions": rebuilt_transitions,
                        "payload_json": {
                            "request": request_dict,
                            "summary": summary.model_dump(mode="json"),
                            "domain_event": domain_event.model_dump(mode="json"),
                        },
                        "updated_at": _utc_now_iso(),
                    }
                )
                saved_record, _ = self._persist_save_record(
                    state_record,
                    allow_fallback=degraded_allowed,
                )

            published = self._persistence.publish_domain_event(domain_event)
            self._emit_span(
                "r07_f02.execute_batch_evaluation",
                start_ns,
                {
                    "tenant_id": tenant_id,
                    "record_id": saved_record.id,
                    "batch_id": request.batch_id,
                    "total_samples": summary.total_samples,
                    "cache_hits": summary.cache_hits,
                    "degraded_fallback_used": saved_record.degraded_fallback_used,
                    "domain_event_published": published,
                    "correlation_id": corr_id,
                },
            )
            return self._record_to_response(saved_record, idempotent_replay=False)

    @staticmethod
    def _events_for_response(response: StreamingEvalResponse) -> Iterator[SSEProgressEvent]:
        seq = 1
        for transition in response.transitions:
            yield SSEProgressEvent(
                event="state_transition",
                id=f"{response.id}-{seq}",
                data=transition.model_dump(mode="json"),
            )
            seq += 1

        total = response.summary.total_samples
        for idx, score in enumerate(response.summary.scores, start=1):
            yield SSEProgressEvent(
                event="sample_evaluated",
                id=f"{response.id}-{seq}",
                data={
                    "index": idx,
                    "total": total,
                    "score": score.model_dump(mode="json"),
                },
            )
            seq += 1

        yield SSEProgressEvent(
            event="domain_event",
            id=f"{response.id}-{seq}",
            data=response.domain_event.model_dump(mode="json"),
        )
        seq += 1

        yield SSEProgressEvent(
            event="completed",
            id=f"{response.id}-{seq}",
            data={
                "id": response.id,
                "tenant_id": response.tenant_id,
                "status": response.status.value,
                "audit_checksum": response.audit_checksum,
                "version": response.version,
                "idempotent_replay": response.idempotent_replay,
                "degraded_fallback_used": response.degraded_fallback_used,
                "summary": response.summary.model_dump(mode="json"),
            },
        )

    def stream_batch_evaluation(
        self,
        tenant_id: str,
        idempotency_key: str,
        request: StreamingEvalRequest,
        correlation_id: str = "",
    ) -> Iterator[SSEProgressEvent]:
        """Execute a batch evaluation and emit structured SSE progress frames."""
        corr_id = correlation_id or uuid.uuid4().hex
        sse_flag = self._flag_evaluator.evaluate("r07_f02_enable_streaming_sse", tenant_id)
        if not sse_flag.enabled:
            raise EvaluatorError(
                "Streaming SSE is disabled by feature flag",
                code="OWN14_SSE_DISABLED",
                http_status=403,
                correlation_id=corr_id,
                details={"flag_key": "r07_f02_enable_streaming_sse", "reason": sse_flag.reason},
            )

        response = self.execute_batch_evaluation(
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            request=request,
            correlation_id=corr_id,
        )
        return self._events_for_response(response)

    async def astream_batch_evaluation(
        self,
        tenant_id: str,
        idempotency_key: str,
        request: StreamingEvalRequest,
        correlation_id: str = "",
    ) -> AsyncIterator[SSEProgressEvent]:
        """Async SSE stream wrapper offloading synchronous evaluation to a worker thread."""
        events = await asyncio.to_thread(
            lambda: list(
                self.stream_batch_evaluation(
                    tenant_id=tenant_id,
                    idempotency_key=idempotency_key,
                    request=request,
                    correlation_id=correlation_id,
                )
            )
        )
        for event in events:
            yield event
            await asyncio.sleep(0)

    def _process_stream_chunk(
        self,
        chunk: StreamEvalChunkRequest,
        session_checksums: dict[tuple[str, str], str],
    ) -> StreamEvalChunkResponse:
        start_ns = time.time_ns()
        corr_id = chunk.correlation_id or uuid.uuid4().hex
        cache_enabled = self._flag_evaluator.evaluate("r07_f02_enable_eval_cache", chunk.tenant_id).enabled
        bp_enabled = self._flag_evaluator.evaluate("r07_f02_enable_adaptive_backpressure", chunk.tenant_id).enabled

        score, queue_depth, bp_active, delay_ms = self._evaluate_one_sample(
            tenant_id=chunk.tenant_id,
            rubric_version=chunk.rubric_version,
            metrics=chunk.metrics,
            sample=chunk.sample,
            pass_threshold=chunk.pass_threshold,
            cache_enabled=cache_enabled,
            bp_enabled=bp_enabled,
            correlation_id=corr_id,
        )

        session_key = (chunk.tenant_id, chunk.session_id)
        prev_checksum = session_checksums.get(session_key, GENESIS_AUDIT_CHECKSUM)
        chunk_status = StateStatus.COMPLETED if chunk.is_final else StateStatus.STREAMING
        running_checksum = compute_audit_checksum(
            prev_checksum,
            chunk.tenant_id,
            chunk.session_id,
            chunk_status,
            score.content_sha256,
            chunk.sequence_no + 1,
        )
        session_checksums[session_key] = running_checksum

        domain_event: DomainEventEnvelope | None = None
        if chunk.is_final:
            domain_event = DomainEventEnvelope(
                event_id=f"evt-{uuid.uuid4().hex}",
                event_type=DOMAIN_EVENT_TYPE,
                tenant_id=chunk.tenant_id,
                record_id=chunk.session_id,
                correlation_id=corr_id,
                occurred_at=_utc_now_iso(),
                payload={
                    "session_id": chunk.session_id,
                    "final_sequence_no": chunk.sequence_no,
                    "sample_id": chunk.sample.sample_id,
                    "composite_score": score.composite_score,
                    "passed": score.passed,
                    "running_audit_checksum": running_checksum,
                },
            )
            self._persistence.publish_domain_event(domain_event)
            self._emit_span(
                "r07_f02.bidirectional_stream.final",
                start_ns,
                {
                    "tenant_id": chunk.tenant_id,
                    "session_id": chunk.session_id,
                    "sequence_no": chunk.sequence_no,
                    "backpressure_active": bp_active,
                    "correlation_id": corr_id,
                },
            )

        return StreamEvalChunkResponse(
            session_id=chunk.session_id,
            sequence_no=chunk.sequence_no,
            sample_id=chunk.sample.sample_id,
            score=score,
            queue_depth=queue_depth,
            backpressure_active=bp_active,
            recommended_delay_ms=delay_ms,
            running_audit_checksum=running_checksum,
            is_final=chunk.is_final,
            domain_event=domain_event,
        )

    def evaluate_bidirectional_stream(
        self,
        chunks: Iterable[StreamEvalChunkRequest],
    ) -> Iterator[StreamEvalChunkResponse]:
        """Evaluate inbound chunks synchronously as a true streaming bidirectional pipeline."""
        session_checksums: dict[tuple[str, str], str] = {}
        for chunk in chunks:
            yield self._process_stream_chunk(chunk, session_checksums)

    async def aevaluate_bidirectional_stream(
        self,
        chunks: AsyncIterable[StreamEvalChunkRequest],
    ) -> AsyncIterator[StreamEvalChunkResponse]:
        """Evaluate inbound chunks asynchronously as a true streaming bidirectional pipeline."""
        session_checksums: dict[tuple[str, str], str] = {}
        async for chunk in chunks:
            yield self._process_stream_chunk(chunk, session_checksums)
            await asyncio.sleep(0)

    def get_record(
        self,
        tenant_id: str,
        record_id: str,
        correlation_id: str = "",
    ) -> StreamingEvalResponse:
        """Fetch a tenant-owned evaluation record and verify its SHA-256 audit chain."""
        corr_id = correlation_id or uuid.uuid4().hex
        if not tenant_id or not tenant_id.strip():
            raise AuthenticationRequiredError("Tenant identifier is required", correlation_id=corr_id)

        degraded_allowed = self._flag_evaluator.evaluate("r07_f02_enable_degraded_fallback", tenant_id).enabled
        record, degraded = self._persist_get_by_id(
            tenant_id,
            record_id,
            allow_fallback=degraded_allowed,
        )
        if degraded and not degraded_allowed:
            raise ProviderUnavailableError(
                "Persistence provider degraded and fallback is disabled",
                correlation_id=corr_id,
            )
        if record is None:
            raise RecordNotFoundError(
                f"Evaluation record '{record_id}' was not found",
                correlation_id=corr_id,
                details={"record_id": record_id},
            )
        if record.tenant_id != tenant_id:
            raise TenantAuthorizationError(
                "Forbidden: record belongs to a different tenant",
                correlation_id=corr_id,
                details={"record_id": record_id},
            )

        verify_audit_chain(record)
        return self._record_to_response(record, idempotent_replay=False)

    def list_records(
        self,
        tenant_id: str,
        limit: int = 50,
        offset: int = 0,
        correlation_id: str = "",
    ) -> list[StreamingEvalResponse]:
        """List verified evaluation records belonging to a tenant."""
        corr_id = correlation_id or uuid.uuid4().hex
        if not tenant_id or not tenant_id.strip():
            raise AuthenticationRequiredError("Tenant identifier is required", correlation_id=corr_id)

        degraded_allowed = self._flag_evaluator.evaluate("r07_f02_enable_degraded_fallback", tenant_id).enabled
        records, degraded = self._persist_list_by_tenant(
            tenant_id,
            limit=limit,
            offset=offset,
            allow_fallback=degraded_allowed,
        )
        if degraded and not degraded_allowed:
            raise ProviderUnavailableError(
                "Persistence provider degraded and fallback is disabled",
                correlation_id=corr_id,
            )

        responses: list[StreamingEvalResponse] = []
        for record in records:
            if record.tenant_id != tenant_id:
                continue
            verify_audit_chain(record)
            responses.append(self._record_to_response(record, idempotent_replay=False))
        return responses

    def transition_record(
        self,
        tenant_id: str,
        record_id: str,
        target_status: StateStatus,
        reason: str = "",
        correlation_id: str = "",
    ) -> StreamingEvalResponse:
        """Advance a tenant-owned evaluation record along an allowed state machine edge."""
        start_ns = time.time_ns()
        corr_id = correlation_id or uuid.uuid4().hex
        if not tenant_id or not tenant_id.strip():
            raise AuthenticationRequiredError("Tenant identifier is required", correlation_id=corr_id)

        degraded_allowed = self._flag_evaluator.evaluate("r07_f02_enable_degraded_fallback", tenant_id).enabled
        record, lookup_degraded = self._persist_get_by_id(
            tenant_id,
            record_id,
            allow_fallback=degraded_allowed,
        )
        if lookup_degraded and not degraded_allowed:
            raise ProviderUnavailableError(
                "Persistence provider degraded and fallback is disabled",
                correlation_id=corr_id,
            )
        if record is None:
            raise RecordNotFoundError(
                f"Evaluation record '{record_id}' was not found",
                correlation_id=corr_id,
                details={"record_id": record_id},
            )
        if record.tenant_id != tenant_id:
            raise TenantAuthorizationError(
                "Forbidden: record belongs to a different tenant",
                correlation_id=corr_id,
                details={"record_id": record_id},
            )

        verify_audit_chain(record)

        allowed_targets = ALLOWED_STATE_TRANSITIONS.get(record.status, frozenset())
        if target_status not in allowed_targets:
            raise InvalidStateTransitionError(
                f"Transition from '{record.status.value}' to '{target_status.value}' is not allowed",
                correlation_id=corr_id,
                details={
                    "record_id": record_id,
                    "current_status": record.status.value,
                    "target_status": target_status.value,
                },
            )

        transitions = list(record.transitions)
        new_transition = self._append_transition(
            transitions,
            tenant_id=record.tenant_id,
            record_id=record.id,
            payload_sha256=record.payload_sha256,
            to_status=target_status,
            reason=reason,
        )
        updated_payload_json = dict(record.payload_json)
        raw_domain_event = updated_payload_json.get("domain_event")
        if isinstance(raw_domain_event, Mapping):
            raw_event_payload = raw_domain_event.get("payload")
            if isinstance(raw_event_payload, Mapping):
                updated_payload_json["domain_event"] = {
                    **raw_domain_event,
                    "payload": {
                        **raw_event_payload,
                        "status": target_status.value,
                        "audit_checksum": new_transition.audit_checksum,
                    },
                }

        updated_record = record.model_copy(
            update={
                "status": target_status,
                "payload_json": updated_payload_json,
                "audit_checksum": new_transition.audit_checksum,
                "previous_audit_checksum": new_transition.previous_audit_checksum,
                "version": len(transitions),
                "degraded_fallback_used": record.degraded_fallback_used or lookup_degraded,
                "transitions": transitions,
                "updated_at": _utc_now_iso(),
            }
        )
        saved_record, save_degraded = self._persist_save_record(
            updated_record,
            allow_fallback=degraded_allowed,
        )
        if save_degraded and not degraded_allowed:
            raise ProviderUnavailableError(
                "Persistence provider degraded during transition save and fallback is disabled",
                correlation_id=corr_id,
            )
        if save_degraded and not saved_record.degraded_fallback_used:
            updated_record = updated_record.model_copy(
                update={"degraded_fallback_used": True, "updated_at": _utc_now_iso()}
            )
            saved_record, _ = self._persist_save_record(
                updated_record,
                allow_fallback=degraded_allowed,
            )

        self._emit_span(
            "r07_f02.transition_record",
            start_ns,
            {
                "tenant_id": tenant_id,
                "record_id": record_id,
                "from_status": record.status.value,
                "to_status": target_status.value,
                "degraded_fallback_used": saved_record.degraded_fallback_used,
                "correlation_id": corr_id,
            },
        )
        return self._record_to_response(saved_record, idempotent_replay=False)

    def stream_record_events(
        self,
        tenant_id: str,
        record_id: str,
        correlation_id: str = "",
    ) -> Iterator[SSEProgressEvent]:
        """Stream SSE replay events for an existing verified evaluation record."""
        corr_id = correlation_id or uuid.uuid4().hex
        sse_flag = self._flag_evaluator.evaluate("r07_f02_enable_streaming_sse", tenant_id)
        if not sse_flag.enabled:
            raise EvaluatorError(
                "Streaming SSE is disabled by feature flag",
                code="OWN14_SSE_DISABLED",
                http_status=403,
                correlation_id=corr_id,
                details={"flag_key": "r07_f02_enable_streaming_sse", "reason": sse_flag.reason},
            )

        response = self.get_record(tenant_id=tenant_id, record_id=record_id, correlation_id=corr_id)
        return self._events_for_response(response)
