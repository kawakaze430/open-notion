"""Bounded, ordered evaluation shared by the REST trigger and stream transport."""

from __future__ import annotations

import re
import json
import hashlib
from collections import deque
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import CancelledError, Future, ThreadPoolExecutor
from threading import BoundedSemaphore
from typing import Any

EVENT_TYPE = "com.strataiq.r07.streaming_llm_quality_evaluators.v1"
TOXIC_TERMS = frozenset({"kill", "hate", "abuse", "slur", "exploit"})
MAX_CHUNKS = 4096
MAX_BYTES = 2**20
_WORKERS = ThreadPoolExecutor(max_workers=16, thread_name_prefix="r07-f02")
_CAPACITY = BoundedSemaphore(64)


def _evaluate(chunk_id: str, text: str, reference: str, supported: bool) -> dict[str, Any]:
    words = set(re.findall(r"\w+", text.casefold()))
    evidence = set(re.findall(r"\w+", reference.casefold()))
    score = len(words & evidence) / max(len(words), 1) if evidence else float(supported)
    return {
        "chunk_id": chunk_id,
        "faithfulness": round(score, 4),
        "hallucination": round(1 - score, 4),
        "toxicity": float(bool(words & TOXIC_TERMS)),
    }


def _release(_: Future[dict[str, Any]]) -> None:
    _CAPACITY.release()


def stream_chunks(
    chunks: Iterable[dict[str, Any]],
    concurrency: int,
    *,
    cancelled: Callable[[], bool] = lambda: False,
    tenant_id: str | None = None,
) -> Iterator[dict[str, Any]]:
    """Apply backpressure before reading another chunk and never reorder results."""
    if type(concurrency) is not int or not 1 <= concurrency <= 64:
        raise ValueError("Concurrency must be between 1 and 64.")
    pending: deque[tuple[Future[dict[str, Any]], str]] = deque()
    seen: set[str] = set()
    digest = hashlib.sha256()
    size = 0
    source = iter(chunks)
    try:
        while True:
            if cancelled():
                raise CancelledError
            if len(pending) == concurrency:
                future, checksum = pending.popleft()
                yield {**future.result(), "stream_checksum": checksum}
                continue
            try:
                chunk = next(source)
            except StopIteration:
                break
            if not isinstance(chunk, dict) or len(seen) >= MAX_CHUNKS:
                raise ValueError("Invalid chunk or stream limit exceeded.")
            if "tenant_id" in chunk and (not tenant_id or chunk["tenant_id"] != tenant_id):
                raise PermissionError("Cross-project chunk refused.")
            sequence = chunk.get("sequence", len(seen))
            chunk_id = chunk.get("chunk_id", f"chunk-{len(seen)}")
            if type(sequence) is not int or sequence != len(seen):
                raise ValueError("Chunks must have contiguous zero-based sequence numbers.")
            if not isinstance(chunk_id, str) or not 0 < len(chunk_id) <= 128 or chunk_id in seen:
                raise ValueError("Invalid or duplicate chunk ID.")
            seen.add(chunk_id)
            text = chunk.get("text")
            reference = chunk.get("reference", "")
            supported = chunk.get("supported", True)
            if not isinstance(text, str) or not text or not isinstance(reference, str) or type(supported) is not bool:
                raise ValueError("Invalid text, reference or support flag.")
            raw = text.encode()
            size += len(raw) + len(reference.encode())
            if size > MAX_BYTES:
                raise ValueError("Stream byte limit exceeded.")
            digest.update(raw)
            checksum = digest.hexdigest()
            if chunk.get("stream_checksum", checksum) != checksum:
                raise ValueError("Stream checksum mismatch.")
            if not _CAPACITY.acquire(blocking=False):
                raise BufferError("Evaluator is at capacity.")
            try:
                task = _WORKERS.submit(_evaluate, chunk_id, text, reference, supported)
            except RuntimeError:
                _CAPACITY.release()
                raise
            task.add_done_callback(_release)
            pending.append((task, checksum))
        if not seen:
            raise ValueError("At least one chunk is required.")
        while pending:
            if cancelled():
                raise CancelledError
            future, checksum = pending.popleft()
            yield {**future.result(), "stream_checksum": checksum}
    finally:
        for future, _ in pending:
            future.cancel()


def evaluate_streaming_chunks(
    *,
    tenant_id: str,
    evaluator_name: str,
    chunks: list[dict[str, Any]],
    max_concurrency: int = 8,
    fallback_used: bool = False,
) -> tuple[dict[str, Any], str]:
    if not isinstance(chunks, list):
        raise ValueError("Expected a list of chunks.")
    evaluations = list(stream_chunks(chunks, max_concurrency, tenant_id=tenant_id))
    mean = round(sum(item["faithfulness"] for item in evaluations) / len(evaluations), 4)
    core: dict[str, Any] = {
        "feature_id": "R07-F02",
        "schema_version": 1,
        "evaluator_name": evaluator_name,
        "max_concurrency": max_concurrency,
        "backpressure_level": "high" if len(chunks) > max_concurrency else "normal",
        "accepted_chunks": len(evaluations),
        "dropped_chunks": 0,
        "stream_checksum": evaluations[-1]["stream_checksum"],
        "mean_faithfulness": mean,
        "evaluations": evaluations,
        "fallback_used": fallback_used,
    }
    canonical = json.dumps([tenant_id, core], sort_keys=True, separators=(",", ":"))
    checksum = hashlib.sha256(canonical.encode()).hexdigest()
    core["cloudevent"] = {
        "specversion": "1.0",
        "type": EVENT_TYPE,
        "id": checksum,
        "source": f"/open-notion/{tenant_id}/r07-f02",
        "subject": evaluator_name,
        "datacontenttype": "application/json",
        "data": {"accepted_chunks": len(evaluations), "mean_faithfulness": mean, "audit_checksum": checksum},
    }
    return core, checksum
