"""Typed HTTP and SSE SDK client for R07-F02 Streaming LLM Quality Evaluators."""

from __future__ import annotations

import json
from collections.abc import Mapping
from types import TracebackType
from typing import Any

import httpx
from pydantic import BaseModel

from core.streaming.streaming_llm_quality_evaluators_adapter import CONNECT_TIMEOUT_MS, SYNC_TIMEOUT_MS
from core.streaming.streaming_llm_quality_evaluators_schema import (
    BASE_ROUTE_PATH,
    SSEProgressEvent,
    StateTransitionRequest,
    StreamingEvalRequest,
    StreamingEvalResponse,
    StructuredErrorEnvelope,
)

DEFAULT_CONNECT_TIMEOUT_S: float = CONNECT_TIMEOUT_MS / 1000.0
DEFAULT_READ_TIMEOUT_S: float = SYNC_TIMEOUT_MS / 1000.0


class ClientAPIError(RuntimeError):
    """Raised when the Streaming LLM Quality Evaluators API returns an error status."""

    def __init__(
        self,
        status_code: int,
        message: str,
        *,
        error: StructuredErrorEnvelope | None = None,
        body: str = "",
    ) -> None:
        super().__init__(f"HTTP {status_code}: {message}")
        self.status_code = status_code
        self.error = error
        self.body = body


def _flush_sse_frame(
    event_name: str | None,
    event_id: str | None,
    data_lines: list[str],
) -> SSEProgressEvent | None:
    """Convert buffered SSE frame lines into a validated SSEProgressEvent."""
    if not data_lines:
        return None
    raw_data = "\n".join(data_lines)
    parsed = json.loads(raw_data)
    if not isinstance(parsed, dict):
        raise ValueError(f"Expected JSON object in SSE data frame, got {type(parsed).__name__}")

    if {"event", "id", "data"}.issubset(parsed.keys()):
        return SSEProgressEvent.model_validate(parsed)

    return SSEProgressEvent(
        event=event_name or "message",
        id=event_id or "",
        data=parsed,
    )


def parse_sse_stream(raw_text: str) -> list[SSEProgressEvent]:
    """Parse a raw Server-Sent Events payload into a list of SSEProgressEvent models.

    Handles CRLF/CR/LF line endings, comment lines starting with ':', multi-line
    'data:' fields, empty streams, and trailing frames without a final blank line.
    """
    if not raw_text:
        return []

    normalized = raw_text.replace("\r\n", "\n").replace("\r", "\n")
    events: list[SSEProgressEvent] = []
    event_name: str | None = None
    event_id: str | None = None
    data_lines: list[str] = []

    for line in normalized.split("\n"):
        if line == "":
            flushed = _flush_sse_frame(event_name, event_id, data_lines)
            if flushed is not None:
                events.append(flushed)
            event_name = None
            event_id = None
            data_lines = []
            continue

        if line.startswith(":"):
            continue

        if ":" in line:
            field, value = line.split(":", 1)
            if value.startswith(" "):
                value = value[1:]
        else:
            field, value = line, ""

        if field == "data":
            data_lines.append(value)
        elif field == "event":
            event_name = value
        elif field == "id":
            event_id = value

    flushed = _flush_sse_frame(event_name, event_id, data_lines)
    if flushed is not None:
        events.append(flushed)

    return events


def _default_ses2_timeout() -> httpx.Timeout:
    """Return the default [SES-2] httpx.Timeout derived from adapter timeout constants."""
    return httpx.Timeout(
        connect=DEFAULT_CONNECT_TIMEOUT_S,
        read=DEFAULT_READ_TIMEOUT_S,
        write=DEFAULT_READ_TIMEOUT_S,
        pool=DEFAULT_CONNECT_TIMEOUT_S,
    )


def _dump_payload(payload: BaseModel | Mapping[str, Any]) -> dict[str, Any]:
    """Serialize a Pydantic model or mapping to a JSON-compatible dictionary."""
    if isinstance(payload, BaseModel):
        return payload.model_dump(mode="json")
    return dict(payload)


class StreamingLLMQualityEvaluatorsClient:
    """Typed HTTP and SSE client for the Streaming LLM Quality Evaluators API."""

    def __init__(
        self,
        base_url: str = "http://localhost:8000",
        *,
        base_path: str = BASE_ROUTE_PATH,
        headers: Mapping[str, str] | None = None,
        auth_token: str | None = None,
        tenant_id: str | None = None,
        timeout: httpx.Timeout | None = None,
        transport: httpx.BaseTransport | None = None,
        client: Any | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.base_path = "/" + base_path.strip("/")
        self.timeout = timeout if timeout is not None else _default_ses2_timeout()
        self._auth_token = auth_token
        self._tenant_id = tenant_id
        self._default_headers: dict[str, str] = dict(headers) if headers is not None else {}

        if client is not None:
            self._client = client
            self._owns_client = False
        else:
            self._client = httpx.Client(
                base_url=self.base_url,
                headers=self._build_headers(),
                timeout=self.timeout,
                transport=transport,
            )
            self._owns_client = True

    def __enter__(self) -> StreamingLLMQualityEvaluatorsClient:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        """Close the underlying httpx.Client when owned by this SDK instance."""
        if self._owns_client:
            self._client.close()

    def _build_headers(
        self,
        extra: Mapping[str, str] | None = None,
        *,
        accept: str | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, str]:
        """Build per-request headers, always injecting auth, tenant, and idempotency headers."""
        merged = dict(self._default_headers)
        if self._auth_token:
            merged.setdefault("Authorization", f"Bearer {self._auth_token}")
        if self._tenant_id:
            merged.setdefault("X-Tenant-Id", self._tenant_id)
        if accept is not None:
            merged["Accept"] = accept
        if idempotency_key is not None:
            merged["Idempotency-Key"] = idempotency_key
        if extra is not None:
            merged.update(extra)
        return merged

    def _raise_for_status(self, response: httpx.Response) -> None:
        if response.is_success:
            return
        parsed_error: StructuredErrorEnvelope | None = None
        message = response.reason_phrase or "Request failed"
        try:
            body_json = response.json()
        except ValueError:
            body_json = None
        if isinstance(body_json, dict):
            try:
                parsed_error = StructuredErrorEnvelope.model_validate(body_json)
                if isinstance(parsed_error.message, str):
                    message = parsed_error.message
            except Exception:
                detail = body_json.get("detail") or body_json.get("message")
                if isinstance(detail, str):
                    message = detail
        raise ClientAPIError(
            response.status_code,
            message,
            error=parsed_error,
            body=response.text,
        )

    def evaluate_batch(
        self,
        request: StreamingEvalRequest | Mapping[str, Any],
        *,
        idempotency_key: str | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> StreamingEvalResponse:
        """Submit a batch evaluation request and return the JSON response model."""
        req_headers = self._build_headers(
            headers,
            accept="application/json",
            idempotency_key=idempotency_key,
        )
        response = self._client.post(
            self.base_path,
            json=_dump_payload(request),
            headers=req_headers,
        )
        self._raise_for_status(response)
        return StreamingEvalResponse.model_validate(response.json())

    def stream_batch_evaluation(
        self,
        request: StreamingEvalRequest | Mapping[str, Any],
        *,
        idempotency_key: str | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> list[SSEProgressEvent]:
        """Submit a batch evaluation request and parse the returned SSE progress stream."""
        req_headers = self._build_headers(
            headers,
            accept="text/event-stream",
            idempotency_key=idempotency_key,
        )
        response = self._client.post(
            self.base_path,
            json=_dump_payload(request),
            headers=req_headers,
        )
        self._raise_for_status(response)
        return parse_sse_stream(response.text)

    def list_records(
        self,
        *,
        params: Mapping[str, Any] | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        """List evaluation records, returning {'items': [...], 'count': int}."""
        req_headers = self._build_headers(headers, accept="application/json")
        response = self._client.get(
            self.base_path,
            params=dict(params) if params is not None else None,
            headers=req_headers,
        )
        self._raise_for_status(response)
        data = response.json()
        if not isinstance(data, dict):
            raise ValueError(f"Expected JSON object from list_records, got {type(data).__name__}")
        return data

    def get_record(
        self,
        record_id: str,
        *,
        headers: Mapping[str, str] | None = None,
    ) -> StreamingEvalResponse:
        """Fetch a single evaluation record by its record_id."""
        req_headers = self._build_headers(headers, accept="application/json")
        response = self._client.get(
            f"{self.base_path}/{record_id}",
            headers=req_headers,
        )
        self._raise_for_status(response)
        return StreamingEvalResponse.model_validate(response.json())

    def transition_record(
        self,
        record_id: str,
        request: StateTransitionRequest | Mapping[str, Any],
        *,
        headers: Mapping[str, str] | None = None,
    ) -> StreamingEvalResponse:
        """Apply a lifecycle state transition to an evaluation record."""
        req_headers = self._build_headers(headers, accept="application/json")
        response = self._client.post(
            f"{self.base_path}/{record_id}/transition",
            json=_dump_payload(request),
            headers=req_headers,
        )
        self._raise_for_status(response)
        return StreamingEvalResponse.model_validate(response.json())

    def stream_record_events(
        self,
        record_id: str,
        *,
        headers: Mapping[str, str] | None = None,
    ) -> list[SSEProgressEvent]:
        """Stream SSE progress events for a specific evaluation record."""
        req_headers = self._build_headers(headers, accept="text/event-stream")
        response = self._client.get(
            f"{self.base_path}/{record_id}/stream",
            headers=req_headers,
        )
        self._raise_for_status(response)
        return parse_sse_stream(response.text)

    def healthz(
        self,
        *,
        headers: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        """Invoke the service healthz probe endpoint."""
        req_headers = self._build_headers(headers, accept="application/json")
        response = self._client.get(f"{self.base_path}/healthz", headers=req_headers)
        if response.status_code == 404:
            response = self._client.get("/healthz", headers=req_headers)
        self._raise_for_status(response)
        data = response.json()
        if not isinstance(data, dict):
            raise ValueError(f"Expected JSON object from healthz, got {type(data).__name__}")
        return data


__all__ = [
    "ClientAPIError",
    "DEFAULT_CONNECT_TIMEOUT_S",
    "DEFAULT_READ_TIMEOUT_S",
    "StreamingLLMQualityEvaluatorsClient",
    "parse_sse_stream",
]
