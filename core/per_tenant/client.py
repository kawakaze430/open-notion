from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any, Self

import httpx
from pydantic import BaseModel

from core.per_tenant.per_tenant_ai_cost_margin_finops_adapter import CONNECT_TIMEOUT_MS, SYNC_TIMEOUT_MS
from core.per_tenant.per_tenant_ai_cost_margin_finops_schema import (
    BASE_ROUTE_PATH,
    FinOpsCompactedSnapshot,
    FinOpsSyncRequest,
    FinOpsSyncResponse,
    ReconnectCatchupRequest,
    ReconnectCatchupResponse,
    SSEProgressEvent,
    StateTransitionRequest,
    StructuredErrorEnvelope,
)


class FinOpsAPIError(RuntimeError):
    """Raised when the Per-Tenant FinOps API returns a 4xx/5xx error response."""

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


def parse_sse_stream(raw_text: str) -> list[SSEProgressEvent]:
    """Parse an RFC/WHATWG-compliant Server-Sent Events stream into SSEProgressEvent models."""
    if not raw_text:
        return []

    normalized = raw_text.replace("\r\n", "\n").replace("\r", "\n")
    events: list[SSEProgressEvent] = []
    event_name: str = ""
    event_id: str = ""
    data_lines: list[str] = []

    def _flush() -> None:
        nonlocal event_name, event_id, data_lines
        if not data_lines:
            event_name = ""
            event_id = ""
            return
        raw_data = "\n".join(data_lines)
        try:
            parsed: Any = json.loads(raw_data)
        except json.JSONDecodeError:
            parsed = {"raw": raw_data}

        if isinstance(parsed, dict) and {"event", "id", "data"}.issubset(parsed.keys()):
            events.append(SSEProgressEvent.model_validate(parsed))
        elif isinstance(parsed, dict):
            events.append(
                SSEProgressEvent(
                    event=event_name or "message",
                    id=event_id or "",
                    data=parsed,
                )
            )
        else:
            events.append(
                SSEProgressEvent(
                    event=event_name or "message",
                    id=event_id or "",
                    data={"value": parsed},
                )
            )
        event_name = ""
        event_id = ""
        data_lines = []

    for line in normalized.split("\n"):
        if line == "":
            _flush()
            continue
        if line.startswith(":"):
            continue
        if ":" in line:
            field, value = line.split(":", 1)
            if value.startswith(" "):
                value = value[1:]
        else:
            field = line
            value = ""

        if field == "event":
            event_name = value
        elif field == "id":
            if "\x00" not in value:
                event_id = value
        elif field == "data":
            data_lines.append(value)

    _flush()
    return events


def _serialize_payload(request: BaseModel | Mapping[str, Any]) -> dict[str, Any]:
    if isinstance(request, BaseModel):
        return request.model_dump(mode="json")
    return dict(request)


class PerTenantFinOpsClient:
    """Typed HTTP/SSE SDK client for R07-F03 Per-Tenant AI Cost & Margin FinOps."""

    def __init__(
        self,
        base_url: str = "http://testserver",
        *,
        bearer_token: str | None = None,
        tenant_id: str | None = None,
        client: Any | None = None,
        connect_timeout_ms: int = CONNECT_TIMEOUT_MS,
        read_timeout_ms: int = SYNC_TIMEOUT_MS,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.bearer_token = bearer_token
        self.tenant_id = tenant_id
        self.connect_timeout_ms = connect_timeout_ms
        self.read_timeout_ms = read_timeout_ms
        self.timeout = httpx.Timeout(
            timeout=read_timeout_ms / 1000.0,
            connect=connect_timeout_ms / 1000.0,
            read=read_timeout_ms / 1000.0,
        )
        if client is not None:
            self._client = client
            self._owns_client = False
        else:
            self._client = httpx.Client(base_url=self.base_url, timeout=self.timeout)
            self._owns_client = True

    def __enter__(self) -> Self:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def close(self) -> None:
        """Close the underlying httpx.Client if owned by this SDK instance."""
        if self._owns_client:
            self._client.close()

    def _build_headers(
        self,
        *,
        accept: str = "application/json",
        idempotency_key: str | None = None,
        correlation_id: str | None = None,
    ) -> dict[str, str]:
        headers: dict[str, str] = {"Accept": accept}
        if self.bearer_token is not None:
            headers["Authorization"] = f"Bearer {self.bearer_token}"
        if self.tenant_id is not None:
            headers["X-Tenant-Id"] = self.tenant_id
        if idempotency_key is not None:
            headers["Idempotency-Key"] = idempotency_key
        if correlation_id is not None:
            headers["X-Correlation-Id"] = correlation_id
        return headers

    def _raise_for_status(self, response: Any) -> None:
        status_code = int(response.status_code)
        if status_code < 400:
            return
        body = str(getattr(response, "text", ""))
        envelope: StructuredErrorEnvelope | None = None
        message = body or f"Request failed with status {status_code}"
        try:
            raw_json = response.json()
            if isinstance(raw_json, dict):
                envelope = StructuredErrorEnvelope.model_validate(raw_json)
                message = getattr(envelope, "message", message)
        except Exception:
            envelope = None
        raise FinOpsAPIError(status_code, message, error=envelope, body=body)

    def submit_sync(
        self,
        request: FinOpsSyncRequest | Mapping[str, Any],
        *,
        idempotency_key: str | None = None,
        correlation_id: str | None = None,
    ) -> FinOpsSyncResponse:
        """Submit a FinOps sync calculation and return the validated FinOpsSyncResponse."""
        response = self._client.post(
            BASE_ROUTE_PATH,
            json=_serialize_payload(request),
            headers=self._build_headers(
                accept="application/json",
                idempotency_key=idempotency_key,
                correlation_id=correlation_id,
            ),
        )
        self._raise_for_status(response)
        return FinOpsSyncResponse.model_validate(response.json())

    def stream_sync(
        self,
        request: FinOpsSyncRequest | Mapping[str, Any],
        *,
        idempotency_key: str | None = None,
        correlation_id: str | None = None,
    ) -> list[SSEProgressEvent]:
        """Submit a FinOps sync calculation with SSE streaming and return parsed SSEProgressEvents."""
        response = self._client.post(
            BASE_ROUTE_PATH,
            json=_serialize_payload(request),
            headers=self._build_headers(
                accept="text/event-stream",
                idempotency_key=idempotency_key,
                correlation_id=correlation_id,
            ),
        )
        self._raise_for_status(response)
        return parse_sse_stream(response.text)

    def get_snapshot(self) -> FinOpsCompactedSnapshot:
        """Fetch the compacted per-tenant FinOps snapshot."""
        response = self._client.get(
            f"{BASE_ROUTE_PATH}/snapshot",
            headers=self._build_headers(accept="application/json"),
        )
        self._raise_for_status(response)
        return FinOpsCompactedSnapshot.model_validate(response.json())

    def reconnect_catchup(
        self,
        request: ReconnectCatchupRequest | Mapping[str, Any],
    ) -> ReconnectCatchupResponse:
        """Request missed FinOps deltas or a compacted snapshot after reconnect."""
        response = self._client.post(
            f"{BASE_ROUTE_PATH}/catchup",
            json=_serialize_payload(request),
            headers=self._build_headers(accept="application/json"),
        )
        self._raise_for_status(response)
        return ReconnectCatchupResponse.model_validate(response.json())

    def list_records(self, limit: int = 50, offset: int = 0) -> dict[str, Any]:
        """List paginated FinOps records returning {'items': list[FinOpsSyncResponse], 'count': int}."""
        response = self._client.get(
            BASE_ROUTE_PATH,
            params={"limit": limit, "offset": offset},
            headers=self._build_headers(accept="application/json"),
        )
        self._raise_for_status(response)
        payload = response.json()
        raw_items = payload.get("items", [])
        items = [FinOpsSyncResponse.model_validate(item) for item in raw_items]
        return {
            "items": items,
            "count": int(payload.get("count", len(items))),
        }

    def get_record(self, record_id: str) -> FinOpsSyncResponse:
        """Retrieve a single FinOps record by ID."""
        response = self._client.get(
            f"{BASE_ROUTE_PATH}/{record_id}",
            headers=self._build_headers(accept="application/json"),
        )
        self._raise_for_status(response)
        return FinOpsSyncResponse.model_validate(response.json())

    def transition_record(
        self,
        record_id: str,
        request: StateTransitionRequest | Mapping[str, Any],
    ) -> FinOpsSyncResponse:
        """Transition a FinOps record to a new lifecycle state."""
        response = self._client.post(
            f"{BASE_ROUTE_PATH}/{record_id}/transition",
            json=_serialize_payload(request),
            headers=self._build_headers(accept="application/json"),
        )
        self._raise_for_status(response)
        return FinOpsSyncResponse.model_validate(response.json())

    def stream_record_events(self, record_id: str) -> list[SSEProgressEvent]:
        """Stream Server-Sent Events progress updates for an existing FinOps record."""
        response = self._client.get(
            f"{BASE_ROUTE_PATH}/{record_id}/stream",
            headers=self._build_headers(accept="text/event-stream"),
        )
        self._raise_for_status(response)
        return parse_sse_stream(response.text)

    def healthz(self) -> dict[str, Any]:
        """Call the unauthenticated liveness/readiness healthz endpoint."""
        response = self._client.get(
            f"{BASE_ROUTE_PATH}/healthz",
            headers=self._build_headers(accept="application/json"),
        )
        self._raise_for_status(response)
        return dict(response.json())


__all__ = [
    "FinOpsAPIError",
    "PerTenantFinOpsClient",
    "parse_sse_stream",
]
