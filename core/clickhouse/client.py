from __future__ import annotations

import json
import asyncio
from typing import Any

import httpx

from core.clickhouse.auth import TenantAuthorizationError
from core.clickhouse.clickhouse_s3_cold_storage_tiering_schema import (
    BASE_ROUTE_PATH,
    IdempotencyConflictError,
    OpenNotionCoreF04StateRecord,
    ProviderUnavailableError,
    RecordNotFoundError,
    TieringAnalysisRequest,
    TieringError,
    TieringExecutionResponse,
)


class _SyncAsyncTransportBridge(httpx.BaseTransport):
    """Bridge allowing httpx.AsyncBaseTransport (e.g. ASGITransport) inside httpx.Client."""

    def __init__(self, async_transport: httpx.AsyncBaseTransport) -> None:
        self._async_transport = async_transport

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        async def _run() -> httpx.Response:
            resp = await self._async_transport.handle_async_request(request)
            body = await resp.aread()
            return httpx.Response(
                status_code=resp.status_code,
                headers=resp.headers,
                content=body,
                request=request,
            )

        return asyncio.run(_run())

    def close(self) -> None:
        try:
            asyncio.run(self._async_transport.aclose())
        except RuntimeError:
            pass


def _parse_sse_frames(raw_text: str) -> list[dict[str, Any]]:
    """Parse raw text/event-stream payload into structured SSE frame dicts."""
    frames: list[dict[str, Any]] = []
    normalized = raw_text.replace("\r\n", "\n")
    for block in normalized.split("\n\n"):
        stripped_block = block.strip()
        if not stripped_block:
            continue
        event_name: str | None = None
        event_id: str | None = None
        data_lines: list[str] = []
        for line in stripped_block.split("\n"):
            if line.startswith(":"):
                continue
            if line.startswith("event:"):
                event_name = line[len("event:") :].strip()
            elif line.startswith("id:"):
                event_id = line[len("id:") :].strip()
            elif line.startswith("data:"):
                data_lines.append(line[len("data:") :].strip())
        if not data_lines and event_name is None:
            continue
        raw_data = "\n".join(data_lines)
        parsed_data: Any
        try:
            parsed_data = json.loads(raw_data) if raw_data else {}
        except json.JSONDecodeError:
            parsed_data = raw_data
        frame: dict[str, Any] = {
            "event": event_name or "message",
            "data": parsed_data,
        }
        if event_id is not None:
            frame["id"] = event_id
        frames.append(frame)
    return frames


class ClickHouseS3TieringClient:
    """Typed HTTP + SSE client for ClickHouse S3 cold-storage tiering."""

    def __init__(
        self,
        *,
        base_url: str = "http://testserver",
        token: str,
        tenant_id: str,
        timeout_s: float = 5.0,
        transport: httpx.BaseTransport | httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._token = token
        self._tenant_id = tenant_id
        self._route_base = BASE_ROUTE_PATH.rstrip("/")
        resolved_transport: httpx.BaseTransport | None
        if isinstance(transport, httpx.AsyncBaseTransport):
            resolved_transport = _SyncAsyncTransportBridge(transport)
        else:
            resolved_transport = transport
        self._client = httpx.Client(
            base_url=self._base_url,
            timeout=timeout_s,
            transport=resolved_transport,
        )

    def _build_headers(
        self,
        *,
        idempotency_key: str | None = None,
        correlation_id: str | None = None,
        accept: str | None = None,
    ) -> dict[str, str]:
        headers: dict[str, str] = {
            "Authorization": f"Bearer {self._token}",
            "X-Tenant-ID": self._tenant_id,
        }
        if idempotency_key is not None:
            headers["Idempotency-Key"] = idempotency_key
        if correlation_id is not None:
            headers["X-Correlation-ID"] = correlation_id
        if accept is not None:
            headers["Accept"] = accept
        return headers

    def _raise_for_error(self, response: httpx.Response) -> None:
        if response.status_code < 400:
            return
        code = f"HTTP_{response.status_code}"
        message = response.text or f"Request failed with HTTP {response.status_code}"
        correlation_id = response.headers.get("X-Correlation-ID", "")
        details: dict[str, Any] = {}
        try:
            payload = response.json()
            if isinstance(payload, dict) and isinstance(payload.get("error"), dict):
                err = payload["error"]
                code = str(err.get("code", code))
                message = str(err.get("message", message))
                correlation_id = str(err.get("correlation_id", correlation_id))
                if isinstance(err.get("details"), dict):
                    details = dict(err["details"])
        except ValueError:
            pass

        if response.status_code in (401, 403):
            raise TenantAuthorizationError(
                message,
                status_code=response.status_code,
                code=code,
                correlation_id=correlation_id,
                details=details,
            )
        if response.status_code == 404:
            raise RecordNotFoundError(
                message,
                correlation_id=correlation_id,
                details=details,
            )
        if response.status_code == 409:
            raise IdempotencyConflictError(
                message,
                correlation_id=correlation_id,
                details=details,
            )
        if response.status_code == 503:
            raise ProviderUnavailableError(
                message,
                correlation_id=correlation_id,
                details=details,
            )
        raise TieringError(
            message,
            code=code,
            http_status=response.status_code,
            retryable=response.status_code >= 500,
            correlation_id=correlation_id,
            details=details,
        )

    def execute_tiering(
        self,
        request: TieringAnalysisRequest,
        *,
        idempotency_key: str,
        correlation_id: str | None = None,
    ) -> TieringExecutionResponse:
        headers = self._build_headers(
            idempotency_key=idempotency_key,
            correlation_id=correlation_id,
            accept="application/json",
        )
        response = self._client.post(
            self._route_base,
            json=request.model_dump(mode="json"),
            headers=headers,
        )
        self._raise_for_error(response)
        return TieringExecutionResponse.model_validate(response.json())

    def stream_tiering(
        self,
        request: TieringAnalysisRequest,
        *,
        idempotency_key: str,
        correlation_id: str | None = None,
    ) -> list[dict[str, Any]]:
        headers = self._build_headers(
            idempotency_key=idempotency_key,
            correlation_id=correlation_id,
            accept="text/event-stream",
        )
        payload = request.model_dump(mode="json")
        payload["stream"] = True
        response = self._client.post(
            self._route_base,
            json=payload,
            headers=headers,
        )
        self._raise_for_error(response)
        return _parse_sse_frames(response.text)

    def get_record(self, record_id: str) -> OpenNotionCoreF04StateRecord:
        headers = self._build_headers(accept="application/json")
        response = self._client.get(
            f"{self._route_base}/{record_id}",
            headers=headers,
        )
        self._raise_for_error(response)
        return OpenNotionCoreF04StateRecord.model_validate(response.json())

    def list_records(self, limit: int = 50) -> list[OpenNotionCoreF04StateRecord]:
        headers = self._build_headers(accept="application/json")
        response = self._client.get(
            self._route_base,
            params={"limit": limit},
            headers=headers,
        )
        self._raise_for_error(response)
        body = response.json()
        raw_items = body.get("items", []) if isinstance(body, dict) else []
        return [OpenNotionCoreF04StateRecord.model_validate(item) for item in raw_items]

    def healthz(self) -> dict[str, Any]:
        response = self._client.get(f"{self._route_base}/healthz")
        self._raise_for_error(response)
        payload = response.json()
        return dict(payload) if isinstance(payload, dict) else {"status": "unknown"}

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> ClickHouseS3TieringClient:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()
