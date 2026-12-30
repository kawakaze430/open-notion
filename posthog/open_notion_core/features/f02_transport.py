"""Bind the streaming evaluator to a TLS-enabled gRPC server using JSON frames."""

from __future__ import annotations

import io
import json
from collections.abc import Iterator, Sequence
from concurrent.futures import CancelledError
from importlib import import_module
from typing import Any, Protocol

from django.core.handlers.wsgi import WSGIRequest
from django.db import close_old_connections

from rest_framework.request import Request

from posthog.open_notion_core.auth_guard import AuthGuardError, authenticate_request
from posthog.open_notion_core.features.f02_pipeline import MAX_BYTES, stream_chunks
from posthog.open_notion_core.features.f02_streaming_evaluators import StreamingLlmQualityEvaluatorsView

grpc = import_module("grpc")
SERVICE = "strataiq.r07.Evaluator"
METHOD = f"/{SERVICE}/EvaluateStream"


class RpcContext(Protocol):
    def invocation_metadata(self) -> Sequence[tuple[str, str | bytes]]: ...
    def is_active(self) -> bool: ...
    def abort(self, code: Any, details: str) -> None: ...


class RpcServer(Protocol):
    def add_generic_rpc_handlers(self, handlers: tuple[Any, ...]) -> None: ...


def _request(authorization: str, key: str, body: bytes = b"") -> WSGIRequest:
    return WSGIRequest(
        {
            "REQUEST_METHOD": "POST",
            "PATH_INFO": "/api/v2/open_notion/f02/evaluators/",
            "CONTENT_TYPE": "application/json",
            "CONTENT_LENGTH": str(len(body)),
            "HTTP_AUTHORIZATION": authorization,
            "HTTP_IDEMPOTENCY_KEY": key,
            "wsgi.input": io.BytesIO(body),
            "wsgi.url_scheme": "https",
        }
    )


def evaluate_stream(messages: Iterator[bytes], context: RpcContext) -> Iterator[bytes]:
    """Acknowledge each chunk before reading the next. Only a clean half-close commits the batch."""
    headers: dict[str, str] = {}
    for field, value in context.invocation_metadata():
        if field not in {"authorization", "idempotency-key", "evaluator-name"}:
            continue
        if field in headers or not isinstance(value, str):
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "Ambiguous evaluator metadata.")
            return
        headers[field] = value
    auth = headers.get("authorization", "")
    key = headers.get("idempotency-key", "")
    name = headers.get("evaluator-name", "stream")
    if not auth or not key:
        context.abort(grpc.StatusCode.UNAUTHENTICATED, "Missing credentials or request key.")
    close_old_connections()
    try:
        who = authenticate_request(Request(_request(auth, key)), required_permission="r07:write")
        frames: list[dict[str, Any]] = []

        def source() -> Iterator[dict[str, Any]]:
            size = 0
            for raw in messages:
                size += len(raw)
                if size > MAX_BYTES:
                    raise ValueError("Stream too large.")
                frame = json.loads(raw)
                if not isinstance(frame, dict) or type(frame.get("sequence")) is not int:
                    raise ValueError("Missing sequence.")
                if frame.get("tenant_id", who.tenant_id) != who.tenant_id:
                    raise PermissionError
                frames.append(frame)
                yield frame

        progress = stream_chunks(source(), 1, tenant_id=who.tenant_id, cancelled=lambda: not context.is_active())
        for result in progress:
            if not context.is_active():
                return
            yield json.dumps({"progress": result}, allow_nan=False).encode()
        if not context.is_active():
            return
        # Authenticate again on commit. No progress event alone can create a charge.
        body = json.dumps({"chunks": frames, "evaluator_name": name}, allow_nan=False).encode()
        response = StreamingLlmQualityEvaluatorsView.as_view()(_request(auth, key, body))
        if response.status_code != 201:
            status = {
                401: grpc.StatusCode.UNAUTHENTICATED,
                403: grpc.StatusCode.PERMISSION_DENIED,
                409: grpc.StatusCode.ALREADY_EXISTS,
                429: grpc.StatusCode.RESOURCE_EXHAUSTED,
                503: grpc.StatusCode.UNAVAILABLE,
            }
            context.abort(status.get(response.status_code, grpc.StatusCode.INVALID_ARGUMENT), "Batch declined.")
        yield json.dumps({"completed": response.data}, allow_nan=False).encode()
    except CancelledError:
        return
    except AuthGuardError as exc:
        status_code = grpc.StatusCode.UNAUTHENTICATED if exc.status_code == 401 else grpc.StatusCode.PERMISSION_DENIED
        context.abort(status_code, "Authorization failed.")
    except PermissionError:
        context.abort(grpc.StatusCode.PERMISSION_DENIED, "Project mismatch.")
    except ValueError:
        context.abort(grpc.StatusCode.INVALID_ARGUMENT, "Invalid stream frame.")
    except BufferError:
        context.abort(grpc.StatusCode.RESOURCE_EXHAUSTED, "Evaluator capacity reached.")
    finally:
        close_old_connections()


def register_evaluator(server: RpcServer) -> None:
    handler = grpc.stream_stream_rpc_method_handler(evaluate_stream)
    server.add_generic_rpc_handlers((grpc.method_handlers_generic_handler(SERVICE, {"EvaluateStream": handler}),))
