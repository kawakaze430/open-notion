"""Pytest fixtures and ASGI test harness for R07-F15 CI Suite."""

from __future__ import annotations

import json
import asyncio
from collections.abc import Callable, Iterator
from typing import Any

import pytest

from ..api import ASGIApp, create_standalone_asgi_app
from ..auth import LocalRBACPolicy, Role
from ..automated_contract_load_regression_ci_suite_adapter import RemoteCIRunnerAdapter, SQLiteFallbackStateStore
from ..automated_contract_load_regression_ci_suite_schema import (
    CISuiteRunRequest,
    FieldSchemaSpec,
    LoadRegressionInput,
    OpenAPISchemaSnapshot,
    OperationSchemaSpec,
)
from ..automated_contract_load_regression_ci_suite_service import AutomatedContractLoadRegressionCISuiteService

TEST_SECRET = "r07-f15-test-hmac-secret-key-2026"


@pytest.fixture
def rbac_policy() -> LocalRBACPolicy:
    """Return a LocalRBACPolicy with deterministic test secret."""
    return LocalRBACPolicy(secret=TEST_SECRET)


@pytest.fixture
def sqlite_store() -> Iterator[SQLiteFallbackStateStore]:
    """Return an in-memory SQLiteFallbackStateStore cleaned up after each test."""
    store = SQLiteFallbackStateStore(":memory:")
    yield store
    store.close()


@pytest.fixture
def remote_runner_adapter() -> RemoteCIRunnerAdapter:
    """Return a healthy RemoteCIRunnerAdapter backed by a deterministic stub executor."""

    def _remote_exec(plan_payload: dict[str, Any]) -> dict[str, Any]:
        return {
            "runner": "remote-ci-cluster",
            "plan_id": plan_payload.get("plan_id", ""),
            "status": "executed",
        }

    return RemoteCIRunnerAdapter(remote_executor=_remote_exec)


@pytest.fixture
def ci_service(
    sqlite_store: SQLiteFallbackStateStore,
    rbac_policy: LocalRBACPolicy,
    remote_runner_adapter: RemoteCIRunnerAdapter,
) -> AutomatedContractLoadRegressionCISuiteService:
    """Return a fully wired R07-F15 service instance."""
    return AutomatedContractLoadRegressionCISuiteService(
        store=sqlite_store,
        policy=rbac_policy,
        runner_adapter=remote_runner_adapter,
    )


@pytest.fixture
def asgi_app(ci_service: AutomatedContractLoadRegressionCISuiteService) -> ASGIApp:
    """Return a standalone ASGI app bound to ci_service."""
    return create_standalone_asgi_app(ci_service)


@pytest.fixture
def auth_tokens(rbac_policy: LocalRBACPolicy) -> dict[str, str]:
    """Issue HMAC-SHA256 bearer tokens for multiple tenants and roles."""
    return {
        "alpha_operator": rbac_policy.issue_token(
            subject="ops@alpha.io",
            tenant_id="tenant-alpha",
            roles=[Role.OPERATOR],
        ),
        "alpha_viewer": rbac_policy.issue_token(
            subject="viewer@alpha.io",
            tenant_id="tenant-alpha",
            roles=[Role.VIEWER],
        ),
        "alpha_admin": rbac_policy.issue_token(
            subject="admin@alpha.io",
            tenant_id="tenant-alpha",
            roles=[Role.ADMIN],
        ),
        "beta_operator": rbac_policy.issue_token(
            subject="ops@beta.io",
            tenant_id="tenant-beta",
            roles=[Role.OPERATOR],
        ),
    }


@pytest.fixture
def baseline_schema() -> OpenAPISchemaSnapshot:
    """Return a baseline OpenAPI/Pact schema snapshot."""
    return OpenAPISchemaSnapshot(
        version="1.0.0",
        endpoints={
            "/api/v2/open_notion/pages": {
                "GET": OperationSchemaSpec(
                    request_fields={
                        "limit": FieldSchemaSpec(type="integer", required=False),
                    },
                    response_fields={
                        "id": FieldSchemaSpec(type="uuid", required=True),
                        "title": FieldSchemaSpec(type="string", required=True),
                        "score": FieldSchemaSpec(type="integer", required=False),
                    },
                ),
                "POST": OperationSchemaSpec(
                    request_fields={
                        "title": FieldSchemaSpec(type="string", required=True),
                        "workspace_id": FieldSchemaSpec(type="string", required=False),
                    },
                    response_fields={
                        "id": FieldSchemaSpec(type="uuid", required=True),
                    },
                ),
            }
        },
    )


@pytest.fixture
def compatible_candidate_schema() -> OpenAPISchemaSnapshot:
    """Return a backward-compatible candidate schema (optional field added + type widened)."""
    return OpenAPISchemaSnapshot(
        version="1.1.0",
        endpoints={
            "/api/v2/open_notion/pages": {
                "GET": OperationSchemaSpec(
                    request_fields={
                        "limit": FieldSchemaSpec(type="integer", required=False),
                        "cursor": FieldSchemaSpec(type="string", required=False),
                    },
                    response_fields={
                        "id": FieldSchemaSpec(type="string", required=True),
                        "title": FieldSchemaSpec(type="string", required=True),
                        "score": FieldSchemaSpec(type="number", required=False),
                        "archived": FieldSchemaSpec(type="boolean", required=False),
                    },
                ),
                "POST": OperationSchemaSpec(
                    request_fields={
                        "title": FieldSchemaSpec(type="string", required=True),
                        "workspace_id": FieldSchemaSpec(type="string", required=False),
                    },
                    response_fields={
                        "id": FieldSchemaSpec(type="uuid", required=True),
                    },
                ),
            }
        },
    )


@pytest.fixture
def valid_run_request(
    baseline_schema: OpenAPISchemaSnapshot,
    compatible_candidate_schema: OpenAPISchemaSnapshot,
) -> CISuiteRunRequest:
    """Return a valid CISuiteRunRequest that passes all gates under the <8 min SLA."""
    return CISuiteRunRequest(
        tenant_id="tenant-alpha",
        pipeline_ref="refs/pull/415/merge",
        commit_sha="a1b2c3d4e5f67890",
        seed=42,
        baseline_schema=baseline_schema,
        candidate_schema=compatible_candidate_schema,
        target_tenants=["tenant-alpha", "tenant-beta", "tenant-gamma"],
        fuzz_vectors_per_pair=2,
        load_metrics=LoadRegressionInput(
            p50_ms=42.0,
            p95_ms=112.0,
            p99_ms=185.0,
            baseline_p95_ms=105.0,
            error_rate=0.002,
            stage_durations_seconds={
                "fixtures_boot": 35.0,
                "contract_drift": 48.5,
                "idor_fuzz": 62.0,
                "load_regression": 195.0,
                "teardown": 18.0,
            },
        ),
    )


@pytest.fixture
def asgi_call() -> Callable[..., tuple[int, dict[str, str], bytes]]:
    """Return a synchronous helper that invokes an ASGI 3.0 app safely via asyncio.run."""

    def _call(
        app: ASGIApp,
        *,
        method: str = "GET",
        path: str = "/",
        query_string: str = "",
        headers: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
        raw_body: bytes | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        encoded_headers = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in (headers or {}).items()]
        if json_body is not None:
            body_bytes = json.dumps(json_body).encode("utf-8")
            encoded_headers.append((b"content-type", b"application/json"))
        elif raw_body is not None:
            body_bytes = raw_body
        else:
            body_bytes = b""

        scope: dict[str, Any] = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": method.upper(),
            "path": path,
            "query_string": query_string.encode("utf-8"),
            "headers": encoded_headers,
        }

        sent_body = False
        response_status = 500
        response_headers: dict[str, str] = {}
        response_chunks: list[bytes] = []

        async def receive() -> dict[str, Any]:
            nonlocal sent_body
            if not sent_body:
                sent_body = True
                return {"type": "http.request", "body": body_bytes, "more_body": False}
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message: dict[str, Any]) -> None:
            nonlocal response_status
            msg_type = message.get("type")
            if msg_type == "http.response.start":
                response_status = int(message.get("status", 500))
                for hk, hv in message.get("headers", []):
                    response_headers[hk.decode("latin-1").lower()] = hv.decode("latin-1")
            elif msg_type == "http.response.body":
                chunk = message.get("body", b"")
                if isinstance(chunk, bytes) and chunk:
                    response_chunks.append(chunk)

        async def _invoke() -> None:
            await app(scope, receive, send)

        asyncio.run(_invoke())
        return (response_status, response_headers, b"".join(response_chunks))

    return _call
