"""Contract, proto, OpenAPI 3.1.0, SSE parser, and SDK client tests for R07-F02."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from enum import Enum
from types import UnionType
from typing import Any, Literal, Union, get_args, get_origin
from uuid import uuid4

import pytest

import httpx
from pydantic import BaseModel, ValidationError
from starlette.testclient import TestClient

from core.streaming.api import create_standalone_asgi_app
from core.streaming.auth import LocalRBACPolicy, Permission, Principal
from core.streaming.client import (
    DEFAULT_CONNECT_TIMEOUT_S,
    DEFAULT_READ_TIMEOUT_S,
    ClientAPIError,
    StreamingLLMQualityEvaluatorsClient,
    parse_sse_stream,
)
from core.streaming.contracts import (
    CONTRACT_FREEZE_WINDOW,
    CONTRACT_OWNER,
    OWN14_CONTRACTS,
    PROTO_FILE_PATH,
    build_openapi_spec,
    is_backward_compatible,
    parse_semver,
    validate_contract_payload,
)
from core.streaming.streaming_llm_quality_evaluators_adapter import CONNECT_TIMEOUT_MS, SYNC_TIMEOUT_MS
from core.streaming.streaming_llm_quality_evaluators_schema import (
    BASE_ROUTE_PATH,
    DOMAIN_EVENT_TYPE,
    FLAGS_CONTRACT_ID,
    GRPC_CONTRACT_ID,
    OTEL_CONTRACT_ID,
    EvaluationSample,
    SSEProgressEvent,
    StateStatus,
    StateTransitionRequest,
    StreamingEvalRequest,
)


def _sample_value_for_annotation(annotation: Any, field_name: str) -> Any:
    """Synthesize a deterministic valid value for a Pydantic field annotation."""
    origin = get_origin(annotation)
    args = get_args(annotation)

    if origin is Literal:
        return args[0]

    if origin in (Union, UnionType):
        non_none = [arg for arg in args if arg is not type(None)]
        if non_none:
            return _sample_value_for_annotation(non_none[0], field_name)
        return None

    if isinstance(annotation, type) and issubclass(annotation, Enum):
        return next(iter(annotation))

    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        return _build_valid_payload(annotation)

    if origin in (list, tuple, set, frozenset):
        elem_type = args[0] if args else str
        item = _sample_value_for_annotation(elem_type, field_name)
        return [item]

    if origin is dict:
        key_type = args[0] if len(args) >= 1 else str
        val_type = args[1] if len(args) >= 2 else str
        return {_sample_value_for_annotation(key_type, "key"): _sample_value_for_annotation(val_type, "value")}

    if annotation is bool:
        return True
    if annotation is int:
        return 1
    if annotation is float:
        return 0.85
    if annotation is datetime:
        return datetime.now(UTC).isoformat()

    if "email" in field_name:
        return "evaluator@strataiq.test"
    if "time" in field_name or "timestamp" in field_name or field_name.endswith("_at"):
        return datetime.now(UTC).isoformat()
    if "id" in field_name or "key" in field_name:
        return f"{field_name}-{uuid4().hex[:8]}"
    if "version" in field_name:
        return "1.0.0"
    if "url" in field_name or "uri" in field_name:
        return "https://strataiq.test/streaming"
    return f"sample-{field_name}"


def _build_valid_payload(model_cls: type[BaseModel], overrides: dict[str, Any] | None = None) -> dict[str, Any]:
    """Build a valid payload dict satisfying all required fields of model_cls."""
    payload: dict[str, Any] = {}
    for name, field_info in model_cls.model_fields.items():
        if overrides and name in overrides:
            payload[name] = overrides[name]
            continue
        if field_info.is_required():
            payload[name] = _sample_value_for_annotation(field_info.annotation, name)
    if overrides:
        for key, value in overrides.items():
            if key in model_cls.model_fields:
                payload[key] = value
    return payload


# ---------------------------------------------------------------------------
# OWN-14 Contract Registry Tests
# ---------------------------------------------------------------------------


def test_own14_contracts_all_four_registered_and_frozen_q1_27() -> None:
    expected_ids = {
        OTEL_CONTRACT_ID,
        FLAGS_CONTRACT_ID,
        DOMAIN_EVENT_TYPE,
        GRPC_CONTRACT_ID,
    }
    assert set(OWN14_CONTRACTS.keys()) == expected_ids
    assert expected_ids == {
        "contracts.telemetry.otel.v1",
        "contracts.flags.eval.v1",
        "com.strataiq.r07.streaming_llm_quality_evaluators.v1",
        "contracts.grpc.streaming_llm_quality_evaluators.v1",
    }

    for contract_id, descriptor in OWN14_CONTRACTS.items():
        assert descriptor.contract_id == contract_id
        assert descriptor.version == "1.0.0"
        assert descriptor.owner == CONTRACT_OWNER == "OWN-14"
        assert descriptor.freeze_window == CONTRACT_FREEZE_WINDOW == "Q1-27"
        assert descriptor.frozen is True


# ---------------------------------------------------------------------------
# SemVer Parsing & Backward Compatibility Tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("0.0.0", (0, 0, 0)),
        ("1.0.0", (1, 0, 0)),
        ("2.14.9", (2, 14, 9)),
        ("10.20.30", (10, 20, 30)),
    ],
)
def test_parse_semver_valid(raw: str, expected: tuple[int, int, int]) -> None:
    assert parse_semver(raw) == expected


@pytest.mark.parametrize(
    "invalid",
    [
        "",
        "   ",
        "1",
        "1.0",
        "1.0.0.0",
        "01.0.0",
        "1.02.0",
        "1.0.03",
        "00.0.0",
        "1.0.0-alpha",
        "1.0.0-rc.1",
        "1.0.0+build.1",
        "v1.0.0",
        " 1.0.0",
        "1.0.0 ",
        "-1.0.0",
        "1.-2.0",
        "a.b.c",
    ],
)
def test_parse_semver_invalid(invalid: str) -> None:
    with pytest.raises(ValueError):
        parse_semver(invalid)


@pytest.mark.parametrize(
    ("provider", "consumer", "expected"),
    [
        ("1.0.0", "1.0.0", True),
        ("1.2.0", "1.0.0", True),
        ("1.2.5", "1.2.1", True),
        ("1.0.0", "1.0.1", False),
        ("1.1.9", "1.2.0", False),
        ("2.0.0", "1.0.0", False),
        ("1.9.9", "2.0.0", False),
    ],
)
def test_is_backward_compatible(provider: str, consumer: str, expected: bool) -> None:
    assert is_backward_compatible(provider, consumer) is expected


# ---------------------------------------------------------------------------
# Contract Payload Validation Tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "contract_id",
    [
        OTEL_CONTRACT_ID,
        FLAGS_CONTRACT_ID,
        DOMAIN_EVENT_TYPE,
        GRPC_CONTRACT_ID,
    ],
)
def test_validate_contract_payload_all_four_contracts(contract_id: str) -> None:
    descriptor = OWN14_CONTRACTS[contract_id]
    payload = _build_valid_payload(descriptor.schema_model)
    validated = validate_contract_payload(contract_id, payload)
    assert isinstance(validated, descriptor.schema_model)


def test_validate_contract_payload_unknown_contract() -> None:
    with pytest.raises(ValueError, match="Unknown OWN-14 contract"):
        validate_contract_payload("contracts.unknown.v99", {"foo": "bar"})


def test_validate_contract_payload_invalid_payload() -> None:
    with pytest.raises((ValidationError, ValueError)):
        validate_contract_payload(OTEL_CONTRACT_ID, {"trace_id": None})


# ---------------------------------------------------------------------------
# Protobuf Spec Tests
# ---------------------------------------------------------------------------


def test_proto_file_exists_and_declares_aligned_schema_and_rpc() -> None:
    assert PROTO_FILE_PATH.is_file(), f"Missing proto file at {PROTO_FILE_PATH}"
    proto_text = PROTO_FILE_PATH.read_text(encoding="utf-8")
    assert 'syntax = "proto3";' in proto_text
    assert "package strataiq.r07.streaming.v1;" in proto_text
    assert "service StreamingLLMQualityEvaluatorService" in proto_text
    assert "rpc EvaluateStream(stream StreamEvalChunkRequest) returns (stream StreamEvalChunkResponse);" in proto_text

    for token in (
        "COHERENCE = 1;",
        "GROUNDEDNESS = 2;",
        "RELEVANCE = 3;",
        "TOXICITY_SAFETY = 4;",
        "FORMAT_COMPLIANCE = 5;",
        "PENDING = 1;",
        "VALIDATED = 2;",
        "STREAMING = 3;",
        "EVALUATING = 4;",
        "COMPLETED = 5;",
        "DEGRADED_COMPLETED = 6;",
        "FAILED = 7;",
        "message EvaluationSample",
        "reference_context",
        "expected_format",
        "metadata_json",
        "message StreamEvalChunkRequest",
        "sequence_no",
        "rubric_version",
        "pass_threshold",
        "message SampleEvaluationScore",
        "content_sha256",
        "composite_score",
        "cache_hit",
        "zero_copy_bytes",
        "message DomainEventEnvelope",
        "event_id",
        "event_type",
        "spec_version",
        "occurred_at",
        "payload_json",
        "message StreamEvalChunkResponse",
        "queue_depth",
        "backpressure_active",
        "recommended_delay_ms",
        "running_audit_checksum",
        "message StructuredErrorEnvelope",
        "degraded_fallback_used",
        "details_json",
    ):
        assert token in proto_text, f"Expected {token!r} in proto spec"


# ---------------------------------------------------------------------------
# OpenAPI 3.1.0 Spec Parity Tests
# ---------------------------------------------------------------------------


def test_build_openapi_spec_parity() -> None:
    spec = build_openapi_spec()
    assert spec["openapi"] == "3.1.0"
    assert "x-own14-contracts" in spec
    assert set(spec["x-own14-contracts"].keys()) == set(OWN14_CONTRACTS.keys())
    assert "x-grpc-proto" in spec
    assert spec["x-grpc-proto"]["rpc"] == "EvaluateStream"

    paths = spec["paths"]
    assert BASE_ROUTE_PATH in paths
    assert f"{BASE_ROUTE_PATH}/{{record_id}}" in paths
    assert f"{BASE_ROUTE_PATH}/{{record_id}}/transition" in paths
    assert f"{BASE_ROUTE_PATH}/{{record_id}}/stream" in paths
    assert f"{BASE_ROUTE_PATH}/healthz" in paths

    post_op = paths[BASE_ROUTE_PATH]["post"]
    post_param_names = {(p["in"], p["name"]) for p in post_op["parameters"]}
    assert ("header", "Idempotency-Key") in post_param_names
    assert "201" in post_op["responses"]
    assert "application/json" in post_op["responses"]["200"]["content"]
    assert "text/event-stream" in post_op["responses"]["200"]["content"]
    assert "409" in post_op["responses"]
    assert "413" in post_op["responses"]
    assert "503" in post_op["responses"]
    example_503 = post_op["responses"]["503"]["content"]["application/json"]["example"]
    assert example_503["code"] == "OWN14_PROVIDER_UNAVAILABLE"
    assert example_503["degraded_fallback_used"] is False

    get_list_op = paths[BASE_ROUTE_PATH]["get"]
    list_query_names = {p["name"] for p in get_list_op["parameters"] if p["in"] == "query"}
    assert list_query_names == {"limit", "offset"}
    assert "503" in get_list_op["responses"]
    list_schema = spec["components"]["schemas"]["EvaluationRecordListResponse"]
    assert set(list_schema["required"]) == {"items", "count"}
    assert {"items", "count"}.issubset(set(list_schema["properties"].keys()))

    stream_op = paths[f"{BASE_ROUTE_PATH}/{{record_id}}/stream"]["get"]
    assert "text/event-stream" in stream_op["responses"]["200"]["content"]
    assert "503" in stream_op["responses"]

    healthz_op = paths[f"{BASE_ROUTE_PATH}/healthz"]["get"]
    assert "200" in healthz_op["responses"]
    assert "503" in healthz_op["responses"]


# ---------------------------------------------------------------------------
# SSE Parser Edge-Case Tests
# ---------------------------------------------------------------------------


def test_parse_sse_stream_empty_and_comments_only() -> None:
    assert parse_sse_stream("") == []
    assert parse_sse_stream(": keep-alive\n\n: heartbeat\r\n\r\n") == []


def test_parse_sse_stream_multi_frame_crlf_comments_and_multiline_data() -> None:
    payload_one = {"sample_id": "s-1", "composite_score": 0.91}
    payload_two = {"record_id": "rec-2", "status": "completed"}
    pretty_lines = json.dumps(payload_two, indent=2).splitlines()
    multiline_data = "\r\n".join(f"data: {line}" for line in pretty_lines)

    raw_stream = (
        ": initial comment\r\n"
        "id: evt-1\r\n"
        "event: sample_scored\r\n"
        f"data: {json.dumps(payload_one)}\r\n"
        "\r\n"
        ": intermediate heartbeat\r\n"
        "id: evt-2\r\n"
        "event: completed\r\n"
        f"{multiline_data}\r\n"
        "\r\n"
    )

    events = parse_sse_stream(raw_stream)
    assert len(events) == 2
    assert events[0] == SSEProgressEvent(event="sample_scored", id="evt-1", data=payload_one)
    assert events[1] == SSEProgressEvent(event="completed", id="evt-2", data=payload_two)


def test_parse_sse_stream_direct_envelope_payload() -> None:
    envelope = {"event": "progress", "id": "evt-9", "data": {"pct": 50}}
    events = parse_sse_stream(f"data: {json.dumps(envelope)}\n\n")
    assert events == [SSEProgressEvent(event="progress", id="evt-9", data={"pct": 50})]


# ---------------------------------------------------------------------------
# SDK Client Timeout & End-to-End ASGI Tests
# ---------------------------------------------------------------------------


def test_client_ses2_default_timeouts() -> None:
    with StreamingLLMQualityEvaluatorsClient(base_url="http://testserver") as client:
        assert client.timeout.connect == pytest.approx(CONNECT_TIMEOUT_MS / 1000.0)
        assert client.timeout.read == pytest.approx(SYNC_TIMEOUT_MS / 1000.0)
        assert DEFAULT_CONNECT_TIMEOUT_S == pytest.approx(CONNECT_TIMEOUT_MS / 1000.0)
        assert DEFAULT_READ_TIMEOUT_S == pytest.approx(SYNC_TIMEOUT_MS / 1000.0)
        assert isinstance(client.timeout, httpx.Timeout)


def test_client_end_to_end_rest_sse_and_lifecycle_against_asgi_app() -> None:
    token = "tok-r07-f02-e2e"
    tenant_id = "tenant-e2e"
    rbac = LocalRBACPolicy(
        {
            token: Principal(
                subject_id="actor-e2e",
                tenant_id=tenant_id,
                roles=("admin",),
                permissions=(Permission.EVAL_READ, Permission.EVAL_WRITE, Permission.EVAL_ADMIN),
            )
        }
    )
    app = create_standalone_asgi_app(rbac_policy=rbac)

    eval_request = StreamingEvalRequest(
        batch_id="batch-e2e-001",
        samples=[
            EvaluationSample(
                sample_id="sample-1",
                prompt="Summarize the benefits of deterministic evaluation.",
                response="Deterministic evaluation ensures reproducible quality scores across runs.",
                reference_context="Deterministic evaluation produces reproducible quality scores.",
            )
        ],
    )

    with TestClient(app) as test_client:
        sdk = StreamingLLMQualityEvaluatorsClient(
            base_url="http://testserver",
            auth_token=token,
            tenant_id=tenant_id,
            client=test_client,
        )

        health = sdk.healthz()
        assert isinstance(health, dict)
        assert health["status"] == "ok"

        created = sdk.evaluate_batch(eval_request, idempotency_key="idem-batch-001")
        assert created.tenant_id == tenant_id
        assert created.status == StateStatus.COMPLETED
        assert created.idempotent_replay is False

        replayed = sdk.evaluate_batch(eval_request, idempotency_key="idem-batch-001")
        assert replayed.id == created.id
        assert replayed.idempotent_replay is True

        listed = sdk.list_records(params={"limit": 10, "offset": 0})
        assert set(listed.keys()) == {"items", "count"}
        assert listed["count"] >= 1

        fetched = sdk.get_record(created.id)
        assert fetched.id == created.id

        streamed_batch = sdk.stream_batch_evaluation(eval_request, idempotency_key="idem-stream-001")
        assert len(streamed_batch) >= 1
        assert all(isinstance(evt, SSEProgressEvent) for evt in streamed_batch)

        record_events = sdk.stream_record_events(created.id)
        assert len(record_events) >= 1
        assert all(isinstance(evt, SSEProgressEvent) for evt in record_events)

        with pytest.raises(ClientAPIError) as exc_info:
            sdk.transition_record(
                created.id,
                StateTransitionRequest(target_status=StateStatus.FAILED, reason="terminal check"),
            )
        assert exc_info.value.status_code == 409
