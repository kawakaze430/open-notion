from __future__ import annotations

import json
import zlib
import struct
import inspect
from typing import Any, cast

import pytest

from pydantic import ValidationError
from starlette.testclient import TestClient

from core.per_tenant.api import create_standalone_asgi_app
from core.per_tenant.auth import LocalRBACPolicy, Permission, Principal
from core.per_tenant.client import FinOpsAPIError, PerTenantFinOpsClient, parse_sse_stream
from core.per_tenant.contracts import (
    BINARY_WS_PROTOCOL_SPEC,
    FREEZE_QUARTER,
    OWN14_CONTRACTS,
    OWN14_OWNER,
    ContractDescriptor,
    build_openapi_spec,
    is_backward_compatible,
    parse_semver,
    validate_contract_payload,
)
from core.per_tenant.per_tenant_ai_cost_margin_finops_adapter import (
    CONNECT_TIMEOUT_MS,
    SYNC_TIMEOUT_MS,
    PerTenantFinOpsAdapter,
    decode_binary_frame,
    encode_binary_frame,
)
from core.per_tenant.per_tenant_ai_cost_margin_finops_schema import (
    BASE_ROUTE_PATH,
    BINARY_FRAME_MAGIC,
    BINARY_FRAME_VERSION,
    DOMAIN_EVENT_TYPE,
    FLAGS_CONTRACT_ID,
    OTEL_CONTRACT_ID,
    WS_BINARY_CONTRACT_ID,
    BinaryFrameDecodeError,
    BinaryFrameEnvelope,
    BinaryFrameType,
    DomainEventEnvelope,
    FinOpsCompactedSnapshot,
    FinOpsDeltaEntry,
    FinOpsSyncRequest,
    FinOpsSyncResponse,
    FlagEvalResultV1,
    OTelTelemetrySpanV1,
    ReconnectCatchupRequest,
    ReconnectCatchupResponse,
    SSEProgressEvent,
    StateStatus,
    StateTransitionRequest,
)


def _sample_contract_payloads() -> dict[str, dict[str, Any]]:
    return {
        OTEL_CONTRACT_ID: {
            "contract_id": OTEL_CONTRACT_ID,
            "trace_id": "0123456789abcdef0123456789abcdef",
            "span_id": "0123456789abcdef",
            "parent_span_id": "fedcba9876543210",
            "name": "finops.sync.execute",
            "start_time_unix_nano": 1_700_000_000_000_000_000,
            "end_time_unix_nano": 1_700_000_000_050_000_000,
            "attributes": {"tenant_id": "tenant-alpha", "model_id": "gpt-4o-mini"},
            "status": "OK",
        },
        FLAGS_CONTRACT_ID: {
            "contract_id": FLAGS_CONTRACT_ID,
            "flag_key": "r07_f03_per_tenant_finops_enabled",
            "enabled": True,
            "source": "local_fallback",
            "reason": "default_rollout",
        },
        DOMAIN_EVENT_TYPE: {
            "event_id": "evt-r07-001",
            "event_type": DOMAIN_EVENT_TYPE,
            "spec_version": "1.0.0",
            "tenant_id": "tenant-alpha",
            "record_id": "rec-r07-001",
            "correlation_id": "corr-r07-001",
            "occurred_at": "2026-12-16T00:00:00Z",
            "payload": {"total_cost_usd": 4.25, "gross_margin_pct": 62.5},
        },
        WS_BINARY_CONTRACT_ID: {
            "contract_id": WS_BINARY_CONTRACT_ID,
            "version": BINARY_FRAME_VERSION,
            "frame_type": BinaryFrameType.DELTA_PUSH,
            "tenant_id": "tenant-alpha",
            "session_id": "sess-001",
            "lamport_clock": 3,
            "vector_clock": {"node-a": 3},
            "payload": {"delta_id": "delta-001", "cost_usd": 1.25},
            "crc32": 0,
        },
    }


def _sample_sync_request(batch_id: str = "batch-e2e-001", delta_id: str = "delta-e2e-001") -> FinOpsSyncRequest:
    return FinOpsSyncRequest(
        schema_version="v2",
        sync_batch_id=batch_id,
        deltas=[
            FinOpsDeltaEntry(
                delta_id=delta_id,
                node_id="node-a",
                lamport_clock=1,
                vector_clock={"node-a": 1},
                model_id="gpt-4o-mini",
                provider="openai",
                input_tokens=1200,
                output_tokens=450,
                cost_usd=0.045,
                revenue_usd=0.15,
                operation_type="inference",
            )
        ],
        client_vector_clock={"node-a": 1},
        force_compact=False,
        stream=False,
    )


def _build_asgi_app(adapter: PerTenantFinOpsAdapter, policy: LocalRBACPolicy) -> Any:
    sig = inspect.signature(create_standalone_asgi_app)
    kwargs: dict[str, Any] = {}
    for param_name in sig.parameters:
        if param_name == "adapter":
            kwargs[param_name] = adapter
        elif param_name in ("rbac_policy", "auth_policy", "policy"):
            kwargs[param_name] = policy
    return create_standalone_asgi_app(**kwargs)


# ---------------------------------------------------------------------------
# 1. OWN-14 Contract Registry Tests
# ---------------------------------------------------------------------------


def test_own14_contracts_registry_contains_all_four_frozen_q1_27_contracts() -> None:
    expected_ids = {
        OTEL_CONTRACT_ID,
        FLAGS_CONTRACT_ID,
        DOMAIN_EVENT_TYPE,
        WS_BINARY_CONTRACT_ID,
    }
    assert set(OWN14_CONTRACTS.keys()) == expected_ids
    assert OTEL_CONTRACT_ID == "contracts.telemetry.otel.v1"
    assert FLAGS_CONTRACT_ID == "contracts.flags.eval.v1"
    assert DOMAIN_EVENT_TYPE == "com.strataiq.r07.per_tenant_ai_cost_margin_finops.v1"
    assert WS_BINARY_CONTRACT_ID == "contracts.ws.binary_frame.per_tenant_finops.v1"

    expected_models = {
        OTEL_CONTRACT_ID: OTelTelemetrySpanV1,
        FLAGS_CONTRACT_ID: FlagEvalResultV1,
        DOMAIN_EVENT_TYPE: DomainEventEnvelope,
        WS_BINARY_CONTRACT_ID: BinaryFrameEnvelope,
    }
    for contract_id, descriptor in OWN14_CONTRACTS.items():
        assert isinstance(descriptor, ContractDescriptor)
        assert descriptor.contract_id == contract_id
        assert descriptor.version == "1.0.0"
        assert descriptor.owner == OWN14_OWNER
        assert descriptor.freeze_quarter == FREEZE_QUARTER
        assert descriptor.schema_model is expected_models[contract_id]
        assert descriptor.description.strip() != ""
        metadata = descriptor.to_metadata()
        assert metadata["contract_id"] == contract_id
        assert metadata["version"] == "1.0.0"
        assert metadata["schema_model"] == expected_models[contract_id].__name__
        json.dumps(metadata)


# ---------------------------------------------------------------------------
# 2. Strict SemVer Parsing & Backward Compatibility Tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("0.0.0", (0, 0, 0)),
        ("1.0.0", (1, 0, 0)),
        ("1.2.3", (1, 2, 3)),
        ("10.20.30", (10, 20, 30)),
    ],
)
def test_parse_semver_valid(raw: str, expected: tuple[int, int, int]) -> None:
    assert parse_semver(raw) == expected


@pytest.mark.parametrize(
    "invalid",
    [
        "",
        "1",
        "1.0",
        "1.0.0.0",
        "v1.0.0",
        "01.0.0",
        "1.02.0",
        "1.0.03",
        "1.0.0-alpha",
        "1.0.0+build.1",
        " 1.0.0",
        "1.0.0 ",
        "-1.0.0",
        "abc",
    ],
)
def test_parse_semver_rejects_invalid_strings(invalid: str) -> None:
    with pytest.raises(ValueError):
        parse_semver(invalid)


def test_parse_semver_rejects_non_string() -> None:
    with pytest.raises(ValueError):
        parse_semver(cast(Any, 100))


@pytest.mark.parametrize(
    ("provider", "consumer", "expected"),
    [
        ("1.0.0", "1.0.0", True),
        ("1.1.0", "1.0.0", True),
        ("1.0.5", "1.0.0", True),
        ("1.2.0", "1.1.9", True),
        ("1.0.0", "1.1.0", False),
        ("1.1.0", "1.1.1", False),
        ("2.0.0", "1.0.0", False),
        ("1.0.0", "2.0.0", False),
        ("0.2.3", "0.2.1", True),
        ("0.2.1", "0.2.1", True),
        ("0.3.0", "0.2.0", False),
        ("0.2.0", "0.2.1", False),
    ],
)
def test_is_backward_compatible(provider: str, consumer: str, expected: bool) -> None:
    assert is_backward_compatible(provider, consumer) is expected


def test_is_backward_compatible_invalid_version_raises() -> None:
    with pytest.raises(ValueError):
        is_backward_compatible("v1.0.0", "1.0.0")


# ---------------------------------------------------------------------------
# 3. Contract Payload Validation Tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "contract_id",
    [
        OTEL_CONTRACT_ID,
        FLAGS_CONTRACT_ID,
        DOMAIN_EVENT_TYPE,
        WS_BINARY_CONTRACT_ID,
    ],
)
def test_validate_contract_payload_accepts_valid_payloads_for_all_four_contracts(contract_id: str) -> None:
    payload = _sample_contract_payloads()[contract_id]
    descriptor = OWN14_CONTRACTS[contract_id]
    validated = validate_contract_payload(contract_id, payload)
    assert isinstance(validated, descriptor.schema_model)


def test_validate_contract_payload_rejects_unknown_contract_id() -> None:
    with pytest.raises(KeyError):
        validate_contract_payload("contracts.unknown.v99", {})


def test_validate_contract_payload_rejects_non_mapping_payload() -> None:
    with pytest.raises(TypeError):
        validate_contract_payload(OTEL_CONTRACT_ID, cast(Any, ["not", "a", "mapping"]))


@pytest.mark.parametrize(
    "contract_id",
    [
        OTEL_CONTRACT_ID,
        FLAGS_CONTRACT_ID,
        DOMAIN_EVENT_TYPE,
        WS_BINARY_CONTRACT_ID,
    ],
)
def test_validate_contract_payload_rejects_malformed_payload(contract_id: str) -> None:
    with pytest.raises(ValidationError):
        validate_contract_payload(contract_id, {"unexpected": "missing_required_fields"})


# ---------------------------------------------------------------------------
# 4. Binary WebSocket Protocol Spec Parity Tests
# ---------------------------------------------------------------------------


def test_binary_ws_protocol_spec_structure_and_wire_parity() -> None:
    assert BINARY_WS_PROTOCOL_SPEC["contract_id"] == WS_BINARY_CONTRACT_ID
    assert BINARY_WS_PROTOCOL_SPEC["struct_format"] == "!4sBBHI"
    assert BINARY_WS_PROTOCOL_SPEC["endianness"] == "big-endian"
    assert BINARY_WS_PROTOCOL_SPEC["header_size_bytes"] == struct.calcsize("!4sBBHI") == 12
    assert BINARY_WS_PROTOCOL_SPEC["trailer_size_bytes"] == 4
    assert BINARY_WS_PROTOCOL_SPEC["magic"] == BINARY_FRAME_MAGIC.decode("ascii") == "R07F"
    assert BINARY_WS_PROTOCOL_SPEC["protocol_version"] == BINARY_FRAME_VERSION == 1

    enum_values = {member.name: int(member.value) for member in BinaryFrameType}
    assert BINARY_WS_PROTOCOL_SPEC["frame_types"] == enum_values
    assert set(enum_values.values()) == {1, 2, 3, 4, 5, 6}

    for frame_type in BinaryFrameType:
        envelope = BinaryFrameEnvelope(
            frame_type=frame_type,
            tenant_id="tenant-alpha",
            session_id="sess-ws-parity",
            lamport_clock=7,
            vector_clock={"node-a": 7},
            payload={"frame": frame_type.name, "cost_usd": 12.34},
        )
        raw_frame = encode_binary_frame(envelope)
        assert len(raw_frame) >= 16

        magic, version, wire_frame_type, flags, payload_len = struct.unpack("!4sBBHI", raw_frame[:12])
        assert magic == BINARY_FRAME_MAGIC
        assert version == BINARY_FRAME_VERSION
        assert wire_frame_type == int(frame_type.value)
        assert flags == 0
        assert payload_len == len(raw_frame) - 12 - 4

        expected_crc = zlib.crc32(raw_frame[:-4]) & 0xFFFFFFFF
        (wire_crc,) = struct.unpack("!I", raw_frame[-4:])
        assert wire_crc == expected_crc

        decoded = decode_binary_frame(raw_frame)
        assert decoded.frame_type == frame_type
        assert decoded.tenant_id == "tenant-alpha"
        assert decoded.session_id == "sess-ws-parity"
        assert decoded.lamport_clock == 7
        assert decoded.vector_clock == {"node-a": 7}
        assert decoded.payload == {"frame": frame_type.name, "cost_usd": 12.34}

        corrupted = raw_frame[:-1] + bytes([raw_frame[-1] ^ 0xFF])
        with pytest.raises(BinaryFrameDecodeError):
            decode_binary_frame(corrupted)


# ---------------------------------------------------------------------------
# 5. OpenAPI 3.1.0 Spec & api.py Route Parity Tests
# ---------------------------------------------------------------------------


def test_build_openapi_spec_structure_and_api_route_parity() -> None:
    spec = build_openapi_spec()
    assert spec["openapi"] == "3.1.0"
    assert spec["info"]["version"] == "1.0.0"
    json.dumps(spec)

    assert set(spec["x-own14-contracts"].keys()) == set(OWN14_CONTRACTS.keys())
    assert spec["x-ws-binary-protocol"] == BINARY_WS_PROTOCOL_SPEC

    paths = spec["paths"]
    expected_paths = {
        BASE_ROUTE_PATH,
        f"{BASE_ROUTE_PATH}/snapshot",
        f"{BASE_ROUTE_PATH}/catchup",
        f"{BASE_ROUTE_PATH}/healthz",
        f"{BASE_ROUTE_PATH}/{{record_id}}",
        f"{BASE_ROUTE_PATH}/{{record_id}}/transition",
        f"{BASE_ROUTE_PATH}/{{record_id}}/stream",
    }
    assert expected_paths.issubset(set(paths.keys()))

    post_op = paths[BASE_ROUTE_PATH]["post"]
    post_param_names = {param["name"] for param in post_op["parameters"]}
    assert "Idempotency-Key" in post_param_names
    for status in ("201", "200", "409", "413", "422", "503"):
        assert status in post_op["responses"]
    assert "text/event-stream" in post_op["responses"]["200"]["content"]
    assert "text/event-stream" in post_op["responses"]["201"]["content"]

    get_list_op = paths[BASE_ROUTE_PATH]["get"]
    list_param_names = {param["name"] for param in get_list_op["parameters"]}
    assert {"limit", "offset"}.issubset(list_param_names)
    list_schema = spec["components"]["schemas"]["FinOpsRecordListResponse"]
    assert {"items", "count"}.issubset(set(list_schema["properties"].keys()))

    assert "get" in paths[f"{BASE_ROUTE_PATH}/snapshot"]
    assert "post" in paths[f"{BASE_ROUTE_PATH}/catchup"]
    assert "get" in paths[f"{BASE_ROUTE_PATH}/healthz"]
    assert "get" in paths[f"{BASE_ROUTE_PATH}/{{record_id}}"]
    assert "post" in paths[f"{BASE_ROUTE_PATH}/{{record_id}}/transition"]
    assert "text/event-stream" in paths[f"{BASE_ROUTE_PATH}/{{record_id}}/stream"]["get"]["responses"]["200"]["content"]

    adapter = PerTenantFinOpsAdapter()
    policy = LocalRBACPolicy()
    app = _build_asgi_app(adapter, policy)
    live_paths = {getattr(route, "path", "") for route in getattr(app, "routes", [])}
    for documented_path in expected_paths:
        assert documented_path in live_paths


# ---------------------------------------------------------------------------
# 6. RFC-Compliant SSE Stream Parser Edge Cases
# ---------------------------------------------------------------------------


def test_parse_sse_stream_edge_cases() -> None:
    assert parse_sse_stream("") == []
    assert parse_sse_stream(": keep-alive comment\n\n: another comment\n") == []

    # Standard single event with CRLF and comments
    crlf_stream = ': heartbeat\r\nevent: progress\r\nid: evt-1\r\ndata: {"stage": "compute", "pct": 50}\r\n\r\n'
    parsed_crlf = parse_sse_stream(crlf_stream)
    assert len(parsed_crlf) == 1
    assert parsed_crlf[0] == SSEProgressEvent(event="progress", id="evt-1", data={"stage": "compute", "pct": 50})

    # Multi-line JSON data and default event/id
    multiline_stream = 'data: {\ndata:   "stage": "complete",\ndata:   "pct": 100\ndata: }\n\n'
    parsed_multi = parse_sse_stream(multiline_stream)
    assert len(parsed_multi) == 1
    assert parsed_multi[0].event == "message"
    assert parsed_multi[0].id == ""
    assert parsed_multi[0].data == {"stage": "complete", "pct": 100}

    # Pre-wrapped envelope with top-level event, id, and data keys
    wrapped_stream = 'event: ignored\ndata: {"event": "done", "id": "evt-99", "data": {"ok": true}}\n\n'
    parsed_wrapped = parse_sse_stream(wrapped_stream)
    assert len(parsed_wrapped) == 1
    assert parsed_wrapped[0] == SSEProgressEvent(event="done", id="evt-99", data={"ok": True})

    # Round-trip against SSEProgressEvent.format_sse()
    event_a = SSEProgressEvent(event="delta_applied", id="1", data={"lamport": 1})
    event_b = SSEProgressEvent(event="completed", id="2", data={"lamport": 2})
    assert parse_sse_stream(event_a.format_sse() + event_b.format_sse()) == [event_a, event_b]


# ---------------------------------------------------------------------------
# 7. PerTenantFinOpsClient [SES-2] Timeouts, Header Injection & E2E Tests
# ---------------------------------------------------------------------------


def test_client_ses2_timeouts_and_context_manager() -> None:
    with PerTenantFinOpsClient(bearer_token="tok-1", tenant_id="tenant-alpha") as sdk:
        assert sdk.connect_timeout_ms == CONNECT_TIMEOUT_MS == 1500
        assert sdk.read_timeout_ms == SYNC_TIMEOUT_MS == 5000
        assert sdk.timeout.connect == pytest.approx(CONNECT_TIMEOUT_MS / 1000.0)
        assert sdk.timeout.read == pytest.approx(SYNC_TIMEOUT_MS / 1000.0)

    with PerTenantFinOpsClient(connect_timeout_ms=2500, read_timeout_ms=9000) as custom_sdk:
        assert custom_sdk.timeout.connect == pytest.approx(2.5)
        assert custom_sdk.timeout.read == pytest.approx(9.0)


def test_client_always_injects_auth_and_tenant_headers_with_custom_client() -> None:
    recorded_headers: list[dict[str, str]] = []

    class _FakeResponse:
        status_code = 200
        text = '{"status": "ok"}'

        def json(self) -> dict[str, Any]:
            return {"status": "ok"}

    class _RecordingClient:
        def get(self, url: str, *, headers: dict[str, str], params: dict[str, Any] | None = None) -> _FakeResponse:
            recorded_headers.append(dict(headers))
            return _FakeResponse()

    sdk = PerTenantFinOpsClient(
        bearer_token="secret-token-123",
        tenant_id="tenant-xyz",
        client=_RecordingClient(),
    )
    result = sdk.healthz()
    assert result["status"] == "ok"
    assert len(recorded_headers) == 1
    assert recorded_headers[0]["Authorization"] == "Bearer secret-token-123"
    assert recorded_headers[0]["X-Tenant-Id"] == "tenant-xyz"


def test_client_end_to_end_rest_sse_snapshot_and_catchup() -> None:
    adapter = PerTenantFinOpsAdapter()
    policy = LocalRBACPolicy()
    token = "e2e-finops-token-001"
    tenant_id = "tenant-alpha"
    policy.register_token(
        token,
        Principal(
            subject_id="svc-finops-e2e",
            tenant_id=tenant_id,
            roles=("finops_admin",),
            permissions=(Permission.FINOPS_READ, Permission.FINOPS_WRITE, Permission.FINOPS_ADMIN),
        ),
    )
    app = _build_asgi_app(adapter, policy)

    with TestClient(app) as http_client:
        with PerTenantFinOpsClient(
            bearer_token=token,
            tenant_id=tenant_id,
            client=http_client,
        ) as sdk:
            # 1. Healthz
            health = sdk.healthz()
            assert isinstance(health, dict)
            assert health.get("status") in ("ok", "healthy", "ready")

            # 2. Submit sync (JSON)
            sync_req = _sample_sync_request(batch_id="batch-e2e-001", delta_id="delta-e2e-001")
            created = sdk.submit_sync(sync_req, idempotency_key="idem-e2e-1", correlation_id="corr-e2e-1")
            assert isinstance(created, FinOpsSyncResponse)
            assert created.tenant_id == tenant_id
            assert created.id != ""

            # 3. List records & get single record
            listed = sdk.list_records(limit=10, offset=0)
            assert listed["count"] >= 1
            assert any(item.id == created.id for item in listed["items"])
            fetched = sdk.get_record(created.id)
            assert isinstance(fetched, FinOpsSyncResponse)
            assert fetched.id == created.id

            # 4. Stream sync (SSE) and stream record events (SSE)
            sse_req = _sample_sync_request(batch_id="batch-e2e-sse", delta_id="delta-e2e-sse")
            sse_events = sdk.stream_sync(sse_req, idempotency_key="idem-e2e-sse-1", correlation_id="corr-e2e-sse-1")
            assert isinstance(sse_events, list)
            assert len(sse_events) >= 1
            assert all(isinstance(evt, SSEProgressEvent) for evt in sse_events)

            record_events = sdk.stream_record_events(created.id)
            assert isinstance(record_events, list)
            assert len(record_events) >= 1
            assert all(isinstance(evt, SSEProgressEvent) for evt in record_events)

            # 5. Snapshot & reconnect catch-up
            snapshot = sdk.get_snapshot()
            assert isinstance(snapshot, FinOpsCompactedSnapshot)
            assert snapshot.tenant_id == tenant_id
            assert snapshot.total_deltas_applied >= 1

            catchup_req = ReconnectCatchupRequest(since_lamport=0, client_vector_clock={}, limit=100)
            catchup_resp = sdk.reconnect_catchup(catchup_req)
            assert isinstance(catchup_resp, ReconnectCatchupResponse)
            assert catchup_resp.tenant_id == tenant_id
            assert catchup_resp.current_lamport >= 1

            # 6. Transition record (verify client call reaches endpoint cleanly)
            transition_req = StateTransitionRequest(target_status=StateStatus.FAILED, reason="e2e_check")
            try:
                transitioned = sdk.transition_record(created.id, transition_req)
                assert isinstance(transitioned, FinOpsSyncResponse)
            except FinOpsAPIError as exc:
                assert exc.status_code == 409

        # 7. Unauthenticated client receives FinOpsAPIError (401)
        with PerTenantFinOpsClient(bearer_token=None, tenant_id=tenant_id, client=http_client) as unauth_sdk:
            with pytest.raises(FinOpsAPIError) as exc_info:
                unauth_sdk.list_records()
            assert exc_info.value.status_code == 401
