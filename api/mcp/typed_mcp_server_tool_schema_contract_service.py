from __future__ import annotations

import time
import uuid
import threading
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

from .auth import ForbiddenError, HMACBearerTokenCodec, LocalRBACPolicy, Permission, Principal
from .contracts import (
    CLOUDEVENT_SOURCE,
    CLOUDEVENT_TYPE,
    CONTRACT_ID,
    CONTRACT_VERSION,
    FEATURE_ID,
    PRIMARY_TABLE,
    SLA_PROXY_OVERHEAD_MS,
    is_semver_compatible,
)
from .typed_mcp_server_tool_schema_contract_adapter import MCPGatewayThinAdapter
from .typed_mcp_server_tool_schema_contract_schema import (
    GENESIS_HASH,
    ApprovalAction,
    ApprovalTransitionRequest,
    AuditEntry,
    AuditVerificationResult,
    CapabilityDeniedError,
    CloudEventEnvelope,
    DegradedReason,
    HealthCheckResponse,
    IdempotencyConflictError,
    InvalidStateTransitionError,
    InvocationStatus,
    OTelMetricsSnapshot,
    RecordNotFoundError,
    TenantIsolationError,
    ToolInvocationRecord,
    ToolInvocationRequest,
    ToolNotFoundError,
    ToolSchemaDefinition,
    ToolSensitivity,
    ValidationContractError,
    canonical_json,
    compute_audit_entry_hash,
    compute_payload_hash,
)


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


class StrictJSONSchemaValidator:
    """Zero-dependency strict JSON-Schema validator for MCP tool parameters."""

    def validate(self, instance: Any, schema: dict[str, Any], *, path: str = "$") -> None:
        """Validate instance against schema, raising ValidationContractError on any violation."""
        errors: list[str] = []
        self._validate_node(instance, schema, path, errors)
        if errors:
            raise ValidationContractError(
                f"Tool arguments failed strict JSON-Schema validation ({len(errors)} error(s))",
                details={"errors": errors},
            )

    def _validate_node(
        self,
        value: Any,
        schema: dict[str, Any],
        path: str,
        errors: list[str],
    ) -> None:
        expected_type = schema.get("type")
        if expected_type is not None and not self._matches_type(value, expected_type):
            errors.append(f"{path}: expected type {expected_type!r}, got {type(value).__name__!r}")
            return

        if "enum" in schema:
            allowed = schema["enum"]
            if not any(self._strict_equal(value, candidate) for candidate in allowed):
                errors.append(f"{path}: value {value!r} not in allowed enum {allowed!r}")

        if expected_type == "string" and isinstance(value, str):
            min_len = schema.get("minLength")
            max_len = schema.get("maxLength")
            if isinstance(min_len, int) and len(value) < min_len:
                errors.append(f"{path}: string length {len(value)} < minLength {min_len}")
            if isinstance(max_len, int) and len(value) > max_len:
                errors.append(f"{path}: string length {len(value)} > maxLength {max_len}")

        if expected_type in ("integer", "number") and isinstance(value, (int, float)) and not isinstance(value, bool):
            minimum = schema.get("minimum")
            maximum = schema.get("maximum")
            exc_min = schema.get("exclusiveMinimum")
            exc_max = schema.get("exclusiveMaximum")
            if isinstance(minimum, (int, float)) and value < minimum:
                errors.append(f"{path}: value {value} < minimum {minimum}")
            if isinstance(maximum, (int, float)) and value > maximum:
                errors.append(f"{path}: value {value} > maximum {maximum}")
            if isinstance(exc_min, (int, float)) and value <= exc_min:
                errors.append(f"{path}: value {value} <= exclusiveMinimum {exc_min}")
            if isinstance(exc_max, (int, float)) and value >= exc_max:
                errors.append(f"{path}: value {value} >= exclusiveMaximum {exc_max}")

        if expected_type == "array" and isinstance(value, list):
            min_items = schema.get("minItems")
            max_items = schema.get("maxItems")
            if isinstance(min_items, int) and len(value) < min_items:
                errors.append(f"{path}: array length {len(value)} < minItems {min_items}")
            if isinstance(max_items, int) and len(value) > max_items:
                errors.append(f"{path}: array length {len(value)} > maxItems {max_items}")
            item_schema = schema.get("items")
            if isinstance(item_schema, dict):
                for idx, item in enumerate(value):
                    self._validate_node(item, item_schema, f"{path}[{idx}]", errors)

        if expected_type == "object" and isinstance(value, dict):
            required_keys = schema.get("required", [])
            if isinstance(required_keys, list):
                for req_key in required_keys:
                    if req_key not in value:
                        errors.append(f"{path}: missing required property {req_key!r}")

            properties = schema.get("properties", {})
            additional_allowed = schema.get("additionalProperties", True)
            if isinstance(properties, dict):
                for key, prop_value in value.items():
                    if key in properties and isinstance(properties[key], dict):
                        self._validate_node(prop_value, properties[key], f"{path}.{key}", errors)
                    elif additional_allowed is False:
                        errors.append(f"{path}: additional property {key!r} is not allowed")

    @staticmethod
    def _matches_type(value: Any, expected_type: str) -> bool:
        if expected_type == "object":
            return isinstance(value, dict)
        if expected_type == "array":
            return isinstance(value, list)
        if expected_type == "string":
            return isinstance(value, str)
        if expected_type == "boolean":
            return isinstance(value, bool)
        if expected_type == "integer":
            return isinstance(value, int) and not isinstance(value, bool)
        if expected_type == "number":
            return isinstance(value, (int, float)) and not isinstance(value, bool)
        if expected_type == "null":
            return value is None
        return False

    @staticmethod
    def _strict_equal(left: Any, right: Any) -> bool:
        if isinstance(left, bool) != isinstance(right, bool):
            return False
        return bool(left == right)


def _default_tools() -> list[ToolSchemaDefinition]:
    return [
        ToolSchemaDefinition(
            name="notion.page.read",
            description="Read a typed Open Notion page by ID.",
            version="1.0.0",
            required_capability="mcp:notion:read",
            sensitivity=ToolSensitivity.READ_ONLY,
            requires_hitl=False,
            input_schema={
                "type": "object",
                "required": ["page_id"],
                "additionalProperties": False,
                "properties": {
                    "page_id": {"type": "string", "minLength": 1, "maxLength": 128},
                    "include_blocks": {"type": "boolean"},
                },
            },
        ),
        ToolSchemaDefinition(
            name="notion.database.query",
            description="Query an Open Notion database with bounded pagination.",
            version="1.0.0",
            required_capability="mcp:notion:read",
            sensitivity=ToolSensitivity.READ_ONLY,
            requires_hitl=False,
            input_schema={
                "type": "object",
                "required": ["database_id"],
                "additionalProperties": False,
                "properties": {
                    "database_id": {"type": "string", "minLength": 1, "maxLength": 128},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 100},
                    "sort_order": {"type": "string", "enum": ["asc", "desc"]},
                },
            },
        ),
        ToolSchemaDefinition(
            name="notion.page.update",
            description="Update a page title or archive state (requires HITL approval).",
            version="1.0.0",
            required_capability="mcp:notion:write",
            sensitivity=ToolSensitivity.MUTATING,
            requires_hitl=True,
            input_schema={
                "type": "object",
                "required": ["page_id", "title"],
                "additionalProperties": False,
                "properties": {
                    "page_id": {"type": "string", "minLength": 1, "maxLength": 128},
                    "title": {"type": "string", "minLength": 1, "maxLength": 200},
                    "archived": {"type": "boolean"},
                },
            },
        ),
        ToolSchemaDefinition(
            name="notion.page.delete",
            description="Delete an Open Notion page (sensitive; requires HITL approval).",
            version="1.0.0",
            required_capability="mcp:notion:delete",
            sensitivity=ToolSensitivity.SENSITIVE,
            requires_hitl=True,
            input_schema={
                "type": "object",
                "required": ["page_id"],
                "additionalProperties": False,
                "properties": {
                    "page_id": {"type": "string", "minLength": 1, "maxLength": 128},
                    "permanent": {"type": "boolean"},
                },
            },
        ),
    ]


class TypedMCPToolRegistry:
    """In-memory registry of typed MCP tools and their strict JSON-Schema contracts."""

    def __init__(self, *, load_defaults: bool = True) -> None:
        self._tools: dict[str, ToolSchemaDefinition] = {}
        if load_defaults:
            for tool in _default_tools():
                self._tools[tool.name] = tool

    def register(self, tool: ToolSchemaDefinition) -> None:
        """Register or replace a typed MCP tool schema."""
        self._tools[tool.name] = tool

    def get(self, tool_name: str) -> ToolSchemaDefinition:
        """Fetch a tool definition or raise ToolNotFoundError."""
        tool = self._tools.get(tool_name)
        if tool is None:
            raise ToolNotFoundError(f"MCP tool {tool_name!r} is not registered")
        return tool

    def list_tools(self) -> list[ToolSchemaDefinition]:
        """Return all registered MCP tools sorted by name."""
        return [self._tools[name] for name in sorted(self._tools)]


class TypedMCPServerToolSchemaContractService:
    """Core service for R07-F12: schema validation, R22 capability check, HITL, audit, and metrics."""

    def __init__(
        self,
        *,
        adapter: MCPGatewayThinAdapter | None = None,
        registry: TypedMCPToolRegistry | None = None,
        validator: StrictJSONSchemaValidator | None = None,
        token_codec: HMACBearerTokenCodec | None = None,
        rbac_policy: LocalRBACPolicy | None = None,
    ) -> None:
        self.adapter = adapter or MCPGatewayThinAdapter()
        self.registry = registry or TypedMCPToolRegistry()
        self.validator = validator or StrictJSONSchemaValidator()
        self.token_codec = token_codec or HMACBearerTokenCodec()
        self.rbac_policy = rbac_policy or LocalRBACPolicy()

        self._metrics_lock = threading.RLock()
        self._total_invocations = 0
        self._executed_count = 0
        self._pending_approval_count = 0
        self._rejected_count = 0
        self._degraded_count = 0
        self._denied_count = 0
        self._validation_error_count = 0
        self._overhead_samples_ms: list[float] = []
        self._events: list[CloudEventEnvelope] = []

    def invoke_tool(
        self,
        principal: Principal,
        request: ToolInvocationRequest,
    ) -> tuple[ToolInvocationRecord, bool]:
        """Validate, authorize (RBAC + R22), deduplicate, and execute or stage an MCP tool call."""
        t0 = time.perf_counter()

        if not is_semver_compatible(request.contract_version, CONTRACT_VERSION):
            with self._metrics_lock:
                self._validation_error_count += 1
            raise ValidationContractError(
                f"Incompatible contract_version {request.contract_version!r}; supported {CONTRACT_VERSION!r}",
                details={"requested": request.contract_version, "supported": CONTRACT_VERSION},
            )

        self.rbac_policy.authorize(principal, Permission.MCP_TOOL_INVOKE)
        tool = self.registry.get(request.tool_name)

        try:
            self.token_codec.verify_r22_capability_token(
                request.r22_capability_token,
                expected_tenant_id=principal.tenant_id,
                expected_tool=tool.name,
                required_capability=tool.required_capability,
            )
        except ForbiddenError as exc:
            with self._metrics_lock:
                self._denied_count += 1
            raise CapabilityDeniedError(str(exc), details={"tool_name": tool.name}) from exc

        try:
            self.validator.validate(request.arguments, tool.input_schema)
        except ValidationContractError:
            with self._metrics_lock:
                self._validation_error_count += 1
            raise

        request_hash = compute_payload_hash(
            {
                "tool_name": request.tool_name,
                "arguments": request.arguments,
                "dry_run": request.dry_run,
            }
        )

        if request.idempotency_key is not None:
            existing = self.adapter.store.get_by_idempotency_key(
                principal.tenant_id,
                request.idempotency_key,
            )
            if existing is not None:
                if existing.request_hash == request_hash:
                    return existing, True
                raise IdempotencyConflictError(
                    f"Idempotency key {request.idempotency_key!r} already used with a different payload",
                    details={"idempotency_key": request.idempotency_key},
                )

        proxy_overhead_ms = round((time.perf_counter() - t0) * 1000.0, 4)
        sla_met = proxy_overhead_ms < SLA_PROXY_OVERHEAD_MS

        now_iso = _utc_now_iso()
        record_id = f"mcp-{uuid.uuid4().hex[:16]}"
        result: dict[str, Any] | None = None
        degraded = False
        degraded_reason = DegradedReason.NONE

        if tool.requires_hitl and not request.dry_run:
            status = InvocationStatus.PENDING_APPROVAL
            event_type = "INVOCATION_PENDING_APPROVAL"
        elif request.dry_run:
            status = InvocationStatus.EXECUTED
            result = {
                "dry_run": True,
                "validated": True,
                "tool_name": tool.name,
                "tenant_id": principal.tenant_id,
            }
            event_type = "INVOCATION_DRY_RUN_EXECUTED"
        else:
            result, degraded, degraded_reason = self.adapter.execute_with_fallback(
                tenant_id=principal.tenant_id,
                tool_name=tool.name,
                arguments=request.arguments,
                invocation_id=record_id,
            )
            status = InvocationStatus.DEGRADED_FALLBACK if degraded else InvocationStatus.EXECUTED
            event_type = "INVOCATION_DEGRADED_FALLBACK" if degraded else "INVOCATION_EXECUTED"

        audit_entry = self._build_audit_entry(
            seq=1,
            prev_hash=GENESIS_HASH,
            timestamp=now_iso,
            event_type=event_type,
            actor=principal.subject,
            tenant_id=principal.tenant_id,
            invocation_id=record_id,
            status=status,
            details={
                "tool_name": tool.name,
                "requires_hitl": tool.requires_hitl,
                "degraded": degraded,
                "proxy_overhead_ms": proxy_overhead_ms,
            },
        )

        record = ToolInvocationRecord(
            record_id=record_id,
            tenant_id=principal.tenant_id,
            tool_name=tool.name,
            arguments=request.arguments,
            status=status,
            requires_hitl=tool.requires_hitl,
            created_by=principal.subject,
            idempotency_key=request.idempotency_key,
            request_hash=request_hash,
            result=result,
            degraded=degraded,
            degraded_reason=degraded_reason,
            proxy_overhead_ms=proxy_overhead_ms,
            sla_met=sla_met,
            created_at=now_iso,
            updated_at=now_iso,
            audit_chain=[audit_entry],
        )

        self.adapter.store.save_record(record)
        self._record_invocation_metrics(status=status, overhead_ms=proxy_overhead_ms)
        self._emit_cloudevent(record, event_type=event_type)
        return record, False

    def transition_approval(
        self,
        principal: Principal,
        record_id: str,
        request: ApprovalTransitionRequest,
    ) -> ToolInvocationRecord:
        """Execute an HITL approval state machine transition on a pending invocation."""
        self.rbac_policy.authorize(principal, Permission.MCP_TOOL_APPROVE)
        record = self.adapter.store.get_record(record_id)
        if record is None:
            raise RecordNotFoundError(f"Invocation record {record_id!r} not found")
        if record.tenant_id != principal.tenant_id:
            raise TenantIsolationError("Cross-tenant access denied")

        if record.status != InvocationStatus.PENDING_APPROVAL:
            raise InvalidStateTransitionError(
                f"Cannot apply {request.action.value} when invocation is in status {record.status.value}",
                details={"current_status": record.status.value, "requested_action": request.action.value},
            )

        now_iso = _utc_now_iso()
        chain = list(record.audit_chain)
        prev_hash = chain[-1].entry_hash if chain else GENESIS_HASH
        next_seq = len(chain) + 1

        if request.action == ApprovalAction.REJECT:
            new_status = InvocationStatus.REJECTED
            entry = self._build_audit_entry(
                seq=next_seq,
                prev_hash=prev_hash,
                timestamp=now_iso,
                event_type="APPROVAL_REJECTED",
                actor=principal.subject,
                tenant_id=record.tenant_id,
                invocation_id=record.record_id,
                status=new_status,
                details={"reason": request.reason},
            )
            chain.append(entry)
            updated = record.model_copy(
                update={
                    "status": new_status,
                    "rejection_reason": request.reason,
                    "updated_at": now_iso,
                    "audit_chain": chain,
                }
            )
            self.adapter.store.save_record(updated)
            with self._metrics_lock:
                self._rejected_count += 1
            self._emit_cloudevent(updated, event_type="APPROVAL_REJECTED")
            return updated

        approve_entry = self._build_audit_entry(
            seq=next_seq,
            prev_hash=prev_hash,
            timestamp=now_iso,
            event_type="APPROVAL_GRANTED",
            actor=principal.subject,
            tenant_id=record.tenant_id,
            invocation_id=record.record_id,
            status=InvocationStatus.APPROVED,
            details={"reason": request.reason},
        )
        chain.append(approve_entry)

        final_status = InvocationStatus.APPROVED
        result = record.result
        degraded = record.degraded
        degraded_reason = record.degraded_reason
        final_event = "APPROVAL_GRANTED"

        if request.execute_on_approve:
            result, degraded, degraded_reason = self.adapter.execute_with_fallback(
                tenant_id=record.tenant_id,
                tool_name=record.tool_name,
                arguments=record.arguments,
                invocation_id=record.record_id,
            )
            final_status = InvocationStatus.DEGRADED_FALLBACK if degraded else InvocationStatus.EXECUTED
            final_event = "INVOCATION_DEGRADED_FALLBACK" if degraded else "INVOCATION_EXECUTED"
            exec_entry = self._build_audit_entry(
                seq=len(chain) + 1,
                prev_hash=approve_entry.entry_hash,
                timestamp=_utc_now_iso(),
                event_type=final_event,
                actor=principal.subject,
                tenant_id=record.tenant_id,
                invocation_id=record.record_id,
                status=final_status,
                details={"degraded": degraded},
            )
            chain.append(exec_entry)

        updated = record.model_copy(
            update={
                "status": final_status,
                "approved_by": principal.subject,
                "result": result,
                "degraded": degraded,
                "degraded_reason": degraded_reason,
                "updated_at": _utc_now_iso(),
                "audit_chain": chain,
            }
        )
        self.adapter.store.save_record(updated)
        with self._metrics_lock:
            if final_status == InvocationStatus.EXECUTED:
                self._executed_count += 1
            elif final_status == InvocationStatus.DEGRADED_FALLBACK:
                self._degraded_count += 1
        self._emit_cloudevent(updated, event_type=final_event)
        return updated

    def get_record(self, principal: Principal, record_id: str) -> ToolInvocationRecord:
        """Retrieve a single invocation record with strict tenant isolation."""
        self.rbac_policy.authorize(principal, Permission.MCP_TOOL_READ)
        record = self.adapter.store.get_record(record_id)
        if record is None:
            raise RecordNotFoundError(f"Invocation record {record_id!r} not found")
        if record.tenant_id != principal.tenant_id:
            raise TenantIsolationError("Cross-tenant access denied")
        return record

    def list_records(
        self,
        principal: Principal,
        *,
        limit: int = 50,
        status: InvocationStatus | None = None,
    ) -> list[ToolInvocationRecord]:
        """List invocation records belonging strictly to the caller's tenant."""
        self.rbac_policy.authorize(principal, Permission.MCP_TOOL_READ)
        return self.adapter.store.list_records(principal.tenant_id, limit=limit, status=status)

    def verify_audit_chain(self, principal: Principal, record_id: str) -> AuditVerificationResult:
        """Recompute and verify the SHA-256 hash chain for an invocation record."""
        self.rbac_policy.authorize(principal, Permission.MCP_AUDIT_VERIFY)
        record = self.adapter.store.get_record(record_id)
        if record is None:
            raise RecordNotFoundError(f"Invocation record {record_id!r} not found")
        if record.tenant_id != principal.tenant_id:
            raise TenantIsolationError("Cross-tenant access denied")

        expected_prev = GENESIS_HASH
        head_hash = GENESIS_HASH

        for idx, entry in enumerate(record.audit_chain, start=1):
            if entry.seq != idx:
                return AuditVerificationResult(
                    record_id=record.record_id,
                    tenant_id=record.tenant_id,
                    valid=False,
                    entries_checked=idx,
                    broken_at_seq=entry.seq,
                    reason=f"Expected seq {idx}, found {entry.seq}",
                    head_hash=head_hash,
                )
            if entry.prev_hash != expected_prev:
                return AuditVerificationResult(
                    record_id=record.record_id,
                    tenant_id=record.tenant_id,
                    valid=False,
                    entries_checked=idx,
                    broken_at_seq=entry.seq,
                    reason="Previous hash link mismatch",
                    head_hash=head_hash,
                )
            recomputed = compute_audit_entry_hash(
                entry.prev_hash,
                self._audit_hash_payload(
                    seq=entry.seq,
                    timestamp=entry.timestamp,
                    event_type=entry.event_type,
                    actor=entry.actor,
                    tenant_id=entry.tenant_id,
                    invocation_id=entry.invocation_id,
                    status=entry.status,
                    details=entry.details,
                ),
            )
            if recomputed != entry.entry_hash:
                return AuditVerificationResult(
                    record_id=record.record_id,
                    tenant_id=record.tenant_id,
                    valid=False,
                    entries_checked=idx,
                    broken_at_seq=entry.seq,
                    reason="SHA-256 entry hash mismatch (tampering detected)",
                    head_hash=head_hash,
                )
            expected_prev = entry.entry_hash
            head_hash = entry.entry_hash

        return AuditVerificationResult(
            record_id=record.record_id,
            tenant_id=record.tenant_id,
            valid=True,
            entries_checked=len(record.audit_chain),
            broken_at_seq=None,
            reason=None,
            head_hash=head_hash,
        )

    def get_metrics(self) -> OTelMetricsSnapshot:
        """Return an OpenTelemetry-compatible snapshot of proxy overhead and invocation counts."""
        with self._metrics_lock:
            samples = list(self._overhead_samples_ms)
            avg_ms = round(sum(samples) / len(samples), 4) if samples else 0.0
            max_ms = round(max(samples), 4) if samples else 0.0
            sla_ok = sum(1 for sample in samples if sample < SLA_PROXY_OVERHEAD_MS)
            compliance = round(sla_ok / len(samples), 4) if samples else 1.0
            return OTelMetricsSnapshot(
                feature_id=FEATURE_ID,
                contract_id=CONTRACT_ID,
                total_invocations=self._total_invocations,
                executed_count=self._executed_count,
                pending_approval_count=self._pending_approval_count,
                rejected_count=self._rejected_count,
                degraded_count=self._degraded_count,
                denied_count=self._denied_count,
                validation_error_count=self._validation_error_count,
                avg_proxy_overhead_ms=avg_ms,
                max_proxy_overhead_ms=max_ms,
                sla_target_ms=SLA_PROXY_OVERHEAD_MS,
                sla_compliance_rate=compliance,
            )

    def get_health(self) -> HealthCheckResponse:
        """Return healthz payload including downstream status, degraded mode, and OTel metrics."""
        downstream_ok = self.adapter.is_downstream_healthy()
        degraded_mode = not downstream_ok
        return HealthCheckResponse(
            status="degraded" if degraded_mode else "ok",
            feature_id=FEATURE_ID,
            contract_id=CONTRACT_ID,
            contract_version=CONTRACT_VERSION,
            downstream_healthy=downstream_ok,
            degraded_mode=degraded_mode,
            sqlite_table=PRIMARY_TABLE,
            registered_tools=[tool.name for tool in self.registry.list_tools()],
            metrics=self.get_metrics(),
        )

    def stream_sse_events(
        self,
        principal: Principal,
        *,
        record_id: str | None = None,
    ) -> Iterator[str]:
        """Yield Server-Sent Events carrying CloudEvents 1.0 envelopes scoped to caller's tenant."""
        self.rbac_policy.authorize(principal, Permission.MCP_TOOL_READ)
        with self._metrics_lock:
            snapshot = list(self._events)
        for event in snapshot:
            if event.data.get("tenant_id") != principal.tenant_id:
                continue
            if record_id is not None and event.subject != record_id:
                continue
            payload = canonical_json(event.model_dump(mode="json"))
            yield f"id: {event.id}\nevent: {event.type}\ndata: {payload}\n\n"

    def _record_invocation_metrics(self, *, status: InvocationStatus, overhead_ms: float) -> None:
        with self._metrics_lock:
            self._total_invocations += 1
            self._overhead_samples_ms.append(overhead_ms)
            if status == InvocationStatus.EXECUTED:
                self._executed_count += 1
            elif status == InvocationStatus.PENDING_APPROVAL:
                self._pending_approval_count += 1
            elif status == InvocationStatus.DEGRADED_FALLBACK:
                self._degraded_count += 1

    def _emit_cloudevent(self, record: ToolInvocationRecord, *, event_type: str) -> CloudEventEnvelope:
        envelope = CloudEventEnvelope(
            specversion="1.0",
            id=f"evt-{uuid.uuid4().hex[:16]}",
            source=CLOUDEVENT_SOURCE,
            type=CLOUDEVENT_TYPE,
            time=_utc_now_iso(),
            subject=record.record_id,
            data={
                "event_type": event_type,
                "record_id": record.record_id,
                "tenant_id": record.tenant_id,
                "tool_name": record.tool_name,
                "status": record.status.value,
                "degraded": record.degraded,
                "proxy_overhead_ms": record.proxy_overhead_ms,
                "sla_met": record.sla_met,
            },
        )
        with self._metrics_lock:
            self._events.append(envelope)
        return envelope

    @staticmethod
    def _audit_hash_payload(
        *,
        seq: int,
        timestamp: str,
        event_type: str,
        actor: str,
        tenant_id: str,
        invocation_id: str,
        status: InvocationStatus,
        details: dict[str, Any],
    ) -> dict[str, Any]:
        return {
            "seq": seq,
            "timestamp": timestamp,
            "event_type": event_type,
            "actor": actor,
            "tenant_id": tenant_id,
            "invocation_id": invocation_id,
            "status": status.value,
            "details": details,
        }

    def _build_audit_entry(
        self,
        *,
        seq: int,
        prev_hash: str,
        timestamp: str,
        event_type: str,
        actor: str,
        tenant_id: str,
        invocation_id: str,
        status: InvocationStatus,
        details: dict[str, Any],
    ) -> AuditEntry:
        payload = self._audit_hash_payload(
            seq=seq,
            timestamp=timestamp,
            event_type=event_type,
            actor=actor,
            tenant_id=tenant_id,
            invocation_id=invocation_id,
            status=status,
            details=details,
        )
        entry_hash = compute_audit_entry_hash(prev_hash, payload)
        return AuditEntry(
            seq=seq,
            timestamp=timestamp,
            event_type=event_type,
            actor=actor,
            tenant_id=tenant_id,
            invocation_id=invocation_id,
            status=status,
            details=details,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )
