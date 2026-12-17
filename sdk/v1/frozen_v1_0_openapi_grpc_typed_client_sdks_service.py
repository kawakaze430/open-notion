"""Core domain service for R07-F16 Frozen v1.0 OpenAPI/gRPC & Typed Client SDKs."""

from __future__ import annotations

import json
import time
import uuid
import secrets
import threading
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

from .auth import LocalRBACPolicy, Permission, Principal
from .contracts import (
    CLOUDEVENT_SOURCE,
    CLOUDEVENT_TYPE,
    CONTRACT_NAMESPACE,
    CONTRACT_VERSION,
    FEATURE_ID,
    FROZEN_API_VERSION,
    GATEWAY_AUTH_SLA_MS,
)
from .frozen_v1_0_openapi_grpc_typed_client_sdks_adapter import (
    GENESIS_HASH,
    GatewayRegistryAdapter,
    compute_audit_entry_hash,
)
from .frozen_v1_0_openapi_grpc_typed_client_sdks_schema import (
    APIKeyGrantRecord,
    APIKeyGrantResponse,
    AuditVerificationResult,
    CloudEventEnvelope,
    FrozenSchemaDescriptor,
    FrozenSchemaMutationError,
    GatewayValidationRequest,
    GatewayValidationResult,
    GrantRevokedError,
    GrantStatus,
    HealthCheckResponse,
    IdempotencyConflictError,
    MintAPIKeyGrantRequest,
    NotFoundDomainError,
    OperationAction,
    ProtocolKind,
    RevokeAPIKeyGrantRequest,
    RotateAPIKeyGrantRequest,
    SDKArtifactFile,
    SDKLanguage,
    SDKLockfileManifest,
    canonical_sha256,
    sha256_hex,
    utc_now_iso,
)


class OTelMetricsCollector:
    """Thread-safe OpenTelemetry-compatible metrics aggregator for R07-F16."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._requests_total: dict[str, int] = {}
        self._errors_total: dict[str, int] = {}
        self._degraded_fallbacks_total = 0
        self._idempotency_replays_total = 0
        self._idempotency_conflicts_total = 0
        self._audit_verifications_total = 0
        self._grants_minted_total = 0
        self._grants_rotated_total = 0
        self._grants_revoked_total = 0
        self._gateway_sla_breaches_total = 0
        self._auth_latencies_ms: list[float] = []

    def record_request(self, operation: str, error: bool = False) -> None:
        """Increment request (and optional error) counter for operation."""
        with self._lock:
            self._requests_total[operation] = self._requests_total.get(operation, 0) + 1
            if error:
                self._errors_total[operation] = self._errors_total.get(operation, 0) + 1

    def record_auth_validation(self, latency_ms: float, within_sla: bool) -> None:
        """Record gateway auth + schema validation latency and SLA status."""
        with self._lock:
            self._auth_latencies_ms.append(latency_ms)
            if not within_sla:
                self._gateway_sla_breaches_total += 1

    def record_degraded_fallback(self) -> None:
        """Record a fallback event to SQLite/local schema cache."""
        with self._lock:
            self._degraded_fallbacks_total += 1

    def record_idempotency_replay(self) -> None:
        """Record an exact idempotency replay."""
        with self._lock:
            self._idempotency_replays_total += 1

    def record_idempotency_conflict(self) -> None:
        """Record a 409 idempotency payload conflict."""
        with self._lock:
            self._idempotency_conflicts_total += 1

    def record_audit_verification(self) -> None:
        """Record an audit chain verification check."""
        with self._lock:
            self._audit_verifications_total += 1

    def record_grant_lifecycle(self, action: OperationAction) -> None:
        """Increment lifecycle counter for mint, rotate, or revoke."""
        with self._lock:
            if action == OperationAction.MINT:
                self._grants_minted_total += 1
            elif action == OperationAction.ROTATE:
                self._grants_rotated_total += 1
            elif action == OperationAction.REVOKE:
                self._grants_revoked_total += 1

    def snapshot(self) -> dict[str, Any]:
        """Return an OTel-compatible metrics snapshot dictionary."""
        with self._lock:
            latencies = sorted(self._auth_latencies_ms)
            count = len(latencies)
            p95 = latencies[min(count - 1, int(count * 0.95))] if count else 0.0
            avg = round(sum(latencies) / count, 4) if count else 0.0
            return {
                "resource": {
                    "service.name": "open-notion-sdk-v1",
                    "feature.id": FEATURE_ID,
                    "contract.namespace": CONTRACT_NAMESPACE,
                    "contract.version": CONTRACT_VERSION,
                },
                "counters": {
                    "requests_total": dict(self._requests_total),
                    "errors_total": dict(self._errors_total),
                    "degraded_fallbacks_total": self._degraded_fallbacks_total,
                    "idempotency_replays_total": self._idempotency_replays_total,
                    "idempotency_conflicts_total": self._idempotency_conflicts_total,
                    "audit_verifications_total": self._audit_verifications_total,
                    "grants_minted_total": self._grants_minted_total,
                    "grants_rotated_total": self._grants_rotated_total,
                    "grants_revoked_total": self._grants_revoked_total,
                    "gateway_sla_breaches_total": self._gateway_sla_breaches_total,
                },
                "histograms": {
                    "gateway_auth_latency_ms": {
                        "count": count,
                        "min": round(latencies[0], 4) if count else 0.0,
                        "max": round(latencies[-1], 4) if count else 0.0,
                        "avg": avg,
                        "p95": round(p95, 4),
                        "sla_budget_ms": GATEWAY_AUTH_SLA_MS,
                    }
                },
            }


class TypedSDKManifestGenerator:
    """Deterministic schema-first typed client SDK artifact generator."""

    def generate(
        self,
        *,
        tenant_id: str,
        openapi: FrozenSchemaDescriptor,
        grpc: FrozenSchemaDescriptor,
        languages: list[SDKLanguage],
        degraded_mode: bool = False,
    ) -> SDKLockfileManifest:
        """Generate typed SDK descriptor manifests and SHA-256 lockfile digests."""
        artifacts: list[SDKArtifactFile] = []
        ordered_languages = list(dict.fromkeys(languages))
        operations = sorted(openapi.document.get("paths", {}).keys())
        rpc_names = [str(m.get("name", "")) for m in grpc.document.get("methods", [])]

        for lang in ordered_languages:
            path, content = self._render_language_descriptor(
                language=lang,
                openapi_digest=openapi.sha256_digest,
                grpc_digest=grpc.sha256_digest,
                operations=operations,
                rpc_names=rpc_names,
            )
            encoded = content.encode("utf-8")
            artifacts.append(
                SDKArtifactFile(
                    path=path,
                    language=lang,
                    sha256_digest=sha256_hex(encoded),
                    size_bytes=len(encoded),
                    content=content,
                )
            )

        lockfile_payload = {
            "api_version": FROZEN_API_VERSION,
            "openapi_digest": openapi.sha256_digest,
            "grpc_digest": grpc.sha256_digest,
            "artifacts": [{"path": a.path, "language": a.language.value, "sha256": a.sha256_digest} for a in artifacts],
        }
        lockfile_sha256 = canonical_sha256(lockfile_payload)
        manifest_id = f"sdkm_{lockfile_sha256[:16]}"
        return SDKLockfileManifest(
            manifest_id=manifest_id,
            tenant_id=tenant_id,
            api_version=FROZEN_API_VERSION,
            openapi_digest=openapi.sha256_digest,
            grpc_digest=grpc.sha256_digest,
            languages=ordered_languages,
            artifacts=artifacts,
            lockfile_sha256=lockfile_sha256,
            generated_at=utc_now_iso(),
            degraded_mode=degraded_mode,
        )

    def _render_language_descriptor(
        self,
        *,
        language: SDKLanguage,
        openapi_digest: str,
        grpc_digest: str,
        operations: list[str],
        rpc_names: list[str],
    ) -> tuple[str, str]:
        ops_csv = ", ".join(operations)
        rpcs_csv = ", ".join(rpc_names)
        if language == SDKLanguage.PYTHON:
            content = (
                f'"""Frozen Open Notion v{FROZEN_API_VERSION} Typed Python Client."""\n'
                f'OPENAPI_DIGEST = "{openapi_digest}"\n'
                f'GRPC_DIGEST = "{grpc_digest}"\n'
                f"PATHS = {operations!r}\n"
                f"GRPC_RPCS = {rpc_names!r}\n"
            )
            return "sdk/python/open_notion_v1_client.py", content
        if language == SDKLanguage.TYPESCRIPT:
            content = (
                f"// Frozen Open Notion v{FROZEN_API_VERSION} Typed TypeScript Client\n"
                f'export const OPENAPI_DIGEST = "{openapi_digest}" as const;\n'
                f'export const GRPC_DIGEST = "{grpc_digest}" as const;\n'
                f"export const PATHS = {json.dumps(operations)} as const;\n"
                f"export const GRPC_RPCS = {json.dumps(rpc_names)} as const;\n"
            )
            return "sdk/typescript/openNotionV1Client.ts", content
        content = (
            f"// Frozen Open Notion v{FROZEN_API_VERSION} Typed Go Client\n"
            "package opennotionv1\n\n"
            f'const OpenAPIDigest = "{openapi_digest}"\n'
            f'const GRPCDigest = "{grpc_digest}"\n'
            f"// Paths: {ops_csv}\n"
            f"// RPCs: {rpcs_csv}\n"
        )
        return "sdk/go/open_notion_v1_client.go", content


class FrozenSDKService:
    """Service orchestrating frozen v1.0 schemas, SDK manifests, API key grants, and audit chain."""

    def __init__(
        self,
        *,
        adapter: GatewayRegistryAdapter | None = None,
        rbac: LocalRBACPolicy | None = None,
        metrics: OTelMetricsCollector | None = None,
        manifest_generator: TypedSDKManifestGenerator | None = None,
        sla_budget_ms: float = GATEWAY_AUTH_SLA_MS,
    ) -> None:
        self._adapter = adapter or GatewayRegistryAdapter()
        self._rbac = rbac or LocalRBACPolicy()
        self._metrics = metrics or OTelMetricsCollector()
        self._generator = manifest_generator or TypedSDKManifestGenerator()
        self._sla_budget_ms = sla_budget_ms

    @property
    def adapter(self) -> GatewayRegistryAdapter:
        """Expose configured GatewayRegistryAdapter."""
        return self._adapter

    @property
    def metrics(self) -> OTelMetricsCollector:
        """Expose OTel metrics collector."""
        return self._metrics

    def _sync_degraded_metrics(self, before_count: int) -> None:
        after_count = self._adapter.degraded_fallbacks_count
        for _ in range(max(0, after_count - before_count)):
            self._metrics.record_degraded_fallback()

    def _build_cloudevent(
        self,
        *,
        tenant_id: str,
        record_id: str,
        action: OperationAction,
        data: dict[str, Any],
        event_id: str | None = None,
        timestamp: str | None = None,
    ) -> CloudEventEnvelope:
        return CloudEventEnvelope(
            id=event_id or f"evt_{uuid.uuid4().hex}",
            source=CLOUDEVENT_SOURCE,
            type=CLOUDEVENT_TYPE,
            subject=f"grants/{record_id}/{action.value}",
            time=timestamp or utc_now_iso(),
            tenantid=tenant_id,
            data=data,
        )

    def get_frozen_schemas(self, principal: Principal) -> dict[str, FrozenSchemaDescriptor]:
        """Return the immutable frozen v1.0 OpenAPI 3.1 and gRPC proto3 descriptors."""
        self._rbac.require_permission(principal, Permission.SCHEMAS_READ)
        self._metrics.record_request("get_frozen_schemas")
        before = self._adapter.degraded_fallbacks_count
        openapi = self._adapter.get_frozen_openapi_spec()
        grpc = self._adapter.get_frozen_grpc_descriptor()
        self._sync_degraded_metrics(before)
        return {
            ProtocolKind.OPENAPI_3_1.value: openapi,
            ProtocolKind.GRPC_PROTO3.value: grpc,
        }

    def verify_frozen_schema_immutability(
        self,
        principal: Principal,
        *,
        protocol: ProtocolKind,
        expected_digest: str,
    ) -> dict[str, Any]:
        """Verify expected_digest against frozen v1.0 schema; raise HTTP 409 on mismatch."""
        self._rbac.require_permission(principal, Permission.SCHEMAS_READ)
        self._metrics.record_request("verify_frozen_schema")
        before = self._adapter.degraded_fallbacks_count
        descriptor = (
            self._adapter.get_frozen_openapi_spec()
            if protocol == ProtocolKind.OPENAPI_3_1
            else self._adapter.get_frozen_grpc_descriptor()
        )
        self._sync_degraded_metrics(before)
        if descriptor.sha256_digest != expected_digest:
            self._metrics.record_request("verify_frozen_schema", error=True)
            raise FrozenSchemaMutationError(
                f"Frozen v1.0 {protocol.value} digest mismatch: expected immutable {descriptor.sha256_digest}",
                details={
                    "protocol": protocol.value,
                    "expected_digest": descriptor.sha256_digest,
                    "provided_digest": expected_digest,
                },
            )
        return {
            "protocol": protocol.value,
            "api_version": FROZEN_API_VERSION,
            "frozen": True,
            "sha256_digest": descriptor.sha256_digest,
            "valid": True,
        }

    def generate_sdk_manifest(
        self,
        principal: Principal,
        *,
        languages: list[SDKLanguage] | None = None,
    ) -> SDKLockfileManifest:
        """Generate deterministic typed client SDK artifacts and SHA-256 lockfile."""
        self._rbac.require_permission(principal, Permission.SDK_GENERATE)
        self._metrics.record_request("generate_sdk_manifest")
        before = self._adapter.degraded_fallbacks_count
        openapi = self._adapter.get_frozen_openapi_spec()
        grpc = self._adapter.get_frozen_grpc_descriptor()
        self._sync_degraded_metrics(before)
        chosen = languages or [SDKLanguage.PYTHON, SDKLanguage.TYPESCRIPT, SDKLanguage.GO]
        return self._generator.generate(
            tenant_id=principal.tenant_id,
            openapi=openapi,
            grpc=grpc,
            languages=chosen,
            degraded_mode=self._adapter.degraded_mode,
        )

    def mint_grant(
        self,
        principal: Principal,
        request: MintAPIKeyGrantRequest,
        *,
        idempotency_key: str | None = None,
    ) -> APIKeyGrantResponse:
        """Mint a scoped API key grant with frozen v1.0 SDK lockfile and audit entry."""
        self._rbac.require_permission(principal, Permission.GRANTS_WRITE)
        self._metrics.record_request("mint_grant")
        before = self._adapter.degraded_fallbacks_count

        request_hash = canonical_sha256(
            {"op": "mint", "tenant_id": principal.tenant_id, "payload": request.model_dump(mode="json")}
        )
        if idempotency_key:
            cached = self._adapter.get_idempotency(principal.tenant_id, idempotency_key)
            if cached is not None:
                cached_hash, cached_payload = cached
                if cached_hash != request_hash:
                    self._metrics.record_idempotency_conflict()
                    self._metrics.record_request("mint_grant", error=True)
                    raise IdempotencyConflictError(
                        f"Idempotency-Key {idempotency_key!r} already used with a different payload"
                    )
                self._metrics.record_idempotency_replay()
                replayed = APIKeyGrantResponse.model_validate(cached_payload)
                replayed.idempotent_replay = True
                self._sync_degraded_metrics(before)
                return replayed

        openapi = self._adapter.get_frozen_openapi_spec()
        grpc = self._adapter.get_frozen_grpc_descriptor()
        manifest = self._generator.generate(
            tenant_id=principal.tenant_id,
            openapi=openapi,
            grpc=grpc,
            languages=request.sdk_languages,
            degraded_mode=self._adapter.degraded_mode,
        )

        now_dt = datetime.now(tz=UTC)
        now_iso = now_dt.isoformat().replace("+00:00", "Z")
        expires_iso = (now_dt + timedelta(days=request.ttl_days)).isoformat().replace("+00:00", "Z")
        record_id = f"grant_{uuid.uuid4().hex[:16]}"
        plaintext_key = f"onv1_{secrets.token_urlsafe(32)}"
        key_prefix = plaintext_key[:12]
        key_hash = sha256_hex(plaintext_key)

        grant = APIKeyGrantRecord(
            record_id=record_id,
            tenant_id=principal.tenant_id,
            name=request.name,
            key_prefix=key_prefix,
            key_hash=key_hash,
            scopes=list(request.scopes),
            status=GrantStatus.ACTIVE,
            version=1,
            api_version=FROZEN_API_VERSION,
            openapi_digest=openapi.sha256_digest,
            grpc_digest=grpc.sha256_digest,
            sdk_manifest=manifest,
            created_by=principal.subject,
            created_at=now_iso,
            updated_at=now_iso,
            expires_at=expires_iso,
            metadata=dict(request.metadata),
        )
        self._adapter.save_grant(grant)

        event_id = f"evt_{uuid.uuid4().hex}"
        payload_digest = canonical_sha256(
            {
                "record_id": grant.record_id,
                "key_prefix": grant.key_prefix,
                "scopes": grant.scopes,
                "lockfile_sha256": manifest.lockfile_sha256,
            }
        )
        self._adapter.append_audit(
            tenant_id=principal.tenant_id,
            record_id=grant.record_id,
            action=OperationAction.MINT.value,
            actor=principal.subject,
            payload_sha256=payload_digest,
            event_id=event_id,
            timestamp=now_iso,
        )
        event = self._build_cloudevent(
            tenant_id=principal.tenant_id,
            record_id=grant.record_id,
            action=OperationAction.MINT,
            event_id=event_id,
            timestamp=now_iso,
            data={
                "record_id": grant.record_id,
                "status": grant.status.value,
                "scopes": grant.scopes,
                "lockfile_sha256": manifest.lockfile_sha256,
            },
        )
        response = APIKeyGrantResponse(
            grant=grant,
            plaintext_api_key=plaintext_key,
            idempotent_replay=False,
            degraded_mode=self._adapter.degraded_mode,
            cloudevent=event,
        )
        if idempotency_key:
            cached_copy = response.model_dump(mode="json")
            cached_copy["plaintext_api_key"] = None
            self._adapter.save_idempotency(
                tenant_id=principal.tenant_id,
                idempotency_key=idempotency_key,
                request_hash=request_hash,
                response_payload=cached_copy,
                created_at=now_iso,
            )
        self._metrics.record_grant_lifecycle(OperationAction.MINT)
        self._sync_degraded_metrics(before)
        return response

    def get_grant(self, principal: Principal, record_id: str) -> APIKeyGrantRecord:
        """Fetch a single grant with strict multi-tenant isolation (403 on IDOR)."""
        self._rbac.require_permission(principal, Permission.GRANTS_READ)
        self._metrics.record_request("get_grant")
        before = self._adapter.degraded_fallbacks_count
        grant = self._adapter.get_grant(record_id)
        self._sync_degraded_metrics(before)
        if grant is None:
            self._metrics.record_request("get_grant", error=True)
            raise NotFoundDomainError(f"API key grant {record_id!r} not found")
        self._rbac.enforce_tenant_isolation(principal, grant.tenant_id)
        return grant

    def list_grants(self, principal: Principal) -> list[APIKeyGrantRecord]:
        """List all API key grants belonging to principal's tenant."""
        self._rbac.require_permission(principal, Permission.GRANTS_READ)
        self._metrics.record_request("list_grants")
        before = self._adapter.degraded_fallbacks_count
        grants = self._adapter.list_grants(principal.tenant_id)
        self._sync_degraded_metrics(before)
        return grants

    def rotate_grant(
        self,
        principal: Principal,
        record_id: str,
        request: RotateAPIKeyGrantRequest,
        *,
        idempotency_key: str | None = None,
    ) -> APIKeyGrantResponse:
        """Rotate an active API key grant, invalidating the previous key hash."""
        self._rbac.require_permission(principal, Permission.GRANTS_WRITE)
        self._metrics.record_request("rotate_grant")
        before = self._adapter.degraded_fallbacks_count

        existing = self._adapter.get_grant(record_id)
        if existing is None:
            self._metrics.record_request("rotate_grant", error=True)
            raise NotFoundDomainError(f"API key grant {record_id!r} not found")
        self._rbac.enforce_tenant_isolation(principal, existing.tenant_id)
        if existing.status == GrantStatus.REVOKED:
            self._metrics.record_request("rotate_grant", error=True)
            raise GrantRevokedError(f"Cannot rotate revoked grant {record_id!r}")

        request_hash = canonical_sha256(
            {
                "op": "rotate",
                "tenant_id": principal.tenant_id,
                "record_id": record_id,
                "payload": request.model_dump(mode="json"),
            }
        )
        if idempotency_key:
            cached = self._adapter.get_idempotency(principal.tenant_id, idempotency_key)
            if cached is not None:
                cached_hash, cached_payload = cached
                if cached_hash != request_hash:
                    self._metrics.record_idempotency_conflict()
                    self._metrics.record_request("rotate_grant", error=True)
                    raise IdempotencyConflictError(
                        f"Idempotency-Key {idempotency_key!r} already used with a different payload"
                    )
                self._metrics.record_idempotency_replay()
                replayed = APIKeyGrantResponse.model_validate(cached_payload)
                replayed.idempotent_replay = True
                self._sync_degraded_metrics(before)
                return replayed

        now_dt = datetime.now(tz=UTC)
        now_iso = now_dt.isoformat().replace("+00:00", "Z")
        expires_iso = (now_dt + timedelta(days=request.ttl_days)).isoformat().replace("+00:00", "Z")
        new_plaintext_key = f"onv1_{secrets.token_urlsafe(32)}"
        previous_key_hash = existing.key_hash
        updated = existing.model_copy(
            update={
                "key_prefix": new_plaintext_key[:12],
                "key_hash": sha256_hex(new_plaintext_key),
                "status": GrantStatus.ACTIVE,
                "version": existing.version + 1,
                "updated_at": now_iso,
                "expires_at": expires_iso,
            }
        )
        self._adapter.update_grant(updated, previous_key_hash=previous_key_hash)

        event_id = f"evt_{uuid.uuid4().hex}"
        payload_digest = canonical_sha256(
            {
                "record_id": updated.record_id,
                "version": updated.version,
                "key_prefix": updated.key_prefix,
                "reason": request.reason,
            }
        )
        self._adapter.append_audit(
            tenant_id=principal.tenant_id,
            record_id=updated.record_id,
            action=OperationAction.ROTATE.value,
            actor=principal.subject,
            payload_sha256=payload_digest,
            event_id=event_id,
            timestamp=now_iso,
        )
        event = self._build_cloudevent(
            tenant_id=principal.tenant_id,
            record_id=updated.record_id,
            action=OperationAction.ROTATE,
            event_id=event_id,
            timestamp=now_iso,
            data={
                "record_id": updated.record_id,
                "version": updated.version,
                "reason": request.reason,
            },
        )
        response = APIKeyGrantResponse(
            grant=updated,
            plaintext_api_key=new_plaintext_key,
            idempotent_replay=False,
            degraded_mode=self._adapter.degraded_mode,
            cloudevent=event,
        )
        if idempotency_key:
            cached_copy = response.model_dump(mode="json")
            cached_copy["plaintext_api_key"] = None
            self._adapter.save_idempotency(
                tenant_id=principal.tenant_id,
                idempotency_key=idempotency_key,
                request_hash=request_hash,
                response_payload=cached_copy,
                created_at=now_iso,
            )
        self._metrics.record_grant_lifecycle(OperationAction.ROTATE)
        self._sync_degraded_metrics(before)
        return response

    def revoke_grant(
        self,
        principal: Principal,
        record_id: str,
        request: RevokeAPIKeyGrantRequest,
    ) -> APIKeyGrantResponse:
        """Revoke an API key grant and record a hash-chained audit entry."""
        self._rbac.require_permission(principal, Permission.GRANTS_REVOKE)
        self._metrics.record_request("revoke_grant")
        before = self._adapter.degraded_fallbacks_count

        existing = self._adapter.get_grant(record_id)
        if existing is None:
            self._metrics.record_request("revoke_grant", error=True)
            raise NotFoundDomainError(f"API key grant {record_id!r} not found")
        self._rbac.enforce_tenant_isolation(principal, existing.tenant_id)

        now_iso = utc_now_iso()
        revoked = existing.model_copy(
            update={
                "status": GrantStatus.REVOKED,
                "updated_at": now_iso,
                "revoked_at": now_iso,
                "revocation_reason": request.reason,
            }
        )
        self._adapter.update_grant(revoked)

        event_id = f"evt_{uuid.uuid4().hex}"
        payload_digest = canonical_sha256(
            {"record_id": revoked.record_id, "status": revoked.status.value, "reason": request.reason}
        )
        self._adapter.append_audit(
            tenant_id=principal.tenant_id,
            record_id=revoked.record_id,
            action=OperationAction.REVOKE.value,
            actor=principal.subject,
            payload_sha256=payload_digest,
            event_id=event_id,
            timestamp=now_iso,
        )
        event = self._build_cloudevent(
            tenant_id=principal.tenant_id,
            record_id=revoked.record_id,
            action=OperationAction.REVOKE,
            event_id=event_id,
            timestamp=now_iso,
            data={"record_id": revoked.record_id, "status": revoked.status.value, "reason": request.reason},
        )
        self._metrics.record_grant_lifecycle(OperationAction.REVOKE)
        self._sync_degraded_metrics(before)
        return APIKeyGrantResponse(
            grant=revoked,
            plaintext_api_key=None,
            idempotent_replay=False,
            degraded_mode=self._adapter.degraded_mode,
            cloudevent=event,
        )

    def validate_gateway_request(
        self,
        principal: Principal,
        request: GatewayValidationRequest,
    ) -> GatewayValidationResult:
        """Execute <15ms API gateway key auth, scope check, and frozen v1.0 schema validation."""
        self._rbac.require_permission(principal, Permission.GATEWAY_VALIDATE)
        self._metrics.record_request("validate_gateway_request")
        started = time.perf_counter()
        before = self._adapter.degraded_fallbacks_count

        openapi = self._adapter.get_frozen_openapi_spec()
        paths = openapi.document.get("paths", {})
        path_entry = paths.get(request.path)
        method_lower = request.method.lower()
        route_valid = isinstance(path_entry, dict) and method_lower in path_entry
        digest_valid = request.schema_digest is None or request.schema_digest == openapi.sha256_digest
        schema_valid = route_valid and digest_valid

        key_hash = sha256_hex(request.api_key)
        grant = self._adapter.get_grant_by_key_hash(key_hash)
        self._sync_degraded_metrics(before)

        if grant is None:
            latency_ms = round((time.perf_counter() - started) * 1000.0, 4)
            within_sla = latency_ms < self._sla_budget_ms
            self._metrics.record_auth_validation(latency_ms, within_sla)
            return GatewayValidationResult(
                allowed=False,
                schema_valid=schema_valid,
                schema_digest=openapi.sha256_digest,
                latency_ms=latency_ms,
                within_sla=within_sla,
                sla_budget_ms=self._sla_budget_ms,
                reason="unknown_api_key",
                degraded_mode=self._adapter.degraded_mode,
            )

        self._rbac.enforce_tenant_isolation(principal, grant.tenant_id)

        allowed = True
        matched_scope: str | None = None
        reason = "ok"

        if grant.status != GrantStatus.ACTIVE:
            allowed = False
            reason = f"grant_status_{grant.status.value}"
        elif not schema_valid:
            allowed = False
            reason = "frozen_schema_validation_failed"
        elif "*" in grant.scopes:
            matched_scope = "*"
        elif request.required_scope in grant.scopes:
            matched_scope = request.required_scope
        else:
            allowed = False
            reason = "insufficient_scope"

        latency_ms = round((time.perf_counter() - started) * 1000.0, 4)
        within_sla = latency_ms < self._sla_budget_ms
        self._metrics.record_auth_validation(latency_ms, within_sla)
        return GatewayValidationResult(
            allowed=allowed,
            grant_id=grant.record_id,
            tenant_id=grant.tenant_id,
            status=grant.status,
            matched_scope=matched_scope,
            schema_valid=schema_valid,
            schema_digest=openapi.sha256_digest,
            latency_ms=latency_ms,
            within_sla=within_sla,
            sla_budget_ms=self._sla_budget_ms,
            reason=reason,
            degraded_mode=self._adapter.degraded_mode,
        )

    def verify_audit_trail(self, principal: Principal, record_id: str) -> AuditVerificationResult:
        """Verify SHA-256 hash chain integrity for a grant's audit log."""
        self._rbac.require_permission(principal, Permission.AUDIT_VERIFY)
        self._metrics.record_request("verify_audit_trail")
        self._metrics.record_audit_verification()

        grant = self._adapter.get_grant(record_id)
        if grant is None:
            self._metrics.record_request("verify_audit_trail", error=True)
            raise NotFoundDomainError(f"API key grant {record_id!r} not found")
        self._rbac.enforce_tenant_isolation(principal, grant.tenant_id)

        entries = self._adapter.list_audit(principal.tenant_id, record_id=record_id)
        expected_prev = GENESIS_HASH
        head_hash: str | None = None

        for entry in entries:
            if entry.prev_hash != expected_prev:
                return AuditVerificationResult(
                    record_id=record_id,
                    tenant_id=principal.tenant_id,
                    valid=False,
                    entries_checked=len(entries),
                    head_hash=head_hash,
                    broken_at_sequence=entry.sequence_id,
                    reason="prev_hash_mismatch",
                    verified_at=utc_now_iso(),
                )
            recomputed = compute_audit_entry_hash(
                prev_hash=entry.prev_hash,
                event_id=entry.event_id,
                tenant_id=entry.tenant_id,
                record_id=entry.record_id,
                action=entry.action,
                actor=entry.actor,
                timestamp=entry.timestamp,
                payload_sha256=entry.payload_sha256,
            )
            if recomputed != entry.entry_hash:
                return AuditVerificationResult(
                    record_id=record_id,
                    tenant_id=principal.tenant_id,
                    valid=False,
                    entries_checked=len(entries),
                    head_hash=head_hash,
                    broken_at_sequence=entry.sequence_id,
                    reason="entry_hash_tampered",
                    verified_at=utc_now_iso(),
                )
            expected_prev = entry.entry_hash
            head_hash = entry.entry_hash

        return AuditVerificationResult(
            record_id=record_id,
            tenant_id=principal.tenant_id,
            valid=True,
            entries_checked=len(entries),
            head_hash=head_hash,
            broken_at_sequence=None,
            reason="audit_chain_intact",
            verified_at=utc_now_iso(),
        )

    def stream_cloudevents_sse(
        self,
        principal: Principal,
        *,
        record_id: str | None = None,
    ) -> Iterator[str]:
        """Yield Server-Sent Events (SSE) frames wrapping CloudEvents 1.0 audit records."""
        self._rbac.require_permission(principal, Permission.AUDIT_READ)
        self._metrics.record_request("stream_cloudevents_sse")
        if record_id is not None:
            grant = self._adapter.get_grant(record_id)
            if grant is None:
                raise NotFoundDomainError(f"API key grant {record_id!r} not found")
            self._rbac.enforce_tenant_isolation(principal, grant.tenant_id)

        entries = self._adapter.list_audit(principal.tenant_id, record_id=record_id)
        for entry in entries:
            envelope = CloudEventEnvelope(
                id=entry.event_id,
                source=CLOUDEVENT_SOURCE,
                type=CLOUDEVENT_TYPE,
                subject=f"grants/{entry.record_id}/{entry.action}",
                time=entry.timestamp,
                tenantid=entry.tenant_id,
                data={
                    "sequence_id": entry.sequence_id,
                    "record_id": entry.record_id,
                    "action": entry.action,
                    "actor": entry.actor,
                    "payload_sha256": entry.payload_sha256,
                    "entry_hash": entry.entry_hash,
                },
            )
            yield (f"id: {envelope.id}\nevent: {CLOUDEVENT_TYPE}\ndata: {envelope.model_dump_json()}\n\n")

    def metrics_snapshot(self, principal: Principal) -> dict[str, Any]:
        """Return OTel-compatible metrics snapshot for authorized principals."""
        self._rbac.require_permission(principal, Permission.METRICS_READ)
        return self._metrics.snapshot()

    def health_check(self) -> HealthCheckResponse:
        """Return unauthenticated service health and degraded fallback status."""
        adapter_health = self._adapter.health_check()
        return HealthCheckResponse(
            status="degraded" if self._adapter.degraded_mode else "ok",
            feature_id=FEATURE_ID,
            contract_version=CONTRACT_VERSION,
            frozen_api_version=FROZEN_API_VERSION,
            store_mode=self._adapter.store_mode,
            degraded_mode=self._adapter.degraded_mode,
            openapi_digest=str(adapter_health["openapi_digest"]),
            grpc_digest=str(adapter_health["grpc_digest"]),
            grants_count=int(adapter_health["grants_count"]),
            metrics=self._metrics.snapshot(),
        )
