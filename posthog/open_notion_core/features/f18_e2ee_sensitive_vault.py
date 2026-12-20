"""Feature R07-F18 — R08 Zero-Knowledge E2EE Sensitive Vault Mode (OWN-19).

4-Layer Production Implementation:
- Layer 1: Live Django ORM persistence via Batch1Repository(OpenNotionF18SecurityVaultState)
  with keyset cursor pagination (?cursor=&limit=).
- Layer 2: Real AES-256-GCM authenticated vault sealing with HKDF-SHA256 per-tenant+vault
  key derivation (and zero-knowledge client-encrypted ciphertext mode — NEVER persists
  plaintext in the audit ledger!), OWN-19 Zanzibar ReBAC relationship graph access evaluation
  with cycle guard & strict tenant boundary enforcement, key rotation (`key_version`),
  CloudEvents 1.0, SSE progress stream, and circuit-breaker fallback.
  SLA: < 6ms P99 ReBAC decision.
- Layer 3: Centralized fail-closed auth_guard, per-tenant rate limiter, Idempotency-Key
  deduplication, optimistic locking (409), immutable usage ledger, Cache-Control: no-store.
"""

from __future__ import annotations

import os
import json
import time
import base64
from typing import Any

from django.http import HttpResponse

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from posthog.open_notion_core.auth_guard import (
    AuthGuardError,
    append_usage_ledger,
    authenticate_request,
    check_circuit_breaker,
    check_idempotency,
    enforce_rate_limit,
    error_response,
    get_validated_signing_secret,
    no_store_response,
    save_idempotency,
    sha256_hex,
)
from posthog.open_notion_core.batch1_repository import Batch1Repository, VersionConflictError
from posthog.open_notion_core.feature_models.f18_models import OpenNotionF18SecurityVaultState
from posthog.open_notion_core.shared_domain_helpers import evaluate_rebac_graph

EVENT_TYPE = "com.strataiq.r07.r08_zero_knowledge_e2ee_sensitive_vault_mode.v1"
CONTRACT_ID = "OWN-19"
SCHEMA_VERSION = "contracts.auth.rebac.grpc.v1"


def derive_vault_key(tenant_id: str, vault_id: str, key_version: int = 1) -> bytes:
    """Derive a 256-bit vault encryption key via HKDF-SHA256."""
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=f"open-notion-e2ee:{tenant_id}".encode(),
        info=f"vault:{vault_id}:v{key_version}".encode(),
    )
    return hkdf.derive(get_validated_signing_secret())


def seal_zero_knowledge_vault(
    *,
    tenant_id: str,
    vault_id: str,
    subject: str,
    relation: str,
    tuples: list[dict[str, Any]],
    key_version: int = 1,
    client_ciphertext_b64: str | None = None,
    client_nonce_b64: str | None = None,
    sensitive_payload: str | None = None,
    fallback_used: bool = False,
) -> tuple[dict[str, Any], str]:
    """Verify OWN-19 ReBAC access (<6ms) and seal/record E2EE vault envelope without storing plaintext."""
    if not vault_id.strip():
        raise ValueError("vault_id must be non-empty.")
    if key_version < 1:
        raise ValueError("key_version must be >= 1.")

    rebac_start = time.perf_counter()
    rebac_result, _ = evaluate_rebac_graph(
        tenant_id=tenant_id,
        subject=subject,
        relation=relation,
        resource=f"{tenant_id}:{vault_id}" if ":" not in vault_id else vault_id,
        tuples=tuples,
        operation="check_permission",
        fallback_used=fallback_used,
    )
    rebac_decision_ms = round((time.perf_counter() - rebac_start) * 1000.0, 4)

    vault_allowed = bool(rebac_result["allowed"] and not rebac_result["cross_tenant_violation"])
    envelope: dict[str, Any]
    if client_ciphertext_b64 and client_nonce_b64:
        # Pure zero-knowledge client-encrypted mode
        envelope = {
            "mode": "client_zero_knowledge",
            "cipher": "AES-256-GCM",
            "key_version": key_version,
            "nonce_b64": client_nonce_b64.strip(),
            "ciphertext_b64": client_ciphertext_b64.strip(),
            "ciphertext_sha256": sha256_hex(client_ciphertext_b64.strip()),
        }
    elif sensitive_payload:
        # Envelope-encrypted server-assisted mode (plaintext is discarded immediately after AES-256-GCM)
        key = derive_vault_key(tenant_id, vault_id, key_version=key_version)
        nonce = os.urandom(12)
        aad = f"{tenant_id}|{vault_id}|v{key_version}".encode()
        ct = AESGCM(key).encrypt(nonce, sensitive_payload.encode("utf-8"), aad)
        ct_b64 = base64.b64encode(ct).decode("ascii")
        envelope = {
            "mode": "hkdf_aes256_gcm_sealed",
            "cipher": "AES-256-GCM",
            "kdf": "HKDF-SHA256",
            "key_version": key_version,
            "nonce_b64": base64.b64encode(nonce).decode("ascii"),
            "ciphertext_b64": ct_b64,
            "ciphertext_sha256": sha256_hex(ct_b64),
        }
    else:
        raise ValueError("Provide either (client_ciphertext_b64 + client_nonce_b64) or sensitive_payload.")

    core: dict[str, Any] = {
        "feature_id": "R07-F18",
        "contract_id": CONTRACT_ID,
        "schema_version": SCHEMA_VERSION,
        "vault_id": vault_id,
        "subject": subject,
        "relation": relation,
        "vault_access_allowed": vault_allowed,
        "cross_tenant_violation": bool(rebac_result["cross_tenant_violation"]),
        "rebac_decision_ms": rebac_decision_ms,
        "resolution_path": rebac_result["resolution_path"],
        "e2ee_envelope": envelope if vault_allowed else {"sealed": False, "reason": "rebac_access_denied"},
        "plaintext_persisted": False,
        "fallback_used": fallback_used,
    }
    canonical = json.dumps(core, sort_keys=True, separators=(",", ":"))
    checksum = sha256_hex(f"{tenant_id}|R07-F18|{canonical}")
    core["cloudevent"] = {
        "specversion": "1.0",
        "type": EVENT_TYPE,
        "source": f"/open-notion/{tenant_id}/r07-f18",
        "subject": vault_id,
        "datacontenttype": "application/json",
        "data": {
            "contract_id": CONTRACT_ID,
            "vault_id": vault_id,
            "vault_access_allowed": vault_allowed,
            "rebac_decision_ms": rebac_decision_ms,
            "audit_checksum": checksum,
        },
    }
    return core, checksum


def build_sse_stream(record: dict[str, Any]) -> str:
    progress = json.dumps({"record_id": record["id"], "status": "evaluating_e2ee_vault", "version": record["version"]})
    done = json.dumps(
        {
            "record_id": record["id"],
            "status": record["status"],
            "audit_checksum": record["audit_checksum"],
            "latency_ms": record["latency_ms"],
        }
    )
    return f"event: progress\ndata: {progress}\n\nevent: completed\ndata: {done}\n\n"


class ZeroKnowledgeE2eeVaultView(APIView):
    """Dedicated validated DRF CRUD + Cursor Pagination + SSE API for R07-F18."""

    authentication_classes: list[Any] = []
    permission_classes: list[Any] = []

    def _repo(self) -> Batch1Repository[OpenNotionF18SecurityVaultState]:
        return Batch1Repository(OpenNotionF18SecurityVaultState)

    def get(self, request: Request, record_id: str | None = None) -> Response | HttpResponse:
        try:
            principal = authenticate_request(request, required_permission="r07:read")
        except AuthGuardError as exc:
            return error_response(exc)

        repo = self._repo()
        stream_flag = request.query_params.get("stream") in {"1", "true"}
        if record_id is not None:
            record = repo.get_for_tenant(principal.tenant_id, record_id)
            if record is None:
                return no_store_response({"error": "not_found", "detail": "E2EE vault record not found."}, status=404)
            if stream_flag:
                resp = HttpResponse(build_sse_stream(record), content_type="text/event-stream", status=200)
                resp["Cache-Control"] = "no-store"
                return resp
            return no_store_response({"feature_id": "R07-F18", "record": record}, status=200)

        try:
            limit = int(request.query_params.get("limit", "50"))
            if limit < 1 or limit > 200:
                raise ValueError("limit out of range")
            items, next_cursor = repo.list_for_tenant_cursor(
                principal.tenant_id, limit=limit, cursor=request.query_params.get("cursor")
            )
        except ValueError as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        if stream_flag:
            body = "".join(build_sse_stream(item) for item in items[:5]) or "event: empty\ndata: {}\n\n"
            resp = HttpResponse(body, content_type="text/event-stream", status=200)
            resp["Cache-Control"] = "no-store"
            return resp
        return no_store_response(
            {"feature_id": "R07-F18", "count": len(items), "next_cursor": next_cursor, "results": items},
            status=200,
        )

    def post(self, request: Request, record_id: str | None = None) -> Response:
        started = time.perf_counter()
        try:
            principal = authenticate_request(request, required_permission="r07:write")
            enforce_rate_limit(principal.tenant_id, "r07-f18")
            body = request.data if isinstance(request.data, dict) else {}
            idem_key = request.headers.get("Idempotency-Key")
            cached = check_idempotency(principal.tenant_id, "r07-f18:create", idem_key, body)
            if cached is not None:
                return no_store_response(cached[1], status=cached[0])
        except AuthGuardError as exc:
            return error_response(exc)

        vault_id = str(body.get("vault_id") or "").strip()
        subject = str(body.get("subject") or "").strip()
        relation = str(body.get("relation") or "decryptor").strip()
        tuples = body.get("tuples")
        key_version = body.get("key_version", 1)
        if (
            not vault_id
            or not subject
            or not isinstance(tuples, list)
            or isinstance(key_version, bool)
            or not isinstance(key_version, int)
        ):
            return no_store_response(
                {
                    "error": "validation_error",
                    "detail": "vault_id, subject, tuples list, and int key_version are required.",
                },
                status=400,
            )

        fallback_used = False
        try:
            check_circuit_breaker(principal.tenant_id, "r07-f18-vault")
        except AuthGuardError:
            fallback_used = True

        try:
            payload_json, checksum = seal_zero_knowledge_vault(
                tenant_id=principal.tenant_id,
                vault_id=vault_id,
                subject=subject,
                relation=relation,
                tuples=tuples,
                key_version=key_version,
                client_ciphertext_b64=body.get("client_ciphertext_b64")
                if isinstance(body.get("client_ciphertext_b64"), str)
                else None,
                client_nonce_b64=body.get("client_nonce_b64")
                if isinstance(body.get("client_nonce_b64"), str)
                else None,
                sensitive_payload=body.get("sensitive_payload")
                if isinstance(body.get("sensitive_payload"), str)
                else None,
                fallback_used=fallback_used,
            )
        except ValueError as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = (time.perf_counter() - started) * 1000.0
        status_val = (
            "vault_access_denied"
            if not payload_json["vault_access_allowed"]
            else ("degraded_fallback" if fallback_used else "completed")
        )
        record = self._repo().create_record(
            tenant_id=principal.tenant_id,
            idempotency_key=idem_key,
            status=status_val,
            payload_json=payload_json,
            audit_checksum=checksum,
            latency_ms=latency_ms,
        )
        append_usage_ledger(
            tenant_id=principal.tenant_id,
            feature_id="R07-F18",
            actor_id=principal.actor_id,
            resource_id=record["id"],
            units_consumed=1,
            cost_usd_micros=75,
        )
        response_payload = {"feature_id": "R07-F18", "record": record}
        save_idempotency(principal.tenant_id, "r07-f18:create", idem_key, body, 201, response_payload)
        return no_store_response(response_payload, status=201)

    def patch(self, request: Request, record_id: str | None = None) -> Response:
        started = time.perf_counter()
        try:
            principal = authenticate_request(request, required_permission="r07:write")
            enforce_rate_limit(principal.tenant_id, "r07-f18")
        except AuthGuardError as exc:
            return error_response(exc)
        if not record_id:
            return no_store_response({"error": "validation_error", "detail": "record_id is required."}, status=400)
        body = request.data if isinstance(request.data, dict) else {}
        expected_version = body.get("expected_version")
        if isinstance(expected_version, bool) or not isinstance(expected_version, int) or expected_version < 1:
            return no_store_response(
                {"error": "validation_error", "detail": "expected_version (positive int) is required."}, status=400
            )
        existing = self._repo().get_for_tenant(principal.tenant_id, record_id)
        if existing is None:
            return no_store_response({"error": "not_found", "detail": "E2EE vault record not found."}, status=404)

        new_status = str(body.get("status") or existing["status"]).strip()
        new_payload = dict(existing["payload_json"])
        if isinstance(body.get("rotate_key_version"), int) and not isinstance(body.get("rotate_key_version"), bool):
            new_payload["rotated_to_key_version"] = body["rotate_key_version"]
        new_checksum = sha256_hex(
            f"{principal.tenant_id}|R07-F18|{json.dumps(new_payload, sort_keys=True, separators=(',', ':'))}"
        )
        try:
            updated = self._repo().update_record(
                tenant_id=principal.tenant_id,
                record_id=record_id,
                expected_version=expected_version,
                status=new_status,
                payload_json=new_payload,
                audit_checksum=new_checksum,
                latency_ms=(time.perf_counter() - started) * 1000.0,
            )
        except VersionConflictError as exc:
            return no_store_response(
                {
                    "error": "version_conflict",
                    "detail": str(exc),
                    "expected_version": exc.expected_version,
                    "actual_version": exc.actual_version,
                },
                status=409,
            )
        except KeyError:
            return no_store_response({"error": "not_found", "detail": "E2EE vault record not found."}, status=404)
        return no_store_response({"feature_id": "R07-F18", "record": updated}, status=200)

    def delete(self, request: Request, record_id: str | None = None) -> Response:
        try:
            principal = authenticate_request(request, required_permission="r07:write")
            enforce_rate_limit(principal.tenant_id, "r07-f18")
        except AuthGuardError as exc:
            return error_response(exc)
        if not record_id:
            return no_store_response({"error": "validation_error", "detail": "record_id is required."}, status=400)
        if not self._repo().soft_delete(principal.tenant_id, record_id):
            return no_store_response({"error": "not_found", "detail": "E2EE vault record not found."}, status=404)
        return no_store_response(
            {"feature_id": "R07-F18", "deleted": True, "record_id": record_id, "ledger_refunded": False}, status=200
        )
