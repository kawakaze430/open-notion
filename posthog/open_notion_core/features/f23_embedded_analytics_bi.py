from __future__ import annotations

import hmac
import json
import time
import base64
import hashlib
from typing import Any

from django.http import HttpResponse

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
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
from posthog.open_notion_core.feature_models.f23_models import OpenNotionF23ReportScheduleState

EVENT_TYPE = "com.strataiq.r07.r37_embedded_analytics_executive_dashboards.v1"
CONTRACT_ID = "contracts.bi.embed.jwt.v1"
SCHEMA_VERSION = "1.0.0"
SLA_WIDGET_P95_MS = 250.0

MODULE_KEY = "r07_f23_embedded_analytics_bi"
OWNERSHIP_TAG = "OWN-15"
MIN_EMBED_TTL_SECONDS = 1
MAX_EMBED_TTL_SECONDS = 3600
DEFAULT_EMBED_TTL_SECONDS = 300
DEFAULT_PAGE_LIMIT = 20
MAX_PAGE_LIMIT = 100
ALLOWED_DELIVERY_CHANNELS = frozenset({"email", "slack", "webhook", "embed"})
ALLOWED_SCHEDULE_STATUSES = frozenset({"active", "paused"})

_RSA_KEYPAIR: tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey] | None = None


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    if not segment:
        raise ValueError("Empty base64url segment")
    pad = "=" * ((4 - len(segment) % 4) % 4)
    return base64.urlsafe_b64decode((segment + pad).encode())


def _canonical_json_bytes(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()


def _utc_now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _measure_latency_ms(started_monotonic: float) -> float:
    return round((time.monotonic() - started_monotonic) * 1000.0, 3)


def _get_or_create_rsa_keypair() -> tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
    global _RSA_KEYPAIR
    if _RSA_KEYPAIR is None:
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
        )
        _RSA_KEYPAIR = (private_key, private_key.public_key())
    return _RSA_KEYPAIR


def _compute_rsa_kid(public_key: rsa.RSAPublicKey) -> str:
    numbers = public_key.public_numbers()
    fingerprint = sha256_hex(f"{numbers.n}:{numbers.e}")
    return f"rs256-{fingerprint[:16]}"


def _normalize_scopes(scopes: list[str]) -> list[str]:
    if not isinstance(scopes, list) or not scopes:
        raise ValueError("scopes must be a non-empty list of strings")
    cleaned: list[str] = []
    seen: set[str] = set()
    for raw_scope in scopes:
        if not isinstance(raw_scope, str):
            raise ValueError("each scope must be a string")
        scope = raw_scope.strip()
        if not scope:
            raise ValueError("scope entries must be non-empty strings")
        if scope not in seen:
            seen.add(scope)
            cleaned.append(scope)
    return cleaned


def _validate_ttl_seconds(ttl_seconds: int) -> int:
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int):
        raise ValueError("ttl_seconds must be an integer")
    if not (MIN_EMBED_TTL_SECONDS <= ttl_seconds <= MAX_EMBED_TTL_SECONDS):
        raise ValueError(f"ttl_seconds must be between {MIN_EMBED_TTL_SECONDS} and {MAX_EMBED_TTL_SECONDS}")
    return ttl_seconds


def mint_embed_jwt(
    *,
    tenant_id: str,
    dashboard_id: str,
    actor_id: str,
    scopes: list[str],
    ttl_seconds: int = DEFAULT_EMBED_TTL_SECONDS,
    fallback_used: bool = False,
) -> tuple[str, dict[str, Any]]:
    clean_tenant = tenant_id.strip()
    clean_dashboard = dashboard_id.strip()
    clean_actor = actor_id.strip()
    if not clean_tenant:
        raise ValueError("tenant_id must be non-empty")
    if not clean_dashboard:
        raise ValueError("dashboard_id must be non-empty")
    if not clean_actor:
        raise ValueError("actor_id must be non-empty")

    valid_ttl = _validate_ttl_seconds(ttl_seconds)
    clean_scopes = _normalize_scopes(scopes)
    private_key, public_key = _get_or_create_rsa_keypair()
    kid = _compute_rsa_kid(public_key)

    now = int(time.time())
    exp = now + valid_ttl
    jti_seed = f"{clean_tenant}:{clean_dashboard}:{clean_actor}:{now}:{valid_ttl}:{','.join(clean_scopes)}"
    jti = sha256_hex(jti_seed)[:32]

    header: dict[str, Any] = {
        "alg": "RS256",
        "typ": "JWT",
        "kid": kid,
    }
    claims: dict[str, Any] = {
        "iss": "strataiq.r07.f23",
        "sub": clean_actor,
        "aud": CONTRACT_ID,
        "tenant_id": clean_tenant,
        "dashboard_id": clean_dashboard,
        "actor_id": clean_actor,
        "scopes": clean_scopes,
        "iat": now,
        "exp": exp,
        "jti": jti,
        "contract_id": CONTRACT_ID,
        "schema_version": SCHEMA_VERSION,
        "fallback_used": bool(fallback_used),
    }

    header_b64 = _b64url_encode(_canonical_json_bytes(header))
    payload_b64 = _b64url_encode(_canonical_json_bytes(claims))
    signing_input = f"{header_b64}.{payload_b64}"
    signature = private_key.sign(
        signing_input.encode(),
        padding.PKCS1v15(),
        hashes.SHA256(),
    )
    token = f"{signing_input}.{_b64url_encode(signature)}"
    return token, claims


def verify_embed_jwt(token: str, *, expected_tenant_id: str) -> dict[str, Any]:
    if not isinstance(token, str) or not token.strip():
        raise ValueError("token must be a non-empty string")
    clean_expected_tenant = expected_tenant_id.strip()
    if not clean_expected_tenant:
        raise ValueError("expected_tenant_id must be non-empty")

    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError("Malformed JWT compact serialization")
    header_b64, payload_b64, signature_b64 = parts

    try:
        header_raw = _b64url_decode(header_b64)
        payload_raw = _b64url_decode(payload_b64)
        signature_bytes = _b64url_decode(signature_b64)
        header = json.loads(header_raw.decode())
        claims = json.loads(payload_raw.decode())
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Unable to decode embed JWT segments") from exc

    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise ValueError("JWT header and claims must be JSON objects")
    if header.get("alg") != "RS256" or header.get("typ") != "JWT":
        raise ValueError("Unsupported JWT header algorithm or type")

    _, public_key = _get_or_create_rsa_keypair()
    signing_input = f"{header_b64}.{payload_b64}".encode()
    try:
        public_key.verify(
            signature_bytes,
            signing_input,
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
    except InvalidSignature as exc:
        raise ValueError("Invalid embed JWT RS256 signature") from exc

    exp = claims.get("exp")
    if isinstance(exp, bool) or not isinstance(exp, (int, float)):
        raise ValueError("Embed JWT missing numeric exp claim")
    if int(time.time()) >= int(exp):
        raise ValueError("Embed JWT has expired")

    token_tenant_id = claims.get("tenant_id")
    if not isinstance(token_tenant_id, str) or not hmac.compare_digest(
        token_tenant_id,
        clean_expected_tenant,
    ):
        raise ValueError("Embed JWT tenant_id mismatch")

    return claims


def build_dashboard_embed_plan(
    *,
    tenant_id: str,
    dashboard_id: str,
    actor_id: str,
    scopes: list[str],
    ttl_seconds: int = DEFAULT_EMBED_TTL_SECONDS,
    schedule_cron: str = "0 8 * * 1",
    delivery_channel: str = "email",
    widgets: list[dict[str, Any]] | None = None,
    fallback_used: bool = False,
) -> tuple[dict[str, Any], str]:
    clean_cron = schedule_cron.strip()
    if not clean_cron:
        raise ValueError("schedule_cron must be non-empty")
    clean_channel = delivery_channel.strip().lower()
    if clean_channel not in ALLOWED_DELIVERY_CHANNELS:
        raise ValueError(f"delivery_channel must be one of {sorted(ALLOWED_DELIVERY_CHANNELS)}")

    token, claims = mint_embed_jwt(
        tenant_id=tenant_id,
        dashboard_id=dashboard_id,
        actor_id=actor_id,
        scopes=scopes,
        ttl_seconds=ttl_seconds,
        fallback_used=fallback_used,
    )

    normalized_widgets: list[dict[str, Any]] = []
    for idx, widget in enumerate(widgets or []):
        if not isinstance(widget, dict):
            raise ValueError("each widget specification must be a JSON object")
        widget_id = str(widget.get("widget_id") or f"widget-{idx + 1}").strip()
        widget_type = str(widget.get("type") or "kpi").strip()
        normalized_widgets.append(
            {
                "widget_id": widget_id,
                "type": widget_type,
                "sla_p95_ms": SLA_WIDGET_P95_MS,
            }
        )

    plan: dict[str, Any] = {
        "contract_id": CONTRACT_ID,
        "schema_version": SCHEMA_VERSION,
        "event_type": EVENT_TYPE,
        "owner": OWNERSHIP_TAG,
        "tenant_id": claims["tenant_id"],
        "dashboard_id": claims["dashboard_id"],
        "actor_id": claims["actor_id"],
        "embed_token": token,
        "embed_claims": claims,
        "expires_at": claims["exp"],
        "ttl_seconds": ttl_seconds,
        "scopes": claims["scopes"],
        "schedule_cron": clean_cron,
        "delivery_channel": clean_channel,
        "widgets": normalized_widgets,
        "sla_widget_p95_ms": SLA_WIDGET_P95_MS,
        "fallback_used": bool(fallback_used),
    }

    signing_secret = get_validated_signing_secret()
    plan_signature = hmac.new(
        signing_secret,
        _canonical_json_bytes(plan),
        hashlib.sha256,
    ).hexdigest()
    return plan, plan_signature


def _execute_domain_f23(tenant_id: str, actor_id: str, body: dict[str, Any]) -> tuple[dict[str, Any], str]:
    dashboard_id = str(body.get("dashboard_id") or "exec-overview")
    raw_scopes = body.get("scopes")
    scopes_raw: list[Any] = raw_scopes if isinstance(raw_scopes, list) else ["dashboard:read"]
    return build_dashboard_embed_plan(
        tenant_id=tenant_id,
        dashboard_id=dashboard_id,
        actor_id=actor_id,
        scopes=[str(s) for s in scopes_raw],
        ttl_seconds=int(body.get("ttl_seconds", 300)),
        fallback_used=bool(body.get("fallback_used", False)),
    )


def _b5_cloud_event(
    tenant_id: str, record_id: str, event_type: str, source_suffix: str, data: dict[str, Any]
) -> dict[str, Any]:
    return {
        "specversion": "1.0",
        "id": f"evt-{record_id}",
        "source": f"/open_notion/tenants/{tenant_id}/{source_suffix}",
        "type": event_type,
        "datacontenttype": "application/json",
        "subject": record_id,
        "data": data,
    }


def _b5_sse_response(event_name: str, payload: dict[str, Any]) -> HttpResponse:
    body = f"event: {event_name}\ndata: {json.dumps(payload, sort_keys=True)}\n\n"
    resp = HttpResponse(body, content_type="text/event-stream; charset=utf-8")
    resp["Cache-Control"] = "no-store"
    resp["X-Accel-Buffering"] = "no"
    return resp


class EmbeddedAnalyticsBiView(APIView):
    """DRF REST view for R07-F23 R37 Embedded Analytics & Executive Dashboards."""

    permission_classes: list[Any] = []
    repo = Batch1Repository(OpenNotionF23ReportScheduleState)

    def _auth_and_guard(self, request: Request, *, require_write: bool = False) -> Any:
        perm = "open_notion:write" if require_write else "open_notion:read"
        principal = authenticate_request(request, required_permission=perm)
        enforce_rate_limit(principal.tenant_id, "r07_f23")
        check_circuit_breaker(principal.tenant_id, "r07_f23")
        return principal

    def get(self, request: Request, record_id: str | None = None) -> HttpResponse | Response:
        try:
            principal = self._auth_and_guard(request, require_write=False)
        except AuthGuardError as exc:
            return error_response(exc)

        wants_sse = request.query_params.get("stream") == "1" or "text/event-stream" in request.headers.get(
            "Accept", ""
        )
        if record_id:
            data = self.repo.get_for_tenant(principal.tenant_id, record_id)
            if not data:
                return no_store_response({"error": "not_found", "record_id": record_id}, status=404)
            evt = _b5_cloud_event(principal.tenant_id, record_id, EVENT_TYPE, "f23", data)
            if wants_sse:
                return _b5_sse_response("r07_f23.item", evt)
            return no_store_response({"item": data, "event": evt})

        cursor = request.query_params.get("cursor") or None
        try:
            limit = max(1, min(100, int(request.query_params.get("limit", "25"))))
        except ValueError:
            return no_store_response({"error": "invalid_limit"}, status=400)

        items, next_cursor = self.repo.list_for_tenant_cursor(principal.tenant_id, limit=limit, cursor=cursor)
        payload = {
            "items": items,
            "next_cursor": next_cursor,
            "contract_id": CONTRACT_ID,
            "event_type": EVENT_TYPE,
        }
        if wants_sse:
            return _b5_sse_response("r07_f23.list", payload)
        return no_store_response(payload)

    def post(self, request: Request, record_id: str | None = None) -> Response:
        t0 = time.perf_counter()
        try:
            principal = self._auth_and_guard(request, require_write=True)
        except AuthGuardError as exc:
            return error_response(exc)

        body = request.data if isinstance(request.data, dict) else {}
        idem_key = request.headers.get("Idempotency-Key", "").strip() or None
        if idem_key:
            try:
                cached = check_idempotency(principal.tenant_id, "r07_f23", idem_key, body)
                if cached is not None:
                    status_code, resp_payload = cached
                    return no_store_response({**resp_payload, "idempotent_replay": True}, status=status_code)
            except AuthGuardError as exc:
                return error_response(exc)

        try:
            result, checksum = _execute_domain_f23(principal.tenant_id, principal.actor_id, body)
        except (TypeError, ValueError) as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        stored_payload = {**body, "result_json": result, "contract_id": CONTRACT_ID, "checksum_sha256": checksum}
        serialized = self.repo.create_record(
            tenant_id=principal.tenant_id,
            idempotency_key=idem_key,
            status="active",
            payload_json=stored_payload,
            audit_checksum=checksum,
            latency_ms=latency_ms,
        )
        rec_id = str(serialized["id"])
        append_usage_ledger(
            tenant_id=principal.tenant_id,
            feature_id="R07-F23",
            actor_id=principal.actor_id,
            resource_id=rec_id,
            units_consumed=1,
            cost_usd_micros=100,
        )
        item_out = {**serialized, "result_json": result, "checksum_sha256": checksum}
        resp_body = {
            "item": item_out,
            "event": _b5_cloud_event(principal.tenant_id, rec_id, EVENT_TYPE, "f23", item_out),
        }
        if idem_key:
            save_idempotency(principal.tenant_id, "r07_f23", idem_key, body, 201, resp_body)
        return no_store_response(resp_body, status=201)

    def patch(self, request: Request, record_id: str | None = None) -> Response:
        t0 = time.perf_counter()
        try:
            principal = self._auth_and_guard(request, require_write=True)
        except AuthGuardError as exc:
            return error_response(exc)

        if not record_id:
            return no_store_response({"error": "record_id_required"}, status=400)

        body = request.data if isinstance(request.data, dict) else {}
        expected_version = body.get("expected_version")
        if not isinstance(expected_version, int) or isinstance(expected_version, bool) or expected_version < 1:
            return no_store_response(
                {"error": "invalid_expected_version", "detail": "expected_version integer >= 1 required."},
                status=400,
            )

        existing = self.repo.get_for_tenant(principal.tenant_id, record_id)
        if not existing:
            return no_store_response({"error": "not_found", "record_id": record_id}, status=404)

        raw_prev = existing.get("payload_json")
        prev_payload: dict[str, Any] = raw_prev if isinstance(raw_prev, dict) else {}
        merged_body = {k: v for k, v in prev_payload.items() if k != "result_json"}
        merged_body.update({k: v for k, v in body.items() if k != "expected_version"})

        try:
            result, checksum = _execute_domain_f23(principal.tenant_id, principal.actor_id, merged_body)
        except (TypeError, ValueError) as exc:
            return no_store_response({"error": "validation_error", "detail": str(exc)}, status=400)

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        stored_payload = {**merged_body, "result_json": result, "contract_id": CONTRACT_ID, "checksum_sha256": checksum}
        try:
            updated = self.repo.update_record(
                tenant_id=principal.tenant_id,
                record_id=record_id,
                expected_version=expected_version,
                status=str(body.get("status", existing.get("status", "active"))),
                payload_json=stored_payload,
                audit_checksum=checksum,
                latency_ms=latency_ms,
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

        item_out = {**updated, "result_json": result, "checksum_sha256": checksum}
        return no_store_response(
            {"item": item_out, "event": _b5_cloud_event(principal.tenant_id, record_id, EVENT_TYPE, "f23", item_out)}
        )

    def delete(self, request: Request, record_id: str | None = None) -> Response:
        try:
            principal = self._auth_and_guard(request, require_write=True)
        except AuthGuardError as exc:
            return error_response(exc)

        if not record_id:
            return no_store_response({"error": "record_id_required"}, status=400)

        deleted = self.repo.soft_delete(principal.tenant_id, record_id)
        if not deleted:
            return no_store_response({"error": "not_found", "record_id": record_id}, status=404)
        return no_store_response({"deleted": True, "record_id": record_id, "ledger_refunded": False})
