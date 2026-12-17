from __future__ import annotations

import hmac
import json
import time
import uuid
import base64
import hashlib
import sqlite3
import importlib
import threading
from datetime import UTC, datetime
from typing import Any

from .contracts import (
    EMBED_JWT_CONTRACT,
    MAX_EMBED_JWT_TTL_SECONDS,
    PRIMARY_TABLE_NAME,
    AuditEntry,
    AuditVerificationReport,
    EmbedJWTClaims,
    EmbedSigningAlgorithm,
    EmbedTokenError,
    EmbedTokenMintRequest,
    EmbedTokenMintResponse,
    EmbedTokenVerifyResponse,
    EngineHealthStatus,
    ReportScheduleRecord,
    TenantRLSFilter,
    WidgetType,
    utc_now,
)
from .r37_embedded_analytics_executive_dashboards_schema import ALL_SQLITE_DDL

GENESIS_HASH = "0" * 64


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * ((4 - len(encoded) % 4) % 4)
    return base64.urlsafe_b64decode(f"{encoded}{padding}".encode("ascii"))


def _canonical_json(payload: Any) -> str:
    return json.dumps(payload, separators=(",", ":"), sort_keys=True, default=str)


def compute_sha256_hex(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class EmbedJWTKeyProvider:
    """Thin adapter for contracts.bi.embed.jwt.v1 with RS256 and HS256 fallback."""

    def __init__(
        self,
        *,
        hmac_secret: str = "r37-embed-jwt-hmac-fallback-secret-key-2026",
        issuer: str = "strataiq.r37.bi.embed",
        audience: str = "strataiq.open_notion.embed_widget",
        rsa_kid: str = "r37-rs256-v1",
        hmac_kid: str = "r37-hs256-v1",
        enable_rs256: bool = True,
    ) -> None:
        if len(hmac_secret) < 16:
            raise ValueError("hmac_secret must be at least 16 characters")
        self._issuer = issuer
        self._audience = audience
        self._hmac_kid = hmac_kid
        self._rsa_kid = rsa_kid
        self._hmac_keys: dict[str, bytes] = {hmac_kid: hmac_secret.encode("utf-8")}
        self._rsa_private_keys: dict[str, Any] = {}
        self._rsa_public_keys: dict[str, Any] = {}
        self._rsa_padding: Any = None
        self._rsa_hashes: Any = None
        self._rs256_ready = False

        if enable_rs256:
            self._init_rs256_keypair(rsa_kid)

    def _init_rs256_keypair(self, kid: str) -> None:
        try:
            rsa_mod = importlib.import_module("cryptography.hazmat.primitives.asymmetric.rsa")
            padding_mod = importlib.import_module("cryptography.hazmat.primitives.asymmetric.padding")
            hashes_mod = importlib.import_module("cryptography.hazmat.primitives.hashes")
            private_key = rsa_mod.generate_private_key(public_exponent=65537, key_size=2048)
            self._rsa_private_keys[kid] = private_key
            self._rsa_public_keys[kid] = private_key.public_key()
            self._rsa_padding = padding_mod
            self._rsa_hashes = hashes_mod
            self._rs256_ready = True
        except Exception:
            self._rs256_ready = False

    @property
    def rs256_available(self) -> bool:
        return self._rs256_ready

    def mint_token(
        self,
        *,
        tenant_id: str,
        actor_subject: str,
        request: EmbedTokenMintRequest,
        now: int | None = None,
    ) -> EmbedTokenMintResponse:
        if request.ttl_seconds < 1 or request.ttl_seconds > MAX_EMBED_JWT_TTL_SECONDS:
            raise EmbedTokenError(
                f"Embed JWT TTL must be <= {MAX_EMBED_JWT_TTL_SECONDS} seconds",
                status_code=422,
                code="embed_ttl_exceeded",
            )

        issued_ts = int(time.time()) if now is None else now
        expires_ts = issued_ts + request.ttl_seconds

        use_rs256 = request.algorithm == EmbedSigningAlgorithm.RS256 and self._rs256_ready
        effective_alg = EmbedSigningAlgorithm.RS256 if use_rs256 else EmbedSigningAlgorithm.HS256
        effective_kid = self._rsa_kid if use_rs256 else self._hmac_kid

        rls_parts = [f"tenant_id = '{tenant_id}'"]
        if request.rls_workspace_id:
            rls_parts.append(f"workspace_id = '{request.rls_workspace_id}'")
        if request.rls_region:
            rls_parts.append(f"region = '{request.rls_region}'")
        if request.allowed_department_ids:
            dept_list = ", ".join(f"'{dept}'" for dept in request.allowed_department_ids)
            rls_parts.append(f"department_id IN ({dept_list})")

        rls_filter = TenantRLSFilter.model_validate(
            {
                "tenant_id": tenant_id,
                "workspace_id": request.rls_workspace_id,
                "region": request.rls_region,
                "allowed_department_ids": list(request.allowed_department_ids),
                "row_filter_expression": " AND ".join(rls_parts),
            }
        )

        claims = EmbedJWTClaims.model_validate(
            {
                "iss": self._issuer,
                "sub": request.subject or actor_subject,
                "aud": self._audience,
                "iat": issued_ts,
                "exp": expires_ts,
                "jti": f"emb_{uuid.uuid4().hex}",
                "kid": effective_kid,
                "contract": EMBED_JWT_CONTRACT,
                "tenant_id": tenant_id,
                "rls": rls_filter.model_dump(mode="json"),
                "dashboard_id": request.dashboard_id,
                "allowed_widget_ids": list(request.allowed_widget_ids),
            }
        )

        header = {
            "alg": effective_alg.value,
            "typ": "JWT",
            "kid": effective_kid,
            "cty": EMBED_JWT_CONTRACT,
        }
        header_b64 = _b64url_encode(_canonical_json(header).encode("utf-8"))
        payload_b64 = _b64url_encode(_canonical_json(claims.model_dump(mode="json")).encode("utf-8"))
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")

        if use_rs256:
            private_key = self._rsa_private_keys[effective_kid]
            signature = private_key.sign(
                signing_input,
                self._rsa_padding.PKCS1v15(),
                self._rsa_hashes.SHA256(),
            )
        else:
            signature = hmac.new(self._hmac_keys[effective_kid], signing_input, hashlib.sha256).digest()

        token = f"{header_b64}.{payload_b64}.{_b64url_encode(signature)}"
        return EmbedTokenMintResponse.model_validate(
            {
                "token": token,
                "kid": effective_kid,
                "algorithm": effective_alg.value,
                "contract": EMBED_JWT_CONTRACT,
                "issued_at": datetime.fromtimestamp(issued_ts, tz=UTC),
                "expires_at": datetime.fromtimestamp(expires_ts, tz=UTC),
                "ttl_seconds": request.ttl_seconds,
                "claims": claims.model_dump(mode="json"),
            }
        )

    def verify_token(
        self,
        token: str,
        *,
        expected_tenant_id: str | None = None,
        expected_dashboard_id: str | None = None,
        required_widget_id: str | None = None,
        now: int | None = None,
    ) -> EmbedTokenVerifyResponse:
        parts = token.strip().split(".")
        if len(parts) != 3:
            return EmbedTokenVerifyResponse(valid=False, reason="Malformed JWT structure")

        header_b64, payload_b64, sig_b64 = parts
        try:
            header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
            payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
            provided_sig = _b64url_decode(sig_b64)
        except Exception:
            return EmbedTokenVerifyResponse(valid=False, reason="Invalid base64url or JSON encoding")

        if not isinstance(header, dict) or not isinstance(payload, dict):
            return EmbedTokenVerifyResponse(valid=False, reason="JWT header and payload must be JSON objects")

        alg = header.get("alg")
        kid = header.get("kid")
        if not isinstance(alg, str) or not isinstance(kid, str):
            return EmbedTokenVerifyResponse(valid=False, reason="JWT header missing alg or kid")

        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        if alg == EmbedSigningAlgorithm.RS256.value:
            public_key = self._rsa_public_keys.get(kid)
            if public_key is None or self._rsa_padding is None or self._rsa_hashes is None:
                return EmbedTokenVerifyResponse(valid=False, reason=f"Unknown RS256 key id '{kid}'")
            try:
                public_key.verify(
                    provided_sig,
                    signing_input,
                    self._rsa_padding.PKCS1v15(),
                    self._rsa_hashes.SHA256(),
                )
            except Exception:
                return EmbedTokenVerifyResponse(valid=False, reason="Invalid RS256 signature")
        elif alg == EmbedSigningAlgorithm.HS256.value:
            hmac_key = self._hmac_keys.get(kid)
            if hmac_key is None:
                return EmbedTokenVerifyResponse(valid=False, reason=f"Unknown HS256 key id '{kid}'")
            expected_sig = hmac.new(hmac_key, signing_input, hashlib.sha256).digest()
            if not hmac.compare_digest(expected_sig, provided_sig):
                return EmbedTokenVerifyResponse(valid=False, reason="Invalid HS256 signature")
        else:
            return EmbedTokenVerifyResponse(valid=False, reason=f"Unsupported signing algorithm '{alg}'")

        try:
            claims = EmbedJWTClaims.model_validate(payload)
        except Exception as exc:
            return EmbedTokenVerifyResponse(valid=False, reason=f"Invalid embed JWT claims: {exc}")

        if claims.iss != self._issuer or claims.aud != self._audience:
            return EmbedTokenVerifyResponse(valid=False, reason="Issuer or audience mismatch")
        if claims.contract != EMBED_JWT_CONTRACT:
            return EmbedTokenVerifyResponse(valid=False, reason="Embed JWT contract version mismatch")
        if claims.kid != kid:
            return EmbedTokenVerifyResponse(valid=False, reason="Header kid does not match claim kid")

        ttl = claims.exp - claims.iat
        if ttl <= 0 or ttl > MAX_EMBED_JWT_TTL_SECONDS:
            return EmbedTokenVerifyResponse(
                valid=False,
                reason=f"Embed JWT TTL ({ttl}s) violates strict <= {MAX_EMBED_JWT_TTL_SECONDS}s policy",
            )

        current_ts = int(time.time()) if now is None else now
        if current_ts >= claims.exp:
            return EmbedTokenVerifyResponse(valid=False, reason="Embed JWT has expired")

        if claims.rls.tenant_id != claims.tenant_id:
            return EmbedTokenVerifyResponse(valid=False, reason="RLS tenant_id binding mismatch")
        if expected_tenant_id is not None and claims.tenant_id != expected_tenant_id:
            return EmbedTokenVerifyResponse(valid=False, reason="Cross-tenant embed JWT rejected")
        if expected_dashboard_id is not None and claims.dashboard_id != expected_dashboard_id:
            return EmbedTokenVerifyResponse(valid=False, reason="Dashboard not permitted by embed JWT")
        if required_widget_id is not None and required_widget_id not in claims.allowed_widget_ids:
            return EmbedTokenVerifyResponse(valid=False, reason="Widget not in embed JWT allowlist")

        return EmbedTokenVerifyResponse(
            valid=True,
            claims=claims,
            reason=None,
            remaining_ttl_seconds=max(0, claims.exp - current_ts),
        )


class SQLiteFallbackStateStore:
    """Thread-safe SQLite store for schedules, idempotency, hash-chained audit logs, and widget cache."""

    def __init__(self, db_path: str = ":memory:") -> None:
        self._db_path = db_path
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            for ddl in ALL_SQLITE_DDL:
                self._conn.executescript(ddl)
            self._conn.commit()

    @property
    def connection(self) -> sqlite3.Connection:
        return self._conn

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _row_to_schedule(self, row: sqlite3.Row) -> ReportScheduleRecord:
        record_dict: dict[str, Any] = {
            "schedule_id": row["schedule_id"],
            "tenant_id": row["tenant_id"],
            "owner_id": row["owner_id"],
            "name": row["name"],
            "dashboard_id": row["dashboard_id"],
            "widget_ids": json.loads(row["widget_ids_json"]),
            "frequency": row["frequency"],
            "cron_expression": row["cron_expression"],
            "delivery_channel": row["delivery_channel"],
            "recipients": json.loads(row["recipients_json"]),
            "timezone": row["timezone"],
            "status": row["status"],
            "rls_workspace_id": row["rls_workspace_id"],
            "metadata": json.loads(row["metadata_json"]),
            "degraded_mode": bool(row["degraded_mode"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }
        return ReportScheduleRecord.model_validate(record_dict)

    def save_schedule(self, record: ReportScheduleRecord) -> ReportScheduleRecord:
        with self._lock:
            self._conn.execute(
                f"""
                INSERT OR REPLACE INTO {PRIMARY_TABLE_NAME} (
                    schedule_id, tenant_id, owner_id, name, dashboard_id, widget_ids_json,
                    frequency, cron_expression, delivery_channel, recipients_json, timezone,
                    status, rls_workspace_id, metadata_json, degraded_mode, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.schedule_id,
                    record.tenant_id,
                    record.owner_id,
                    record.name,
                    record.dashboard_id,
                    json.dumps(record.widget_ids),
                    record.frequency.value,
                    record.cron_expression,
                    record.delivery_channel.value,
                    json.dumps(record.recipients),
                    record.timezone,
                    record.status.value,
                    record.rls_workspace_id,
                    json.dumps(record.metadata),
                    1 if record.degraded_mode else 0,
                    record.created_at.isoformat(),
                    record.updated_at.isoformat(),
                ),
            )
            self._conn.commit()
        return record

    def get_schedule(self, schedule_id: str) -> ReportScheduleRecord | None:
        with self._lock:
            cursor = self._conn.execute(
                f"SELECT * FROM {PRIMARY_TABLE_NAME} WHERE schedule_id = ?",
                (schedule_id,),
            )
            row = cursor.fetchone()
            return self._row_to_schedule(row) if row is not None else None

    def list_schedules(self, tenant_id: str) -> list[ReportScheduleRecord]:
        with self._lock:
            cursor = self._conn.execute(
                f"SELECT * FROM {PRIMARY_TABLE_NAME} WHERE tenant_id = ? ORDER BY created_at DESC",
                (tenant_id,),
            )
            return [self._row_to_schedule(row) for row in cursor.fetchall()]

    def delete_schedule(self, schedule_id: str) -> bool:
        with self._lock:
            cursor = self._conn.execute(
                f"DELETE FROM {PRIMARY_TABLE_NAME} WHERE schedule_id = ?",
                (schedule_id,),
            )
            self._conn.commit()
            return cursor.rowcount > 0

    def count_schedules(self, tenant_id: str | None = None) -> int:
        with self._lock:
            if tenant_id is None:
                row = self._conn.execute(f"SELECT COUNT(*) AS cnt FROM {PRIMARY_TABLE_NAME}").fetchone()
            else:
                row = self._conn.execute(
                    f"SELECT COUNT(*) AS cnt FROM {PRIMARY_TABLE_NAME} WHERE tenant_id = ?",
                    (tenant_id,),
                ).fetchone()
            return int(row["cnt"]) if row is not None else 0

    def get_idempotency_record(
        self,
        *,
        tenant_id: str,
        scope: str,
        idempotency_key: str,
    ) -> tuple[str, int, dict[str, Any]] | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT request_hash, status_code, response_json
                FROM open_notion_idempotency_f23
                WHERE tenant_id = ? AND scope = ? AND idempotency_key = ?
                """,
                (tenant_id, scope, idempotency_key),
            ).fetchone()
            if row is None:
                return None
            return str(row["request_hash"]), int(row["status_code"]), json.loads(row["response_json"])

    def save_idempotency_record(
        self,
        *,
        tenant_id: str,
        scope: str,
        idempotency_key: str,
        request_hash: str,
        status_code: int,
        response_payload: dict[str, Any],
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO open_notion_idempotency_f23 (
                    tenant_id, scope, idempotency_key, request_hash, status_code, response_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    tenant_id,
                    scope,
                    idempotency_key,
                    request_hash,
                    status_code,
                    _canonical_json(response_payload),
                    utc_now().isoformat(),
                ),
            )
            self._conn.commit()

    def append_audit_entry(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        action: str,
        resource_id: str,
        payload: dict[str, Any],
    ) -> AuditEntry:
        with self._lock:
            last_row = self._conn.execute(
                "SELECT entry_hash FROM open_notion_audit_chain_f23 ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            prev_hash = str(last_row["entry_hash"]) if last_row is not None else GENESIS_HASH
            entry_id = f"aud_{uuid.uuid4().hex}"
            created_at = utc_now()
            created_iso = created_at.isoformat()
            payload_hash = compute_sha256_hex(_canonical_json(payload))
            chain_material = _canonical_json(
                {
                    "entry_id": entry_id,
                    "tenant_id": tenant_id,
                    "actor_id": actor_id,
                    "action": action,
                    "resource_id": resource_id,
                    "payload_hash": payload_hash,
                    "prev_hash": prev_hash,
                    "created_at": created_iso,
                }
            )
            entry_hash = compute_sha256_hex(chain_material)
            cursor = self._conn.execute(
                """
                INSERT INTO open_notion_audit_chain_f23 (
                    entry_id, tenant_id, actor_id, action, resource_id,
                    payload_hash, prev_hash, entry_hash, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry_id,
                    tenant_id,
                    actor_id,
                    action,
                    resource_id,
                    payload_hash,
                    prev_hash,
                    entry_hash,
                    created_iso,
                ),
            )
            self._conn.commit()
            seq = int(cursor.lastrowid or 0)
            return AuditEntry.model_validate(
                {
                    "seq": seq,
                    "entry_id": entry_id,
                    "tenant_id": tenant_id,
                    "actor_id": actor_id,
                    "action": action,
                    "resource_id": resource_id,
                    "payload_hash": payload_hash,
                    "prev_hash": prev_hash,
                    "entry_hash": entry_hash,
                    "created_at": created_at,
                }
            )

    def list_audit_entries(self, *, tenant_id: str | None = None, limit: int = 100) -> list[AuditEntry]:
        with self._lock:
            if tenant_id is None:
                rows = self._conn.execute(
                    "SELECT * FROM open_notion_audit_chain_f23 ORDER BY seq ASC LIMIT ?",
                    (limit,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM open_notion_audit_chain_f23 WHERE tenant_id = ? ORDER BY seq ASC LIMIT ?",
                    (tenant_id, limit),
                ).fetchall()
            return [
                AuditEntry.model_validate(
                    {
                        "seq": row["seq"],
                        "entry_id": row["entry_id"],
                        "tenant_id": row["tenant_id"],
                        "actor_id": row["actor_id"],
                        "action": row["action"],
                        "resource_id": row["resource_id"],
                        "payload_hash": row["payload_hash"],
                        "prev_hash": row["prev_hash"],
                        "entry_hash": row["entry_hash"],
                        "created_at": row["created_at"],
                    }
                )
                for row in rows
            ]

    def verify_audit_chain(self) -> AuditVerificationReport:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM open_notion_audit_chain_f23 ORDER BY seq ASC").fetchall()
            expected_prev = GENESIS_HASH
            verified = 0
            for row in rows:
                seq = int(row["seq"])
                if str(row["prev_hash"]) != expected_prev:
                    return AuditVerificationReport(
                        valid=False,
                        total_entries=len(rows),
                        verified_entries=verified,
                        broken_at_seq=seq,
                        reason=f"prev_hash mismatch at seq {seq}",
                        head_hash=expected_prev,
                    )
                chain_material = _canonical_json(
                    {
                        "entry_id": str(row["entry_id"]),
                        "tenant_id": str(row["tenant_id"]),
                        "actor_id": str(row["actor_id"]),
                        "action": str(row["action"]),
                        "resource_id": str(row["resource_id"]),
                        "payload_hash": str(row["payload_hash"]),
                        "prev_hash": str(row["prev_hash"]),
                        "created_at": str(row["created_at"]),
                    }
                )
                expected_hash = compute_sha256_hex(chain_material)
                if str(row["entry_hash"]) != expected_hash:
                    return AuditVerificationReport(
                        valid=False,
                        total_entries=len(rows),
                        verified_entries=verified,
                        broken_at_seq=seq,
                        reason=f"entry_hash tamper detected at seq {seq}",
                        head_hash=expected_prev,
                    )
                expected_prev = expected_hash
                verified += 1
            return AuditVerificationReport(
                valid=True,
                total_entries=len(rows),
                verified_entries=verified,
                broken_at_seq=None,
                reason=None,
                head_hash=expected_prev,
            )

    def put_cached_widget(
        self,
        *,
        tenant_id: str,
        dashboard_id: str,
        widget_id: str,
        widget_type: WidgetType,
        payload: dict[str, Any],
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO open_notion_widget_cache_f23 (
                    tenant_id, dashboard_id, widget_id, widget_type, payload_json, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    tenant_id,
                    dashboard_id,
                    widget_id,
                    widget_type.value,
                    _canonical_json(payload),
                    utc_now().isoformat(),
                ),
            )
            self._conn.commit()

    def get_cached_widget(
        self,
        *,
        tenant_id: str,
        dashboard_id: str,
        widget_id: str,
    ) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT payload_json
                FROM open_notion_widget_cache_f23
                WHERE tenant_id = ? AND dashboard_id = ? AND widget_id = ?
                """,
                (tenant_id, dashboard_id, widget_id),
            ).fetchone()
            if row is None:
                return None
            return dict(json.loads(row["payload_json"]))


class R37BIEngineAdapter:
    """Thin adapter interfacing with the R37 BI executive analytics engine."""

    def __init__(self, *, initial_status: EngineHealthStatus = EngineHealthStatus.HEALTHY) -> None:
        self._status = initial_status
        self._synced_schedules: dict[str, ReportScheduleRecord] = {}

    def set_health_status(self, status: EngineHealthStatus) -> None:
        self._status = status

    def health_check(self) -> EngineHealthStatus:
        return self._status

    def sync_schedule(self, record: ReportScheduleRecord) -> bool:
        if self._status == EngineHealthStatus.UNAVAILABLE:
            return False
        self._synced_schedules[record.schedule_id] = record
        return True

    def render_widget(
        self,
        *,
        tenant_id: str,
        dashboard_id: str,
        widget_id: str,
        widget_type: WidgetType,
        rls: TenantRLSFilter,
        filters: dict[str, Any],
    ) -> dict[str, Any]:
        if self._status == EngineHealthStatus.UNAVAILABLE:
            raise RuntimeError("R37 BI engine is currently unavailable")

        seed = int(hashlib.sha256(f"{tenant_id}:{dashboard_id}:{widget_id}".encode()).hexdigest()[:8], 16)
        base_value = round(1000.0 + (seed % 9000) / 10.0, 2)

        if widget_type == WidgetType.TIME_SERIES:
            series = [
                {"bucket": f"2026-12-{day:02d}", "value": round(base_value + day * 12.5, 2)} for day in range(1, 8)
            ]
            body: dict[str, Any] = {"series": series, "unit": "USD"}
        elif widget_type == WidgetType.FUNNEL:
            body = {
                "steps": [
                    {"name": "Visited", "count": 10000},
                    {"name": "Activated", "count": 6200},
                    {"name": "Converted", "count": 2150},
                ]
            }
        elif widget_type == WidgetType.COHORT_TABLE:
            body = {
                "cohorts": [
                    {"cohort": "2026-W48", "retention_pct": [100.0, 64.2, 51.8]},
                    {"cohort": "2026-W49", "retention_pct": [100.0, 68.5, 55.1]},
                ]
            }
        elif widget_type == WidgetType.EXECUTIVE_SUMMARY:
            body = {
                "arr_usd": round(base_value * 100.0, 2),
                "net_retention_pct": 118.4,
                "active_workspaces": 42 + (seed % 20),
            }
        else:
            body = {"metric": "net_revenue", "value": base_value, "delta_pct": 6.4}

        return {
            "engine": "r37_bi_engine",
            "tenant_id": tenant_id,
            "dashboard_id": dashboard_id,
            "widget_id": widget_id,
            "widget_type": widget_type.value,
            "rls_applied": rls.row_filter_expression,
            "filters_applied": filters,
            "result": body,
        }
