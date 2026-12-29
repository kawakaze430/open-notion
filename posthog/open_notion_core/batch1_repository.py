"""Live Django ORM repository for Open-Notion feature state tables.

ZERO volatile in-memory adapters: every read, keyset cursor pagination query,
write, optimistic-lock update, and soft-delete executes directly against Django ORM / SQL
tables with strict tenant_id scoping.
"""

from __future__ import annotations

import json
import math
import uuid
import base64
from datetime import datetime
from typing import Any, Generic, TypeVar

from django.db import transaction
from django.db.models import Q
from django.utils import timezone

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase

TModel = TypeVar("TModel", bound=OpenNotionFeatureStateBase)


class VersionConflictError(Exception):
    """Raised when optimistic locking expected_version does not match current row version."""

    def __init__(self, expected_version: int, actual_version: int) -> None:
        super().__init__(f"Version conflict: expected {expected_version}, found {actual_version}.")
        self.expected_version = expected_version
        self.actual_version = actual_version


def encode_cursor(created_at_iso: str, record_id: str) -> str:
    raw = json.dumps({"ts": created_at_iso, "id": record_id}, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii")


def decode_cursor(cursor: str) -> tuple[datetime, str]:
    try:
        if len(cursor) > 512:
            raise ValueError("Oversized cursor.")
        padded = cursor + "=" * (-len(cursor) % 4)
        data = json.loads(base64.b64decode(padded.encode("ascii"), altchars=b"-_", validate=True).decode("utf-8"))
        if not isinstance(data, dict) or "ts" not in data or "id" not in data:
            raise ValueError("Invalid cursor structure.")
        ts = datetime.fromisoformat(str(data["ts"]))
        rec_id = str(data["id"]).strip()
        if timezone.is_naive(ts) or not 1 < ts.year < 9999 or str(uuid.UUID(rec_id)) != rec_id:
            raise ValueError("Empty cursor id.")
        return ts, rec_id
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError("Invalid pagination cursor.") from exc


def _extract_normalized_columns(
    payload_json: dict[str, Any],
    *,
    extra_fields: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Derive normalized, indexed SQL columns from domain payload_json or explicit overrides."""
    extra = extra_fields or {}
    domain_ref = str(
        extra.get("domain_ref")
        or payload_json.get("trace_id")
        or payload_json.get("flag_key")
        or payload_json.get("session_id")
        or payload_json.get("region")
        or payload_json.get("feature_id")
        or payload_json.get("query_sha256")
        or payload_json.get("entity_id")
        or payload_json.get("slug")
        or ""
    )
    actor_id = extra.get("actor_id")
    if not isinstance(actor_id, str) or not actor_id.strip() or len(actor_id) > 128 or len(domain_ref) > 128:
        raise ValueError("Expected a trusted actor and bounded domain reference.")
    raw_risk = (
        extra.get("risk_score")
        if "risk_score" in extra
        else payload_json.get(
            "risk_score",
            payload_json.get(
                "bot_score",
                payload_json.get(
                    "confidence_score",
                    payload_json.get("frustration_score", payload_json.get("estimated_scan_gb", 0.0)),
                ),
            ),
        )
    )
    if not isinstance(raw_risk, (int, float)) or isinstance(raw_risk, bool) or not math.isfinite(raw_risk):
        raise ValueError("Risk score must be finite.")
    risk_score = round(float(raw_risk), 4)
    raw_cost = (
        extra.get("cost_usd_micros")
        if "cost_usd_micros" in extra
        else payload_json.get("cost_usd_micros", payload_json.get("total_cost_usd_micros", 0))
    )
    if type(raw_cost) is not int or not 0 <= raw_cost < 2**63:
        raise ValueError("Cost must be a nonnegative 64-bit integer.")
    cost_usd_micros = raw_cost
    return {
        "domain_ref": domain_ref,
        "actor_id": actor_id,
        "risk_score": risk_score,
        "cost_usd_micros": cost_usd_micros,
    }


class Batch1Repository(Generic[TModel]):
    """Tenant-scoped live Django ORM repository with optimistic locking, cursor pagination, and soft-delete."""

    def __init__(self, model_cls: type[TModel]) -> None:
        self._model = model_cls

    @staticmethod
    def _serialize(obj: OpenNotionFeatureStateBase) -> dict[str, Any]:
        return {
            "id": str(obj.id),
            "tenant_id": obj.tenant_id,
            "status": obj.status,
            "domain_ref": getattr(obj, "domain_ref", ""),
            "actor_id": getattr(obj, "actor_id", ""),
            "risk_score": round(float(getattr(obj, "risk_score", 0.0)), 4),
            "cost_usd_micros": int(getattr(obj, "cost_usd_micros", 0)),
            "payload_json": dict(obj.payload_json or {}),
            "audit_checksum": obj.audit_checksum,
            "latency_ms": round(float(obj.latency_ms), 3),
            "version": int(obj.version),
            "created_at": obj.created_at.isoformat(),
            "updated_at": obj.updated_at.isoformat(),
        }

    def list_for_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(int(limit), 200))
        qs = self._model._default_manager.filter(tenant_id=tenant_id, is_deleted=False).order_by("-created_at", "-id")[
            :safe_limit
        ]
        return [self._serialize(row) for row in qs]

    def list_for_tenant_cursor(
        self,
        tenant_id: str,
        *,
        limit: int = 50,
        cursor: str | None = None,
    ) -> tuple[list[dict[str, Any]], str | None]:
        """Keyset cursor pagination ordered by (-created_at, -id)."""
        safe_limit = max(1, min(int(limit), 200))
        qs = self._model._default_manager.filter(tenant_id=tenant_id, is_deleted=False)
        if cursor:
            cursor_ts, cursor_id = decode_cursor(cursor)
            qs = qs.filter(Q(created_at__lt=cursor_ts) | (Q(created_at=cursor_ts) & Q(id__lt=cursor_id)))
        rows = list(qs.order_by("-created_at", "-id")[: safe_limit + 1])
        has_more = len(rows) > safe_limit
        page = rows[:safe_limit]
        items = [self._serialize(row) for row in page]
        next_cursor = encode_cursor(items[-1]["created_at"], items[-1]["id"]) if has_more and items else None
        return items, next_cursor

    def get_for_tenant(self, tenant_id: str, record_id: str) -> dict[str, Any] | None:
        row = self._model._default_manager.filter(tenant_id=tenant_id, id=record_id, is_deleted=False).first()
        return self._serialize(row) if row is not None else None

    def create_record(
        self,
        *,
        tenant_id: str,
        idempotency_key: str | None,
        status: str,
        payload_json: dict[str, Any],
        audit_checksum: str,
        latency_ms: float,
        extra_fields: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        norm = _extract_normalized_columns(payload_json, extra_fields=extra_fields)
        row = self._model._default_manager.create(
            domain_ref=norm["domain_ref"],
            actor_id=norm["actor_id"],
            risk_score=norm["risk_score"],
            cost_usd_micros=norm["cost_usd_micros"],
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            status=status,
            payload_json=payload_json,
            audit_checksum=audit_checksum,
            latency_ms=max(0.0, float(latency_ms)),
            version=1,
            is_deleted=False,
        )
        return self._serialize(row)

    def update_record(
        self,
        *,
        tenant_id: str,
        record_id: str,
        expected_version: int,
        status: str,
        payload_json: dict[str, Any],
        audit_checksum: str,
        latency_ms: float,
        extra_fields: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        with transaction.atomic():
            row = (
                self._model._default_manager.select_for_update()
                .filter(tenant_id=tenant_id, id=record_id, is_deleted=False)
                .first()
            )
            if row is None:
                raise KeyError(f"Record {record_id} not found for tenant {tenant_id}.")
            if type(expected_version) is not int or row.version != expected_version:
                raise VersionConflictError(expected_version=int(expected_version), actual_version=int(row.version))
            norm = _extract_normalized_columns(payload_json, extra_fields=extra_fields)
            row.status = status
            row.domain_ref = norm["domain_ref"]
            row.actor_id = norm["actor_id"]
            row.risk_score = norm["risk_score"]
            row.cost_usd_micros = norm["cost_usd_micros"]
            row.payload_json = payload_json
            row.audit_checksum = audit_checksum
            row.latency_ms = max(0.0, float(latency_ms))
            row.version = int(row.version) + 1
            row.save(
                update_fields=[
                    "status",
                    "domain_ref",
                    "actor_id",
                    "risk_score",
                    "cost_usd_micros",
                    "payload_json",
                    "audit_checksum",
                    "latency_ms",
                    "version",
                    "updated_at",
                ]
            )
            return self._serialize(row)

    def soft_delete(self, tenant_id: str, record_id: str, *, expected_version: int) -> bool:
        with transaction.atomic():
            row = (
                self._model._default_manager.select_for_update()
                .filter(tenant_id=tenant_id, id=record_id, is_deleted=False)
                .first()
            )
            if row is None:
                return False
            if type(expected_version) is not int or row.version != expected_version:
                raise VersionConflictError(expected_version, row.version)
            row.is_deleted = True
            row.status = "deleted"
            row.version += 1
            row.save(update_fields=["is_deleted", "status", "version", "updated_at"])
            return True
