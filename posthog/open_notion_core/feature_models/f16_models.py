"""Isolated Layer 1 Django ORM model for R07-F16."""

from __future__ import annotations

from django.db import models

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF16ApiKeyGrantState(OpenNotionFeatureStateBase):
    """R07-F16: Frozen v1.0 OpenAPI/gRPC & Typed Client SDKs persistent state."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_api_key_grants_f16"
        indexes = [
            models.Index(fields=["tenant_id", "is_deleted", "created_at"], name="idx_on_f16_tenant_del_ts"),
            models.Index(fields=["tenant_id", "idempotency_key"], name="idx_on_f16_tenant_idem"),
        ]
