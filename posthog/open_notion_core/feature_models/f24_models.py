"""Isolated Layer 1 Django ORM model for R07-F24."""

from __future__ import annotations

from django.db import models

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF24DocumentExportJobState(OpenNotionFeatureStateBase):
    """R07-F24: R01 Deterministic PDF & Branded Report Export persistent state."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_document_export_jobs_f24"
        indexes = [
            models.Index(fields=["tenant_id", "is_deleted", "created_at"], name="idx_on_f24_tenant_del_ts"),
            models.Index(fields=["tenant_id", "idempotency_key"], name="idx_on_f24_tenant_idem"),
        ]
