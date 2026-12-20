"""Isolated Layer 1 Django ORM model for R07-F30."""

from __future__ import annotations

from django.db import models

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF30OcrExtractionJobState(OpenNotionFeatureStateBase):
    """R07-F30: R34 Neural OCR & R43 Attachment Ingestion persistent state."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_ocr_extraction_jobs_f30"
        indexes = [
            models.Index(fields=["tenant_id", "is_deleted", "created_at"], name="idx_on_f30_tenant_del_ts"),
            models.Index(fields=["tenant_id", "idempotency_key"], name="idx_on_f30_tenant_idem"),
        ]
