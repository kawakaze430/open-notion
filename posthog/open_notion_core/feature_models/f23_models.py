"""Isolated Layer 1 Django ORM model for R07-F23."""

from __future__ import annotations

from django.db import models

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF23ReportScheduleState(OpenNotionFeatureStateBase):
    """R07-F23: R37 Embedded Analytics & Executive Dashboards persistent state."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_report_schedules_f23"
        indexes = [
            models.Index(fields=["tenant_id", "is_deleted", "created_at"], name="idx_on_f23_tenant_del_ts"),
            models.Index(fields=["tenant_id", "idempotency_key"], name="idx_on_f23_tenant_idem"),
        ]
