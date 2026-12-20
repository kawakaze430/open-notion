"""Isolated Layer 1 Django ORM model for R07-F35."""

from __future__ import annotations

from django.db import models

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF35AutonomousAgentRun(OpenNotionFeatureStateBase):
    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_autonomous_agent_runs_f35"
        indexes = [
            models.Index(fields=["tenant_id", "is_deleted", "-created_at"]),
            models.Index(fields=["tenant_id", "idempotency_key"]),
        ]
