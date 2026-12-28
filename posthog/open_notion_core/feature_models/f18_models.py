"""Isolated Layer 1 Django ORM model for R07-F18."""

from __future__ import annotations

from django.db import models

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF18SecurityVaultState(OpenNotionFeatureStateBase):
    """R07-F18: R08 Zero-Knowledge E2EE Sensitive Vault Mode persistent state."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_security_audit_ledger_f18"
        indexes = [
            models.Index(fields=["tenant_id", "is_deleted", "created_at"], name="idx_on_f18_tenant_del_ts"),
            models.Index(fields=["tenant_id", "idempotency_key"], name="idx_on_f18_tenant_idem"),
        ]
