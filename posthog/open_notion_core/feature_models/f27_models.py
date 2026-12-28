"""Isolated Layer 1 Django ORM model for R07-F27."""

from __future__ import annotations

from django.db import models

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF27EnterpriseScimSyncState(OpenNotionFeatureStateBase):
    """R07-F27: SSO (SAML/OIDC), SCIM & Immutable Audit Log persistent state."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_enterprise_scim_sync_f27"
        indexes = [
            models.Index(fields=["tenant_id", "is_deleted", "created_at"], name="idx_on_f27_tenant_del_ts"),
            models.Index(fields=["tenant_id", "idempotency_key"], name="idx_on_f27_tenant_idem"),
        ]
