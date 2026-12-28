"""Isolated Layer 1 Django ORM model for R07-F29."""

from __future__ import annotations

from django.db import models

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF29AudioMediaSessionState(OpenNotionFeatureStateBase):
    """R07-F29: R02 Multilingual TTS & R10 Voice Command Mode persistent state."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_audio_media_sessions_f29"
        indexes = [
            models.Index(fields=["tenant_id", "is_deleted", "created_at"], name="idx_on_f29_tenant_del_ts"),
            models.Index(fields=["tenant_id", "idempotency_key"], name="idx_on_f29_tenant_idem"),
        ]
