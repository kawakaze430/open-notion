"""Isolated Layer 1 Django ORM model for R07-F63."""

from __future__ import annotations

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF63VoiceAgentMosSynchronizer(OpenNotionFeatureStateBase):
    """R07-F63: Voice-Agent Interruption & MOS Synchronizer records."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_voice_agent_mos_synchronizers_f63"
