"""Isolated Layer 1 Django ORM model for R07-F51."""

from __future__ import annotations

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF51LoafMemoryReplay(OpenNotionFeatureStateBase):
    """R07-F51: Main-Thread Long-Task & Memory-Leak Replay records."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_loaf_memory_replays_f51"
