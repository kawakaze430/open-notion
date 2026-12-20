"""Isolated Layer 1 Django ORM model for R07-F67."""

from __future__ import annotations

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF67CohortReplayPlaylist(OpenNotionFeatureStateBase):
    """R07-F67: Cohort-Scoped Replay Playlist & Friction Digest records."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_cohort_replay_playlists_f67"
