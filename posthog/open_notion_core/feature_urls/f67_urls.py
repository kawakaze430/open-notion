"""Isolated DRF & roadmap slug routes for R07-F67."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f67_cohort_replay_playlist import CohortReplayPlaylistView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f67/cohort-replay-playlist/?$", CohortReplayPlaylistView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/f67/cohort-replay-playlist/(?P<record_id>[^/]+)/?$", CohortReplayPlaylistView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/cohort-scoped-replay-playlist-friction-digest/?$", CohortReplayPlaylistView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/cohort-scoped-replay-playlist-friction-digest/(?P<record_id>[^/]+)/?$",
        CohortReplayPlaylistView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
]
