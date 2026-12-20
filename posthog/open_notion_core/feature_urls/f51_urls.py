"""Isolated DRF & roadmap slug routes for R07-F51."""

from __future__ import annotations

from django.urls import path

from posthog.open_notion_core.features.f51_loaf_memory_replay import LoafMemoryReplayView

urlpatterns = [
    path(
        "api/v2/open_notion/f51/loaf-memory-replay/", LoafMemoryReplayView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/f51/loaf-memory-replay/<str:record_id>/", LoafMemoryReplayView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/main-thread-long-task-memory-leak-replay/", LoafMemoryReplayView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/main-thread-long-task-memory-leak-replay/<str:record_id>/", LoafMemoryReplayView.as_view()
    ),  # nosemgrep: api-route-path-underscore
]
