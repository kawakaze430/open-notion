"""Isolated DRF & roadmap slug routes for R07-F48."""

from __future__ import annotations

from django.urls import path

from posthog.open_notion_core.features.f48_replay_to_playwright import ReplayToPlaywrightView

urlpatterns = [
    path(
        "api/v2/open_notion/f48/replay-to-playwright/", ReplayToPlaywrightView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/f48/replay-to-playwright/<str:record_id>/", ReplayToPlaywrightView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/replay-to-playwright-test-synthesizer/", ReplayToPlaywrightView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/replay-to-playwright-test-synthesizer/<str:record_id>/", ReplayToPlaywrightView.as_view()
    ),  # nosemgrep: api-route-path-underscore
]
