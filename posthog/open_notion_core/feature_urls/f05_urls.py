"""Isolated DRF & roadmap slug routes for R07-F05."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f05_session_frustration import AiSessionReplayFrustrationSummaryView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f05/frustration-summaries/?$",
        AiSessionReplayFrustrationSummaryView.as_view(),
        name="r07-f05-list",
    ),
    re_path(
        r"^api/v2/open_notion/f05/frustration-summaries/(?P<record_id>[^/]+)/?$",
        AiSessionReplayFrustrationSummaryView.as_view(),
        name="r07-f05-detail",
    ),
    re_path(
        r"^api/v2/open_notion/ai-session-replay-frustration-summary/?$",
        AiSessionReplayFrustrationSummaryView.as_view(),
        name="r07-f05-slug-list",
    ),
    re_path(
        r"^api/v2/open_notion/ai-session-replay-frustration-summary/(?P<record_id>[^/]+)/?$",
        AiSessionReplayFrustrationSummaryView.as_view(),
        name="r07-f05-slug-detail",
    ),
]
