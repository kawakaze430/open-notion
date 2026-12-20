"""Isolated DRF & roadmap slug routes for R07-F23."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f23_embedded_analytics_bi import EmbeddedAnalyticsBiView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f23/embedded-analytics/?$",
        EmbeddedAnalyticsBiView.as_view(),
        name="r07-f23-list",
    ),
    re_path(
        r"^api/v2/open_notion/f23/embedded-analytics/(?P<record_id>[^/]+)/?$",
        EmbeddedAnalyticsBiView.as_view(),
        name="r07-f23-detail",
    ),
    re_path(
        r"^api/v2/open_notion/r37-embedded-analytics-executive-dashboards/?$",
        EmbeddedAnalyticsBiView.as_view(),
        name="r07-f23-slug-list",
    ),
    re_path(
        r"^api/v2/open_notion/r37-embedded-analytics-executive-dashboards/(?P<record_id>[^/]+)/?$",
        EmbeddedAnalyticsBiView.as_view(),
        name="r07-f23-slug-detail",
    ),
]
