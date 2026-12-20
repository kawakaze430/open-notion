"""Isolated DRF & roadmap slug routes for R07-F50."""

from __future__ import annotations

from django.urls import path

from posthog.open_notion_core.features.f50_network_waterfall_profiler import NetworkWaterfallProfilerView

urlpatterns = [
    path(
        "api/v2/open_notion/f50/network-waterfall/", NetworkWaterfallProfilerView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/f50/network-waterfall/<str:record_id>/", NetworkWaterfallProfilerView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/network-waterfall-graphql-trpc-profiler/", NetworkWaterfallProfilerView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/network-waterfall-graphql-trpc-profiler/<str:record_id>/",
        NetworkWaterfallProfilerView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
]
