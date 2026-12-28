"""Isolated DRF & roadmap slug routes for R07-F46."""

from __future__ import annotations

from django.urls import path

from posthog.open_notion_core.features.f46_journey_sankey_finder import JourneySankeyFinderView

urlpatterns = [
    path(
        "api/v2/open_notion/f46/journey-sankey/", JourneySankeyFinderView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/f46/journey-sankey/<str:record_id>/", JourneySankeyFinderView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/live-journey-sankey-dead-end-path-finder/", JourneySankeyFinderView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/live-journey-sankey-dead-end-path-finder/<str:record_id>/",
        JourneySankeyFinderView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
]
