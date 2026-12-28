"""Isolated DRF & roadmap slug routes for R07-F43."""

from __future__ import annotations

from django.urls import path

from posthog.open_notion_core.features.f43_handoff_context_flamegraph import HandoffContextFlamegraphView

urlpatterns = [
    path(
        "api/v2/open_notion/f43/handoff-flamegraph/", HandoffContextFlamegraphView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/f43/handoff-flamegraph/<str:record_id>/", HandoffContextFlamegraphView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/multi-agent-handoff-context-bloat-flamegraph/", HandoffContextFlamegraphView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/multi-agent-handoff-context-bloat-flamegraph/<str:record_id>/",
        HandoffContextFlamegraphView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
]
