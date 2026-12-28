"""Isolated DRF & roadmap slug routes for R07-F73."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f73_synthetic_event_stream_generator import SyntheticEventStreamGeneratorView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f73/synthetic-event-stream/?$", SyntheticEventStreamGeneratorView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/f73/synthetic-event-stream/(?P<record_id>[^/]+)/?$",
        SyntheticEventStreamGeneratorView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/pii-safe-synthetic-event-stream-generator/?$", SyntheticEventStreamGeneratorView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/pii-safe-synthetic-event-stream-generator/(?P<record_id>[^/]+)/?$",
        SyntheticEventStreamGeneratorView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
]
