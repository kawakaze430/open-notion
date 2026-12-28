"""Isolated DRF & roadmap slug routes for R07-F56."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f56_historical_event_backfill import HistoricalEventBackfillView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f56/historical-backfill/?$", HistoricalEventBackfillView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/f56/historical-backfill/(?P<record_id>[^/]+)/?$", HistoricalEventBackfillView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/zero-downtime-historical-event-backfill/?$", HistoricalEventBackfillView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/zero-downtime-historical-event-backfill/(?P<record_id>[^/]+)/?$",
        HistoricalEventBackfillView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
]
