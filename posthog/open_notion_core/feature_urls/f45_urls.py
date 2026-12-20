"""Isolated DRF & roadmap slug routes for R07-F45."""

from __future__ import annotations

from django.urls import path

from posthog.open_notion_core.features.f45_materialized_funnels import MaterializedFunnelsView

urlpatterns = [
    path(
        "api/v2/open_notion/f45/materialized-funnels/", MaterializedFunnelsView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/f45/materialized-funnels/<str:record_id>/", MaterializedFunnelsView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/sub-second-clickhouse-materialized-funnels/", MaterializedFunnelsView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/sub-second-clickhouse-materialized-funnels/<str:record_id>/",
        MaterializedFunnelsView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
]
