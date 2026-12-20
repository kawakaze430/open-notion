"""Isolated DRF & roadmap slug routes for R07-F55."""

from __future__ import annotations

from django.urls import path

from posthog.open_notion_core.features.f55_hogql_cost_governor import HogqlCostGovernorView

urlpatterns = [
    path(
        "api/v2/open_notion/f55/hogql-cost-governor/", HogqlCostGovernorView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/f55/hogql-cost-governor/<str:record_id>/", HogqlCostGovernorView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/hogql-cost-governor-partition-advisor/", HogqlCostGovernorView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/hogql-cost-governor-partition-advisor/<str:record_id>/", HogqlCostGovernorView.as_view()
    ),  # nosemgrep: api-route-path-underscore
]
