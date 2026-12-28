"""Isolated DRF & roadmap slug routes for R07-F49."""

from __future__ import annotations

from django.urls import path

from posthog.open_notion_core.features.f49_revenue_error_prioritizer import RevenueErrorPrioritizerView

urlpatterns = [
    path(
        "api/v2/open_notion/f49/revenue-error-prioritizer/", RevenueErrorPrioritizerView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/f49/revenue-error-prioritizer/<str:record_id>/", RevenueErrorPrioritizerView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/revenue-impact-error-prioritizer/", RevenueErrorPrioritizerView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/revenue-impact-error-prioritizer/<str:record_id>/", RevenueErrorPrioritizerView.as_view()
    ),  # nosemgrep: api-route-path-underscore
]
