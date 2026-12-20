"""Isolated DRF & roadmap slug routes for R07-F78."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f78_telemetry_cost_cardinality_guard import TelemetryCostCardinalityGuardView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f78/telemetry-cost-guard/?$", TelemetryCostCardinalityGuardView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/f78/telemetry-cost-guard/(?P<record_id>[^/]+)/?$",
        TelemetryCostCardinalityGuardView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/autonomous-telemetry-cost-cardinality-guard/?$",
        TelemetryCostCardinalityGuardView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/autonomous-telemetry-cost-cardinality-guard/(?P<record_id>[^/]+)/?$",
        TelemetryCostCardinalityGuardView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
]
