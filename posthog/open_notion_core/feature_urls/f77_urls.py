"""Isolated DRF & roadmap slug routes for R07-F77."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f77_funnel_ltv_revenue_attribution import FunnelLtvRevenueAttributionView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f77/funnel-ltv-attribution/?$", FunnelLtvRevenueAttributionView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/f77/funnel-ltv-attribution/(?P<record_id>[^/]+)/?$",
        FunnelLtvRevenueAttributionView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/funnel-to-ltv-cohort-revenue-attribution/?$", FunnelLtvRevenueAttributionView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/funnel-to-ltv-cohort-revenue-attribution/(?P<record_id>[^/]+)/?$",
        FunnelLtvRevenueAttributionView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
]
