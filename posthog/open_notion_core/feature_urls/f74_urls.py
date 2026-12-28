"""Isolated DRF & roadmap slug routes for R07-F74."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f74_customer_sla_uptime_feed import CustomerSlaUptimeFeedView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f74/customer-sla-uptime-feed/?$", CustomerSlaUptimeFeedView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/f74/customer-sla-uptime-feed/(?P<record_id>[^/]+)/?$", CustomerSlaUptimeFeedView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/customer-facing-sla-uptime-telemetry-feed/?$", CustomerSlaUptimeFeedView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/customer-facing-sla-uptime-telemetry-feed/(?P<record_id>[^/]+)/?$",
        CustomerSlaUptimeFeedView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
]
