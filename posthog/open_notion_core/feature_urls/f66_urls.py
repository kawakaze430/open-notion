"""Isolated DRF & roadmap slug routes for R07-F66."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f66_plg_activation_discovery import PlgActivationDiscoveryView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f66/plg-activation-discovery/?$", PlgActivationDiscoveryView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/f66/plg-activation-discovery/(?P<record_id>[^/]+)/?$",
        PlgActivationDiscoveryView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/plg-activation-milestone-auto-discovery/?$", PlgActivationDiscoveryView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/plg-activation-milestone-auto-discovery/(?P<record_id>[^/]+)/?$",
        PlgActivationDiscoveryView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
]
