"""Isolated DRF & roadmap slug routes for R07-F59."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f59_health_gated_flag_rollouts import HealthGatedFlagRolloutsView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f59/progressive-rollouts/?$", HealthGatedFlagRolloutsView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/f59/progressive-rollouts/(?P<record_id>[^/]+)/?$", HealthGatedFlagRolloutsView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/health-gated-progressive-flag-rollouts/?$", HealthGatedFlagRolloutsView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/health-gated-progressive-flag-rollouts/(?P<record_id>[^/]+)/?$",
        HealthGatedFlagRolloutsView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
]
