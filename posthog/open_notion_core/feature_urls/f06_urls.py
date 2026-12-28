"""Isolated DRF & roadmap slug routes for R07-F06."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f06_edge_feature_flags import EdgeEvaluatedFeatureFlagsView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f06/feature-flags/?$", EdgeEvaluatedFeatureFlagsView.as_view(), name="r07-f06-list"
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/f06/feature-flags/(?P<record_id>[^/]+)/?$",
        EdgeEvaluatedFeatureFlagsView.as_view(),
        name="r07-f06-detail",
    ),
    re_path(
        r"^api/v2/open_notion/edge-evaluated-feature-flags/?$",
        EdgeEvaluatedFeatureFlagsView.as_view(),
        name="r07-f06-slug-list",
    ),
    re_path(
        r"^api/v2/open_notion/edge-evaluated-feature-flags/(?P<record_id>[^/]+)/?$",
        EdgeEvaluatedFeatureFlagsView.as_view(),
        name="r07-f06-slug-detail",
    ),
]
