"""Isolated DRF & roadmap slug routes for R07-F72."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f72_release_regression_scorecard import ReleaseRegressionScorecardView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f72/release-regression-scorecard/?$", ReleaseRegressionScorecardView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/f72/release-regression-scorecard/(?P<record_id>[^/]+)/?$",
        ReleaseRegressionScorecardView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/automated-release-version-regression-scorecard/?$",
        ReleaseRegressionScorecardView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/automated-release-version-regression-scorecard/(?P<record_id>[^/]+)/?$",
        ReleaseRegressionScorecardView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
]
