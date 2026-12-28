"""Isolated DRF & roadmap slug routes for R07-F15."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f15_ci_quality_suite import AutomatedContractLoadRegressionCiSuiteView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f15/ci-quality/?$",
        AutomatedContractLoadRegressionCiSuiteView.as_view(),
        name="r07-f15-list",
    ),
    re_path(
        r"^api/v2/open_notion/f15/ci-quality/(?P<record_id>[^/]+)/?$",
        AutomatedContractLoadRegressionCiSuiteView.as_view(),
        name="r07-f15-detail",
    ),
    re_path(
        r"^api/v2/open_notion/automated-contract-load-regression-ci-suite/?$",
        AutomatedContractLoadRegressionCiSuiteView.as_view(),
        name="r07-f15-slug-list",
    ),
    re_path(
        r"^api/v2/open_notion/automated-contract-load-regression-ci-suite/(?P<record_id>[^/]+)/?$",
        AutomatedContractLoadRegressionCiSuiteView.as_view(),
        name="r07-f15-slug-detail",
    ),
]
