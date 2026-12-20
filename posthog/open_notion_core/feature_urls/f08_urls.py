"""Isolated DRF & roadmap slug routes for R07-F08."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f08_usage_billing_pipeline import UsageMeteringBillingPipelineView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f08/usage-billing/?$",
        UsageMeteringBillingPipelineView.as_view(),
        name="r07-f08-list",
    ),
    re_path(
        r"^api/v2/open_notion/f08/usage-billing/(?P<record_id>[^/]+)/?$",
        UsageMeteringBillingPipelineView.as_view(),
        name="r07-f08-detail",
    ),
    re_path(
        r"^api/v2/open_notion/usage-metering-billing-pipeline/?$",
        UsageMeteringBillingPipelineView.as_view(),
        name="r07-f08-slug-list",
    ),
    re_path(
        r"^api/v2/open_notion/usage-metering-billing-pipeline/(?P<record_id>[^/]+)/?$",
        UsageMeteringBillingPipelineView.as_view(),
        name="r07-f08-slug-detail",
    ),
]
