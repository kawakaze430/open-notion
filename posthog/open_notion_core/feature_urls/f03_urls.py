"""Isolated DRF & roadmap slug routes for R07-F03."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f03_finops_margin import PerTenantAiCostMarginFinOpsView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f03/finops/?$",
        PerTenantAiCostMarginFinOpsView.as_view(),
        name="r07-f03-list",
    ),
    re_path(
        r"^api/v2/open_notion/f03/finops/(?P<record_id>[^/]+)/?$",
        PerTenantAiCostMarginFinOpsView.as_view(),
        name="r07-f03-detail",
    ),
    re_path(
        r"^api/v2/open_notion/per-tenant-ai-cost-margin-finops/?$",
        PerTenantAiCostMarginFinOpsView.as_view(),
        name="r07-f03-slug-list",
    ),
    re_path(
        r"^api/v2/open_notion/per-tenant-ai-cost-margin-finops/(?P<record_id>[^/]+)/?$",
        PerTenantAiCostMarginFinOpsView.as_view(),
        name="r07-f03-slug-detail",
    ),
]
