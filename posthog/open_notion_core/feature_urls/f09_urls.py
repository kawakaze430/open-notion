"""Isolated DRF & roadmap slug routes for R07-F09."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f09_rebac_tenant_isolation import R22AuthzedRebacTenantIsolationView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f09/rebac/?$",
        R22AuthzedRebacTenantIsolationView.as_view(),
        name="r07-f09-list",
    ),
    re_path(
        r"^api/v2/open_notion/f09/rebac/(?P<record_id>[^/]+)/?$",
        R22AuthzedRebacTenantIsolationView.as_view(),
        name="r07-f09-detail",
    ),
    re_path(
        r"^api/v2/open_notion/r22-authzed-rebac-tenant-isolation/?$",
        R22AuthzedRebacTenantIsolationView.as_view(),
        name="r07-f09-slug-list",
    ),
    re_path(
        r"^api/v2/open_notion/r22-authzed-rebac-tenant-isolation/(?P<record_id>[^/]+)/?$",
        R22AuthzedRebacTenantIsolationView.as_view(),
        name="r07-f09-slug-detail",
    ),
]
