"""Isolated DRF & roadmap slug routes for R07-F54."""

from __future__ import annotations

from django.urls import path

from posthog.open_notion_core.features.f54_cross_domain_identity_merge import CrossDomainIdentityMergeView

urlpatterns = [
    path(
        "api/v2/open_notion/f54/identity-merge/", CrossDomainIdentityMergeView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/f54/identity-merge/<str:record_id>/", CrossDomainIdentityMergeView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/cross-domain-mobile-to-web-identity-merge/", CrossDomainIdentityMergeView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/cross-domain-mobile-to-web-identity-merge/<str:record_id>/",
        CrossDomainIdentityMergeView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
]
