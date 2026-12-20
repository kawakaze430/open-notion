"""Isolated DRF & roadmap slug routes for R07-F53."""

from __future__ import annotations

from django.urls import path

from posthog.open_notion_core.features.f53_cookieless_identity_graph import CookielessIdentityGraphView

urlpatterns = [
    path(
        "api/v2/open_notion/f53/cookieless-identity/", CookielessIdentityGraphView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/f53/cookieless-identity/<str:record_id>/", CookielessIdentityGraphView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/cookieless-first-party-identity-graph/", CookielessIdentityGraphView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/cookieless-first-party-identity-graph/<str:record_id>/",
        CookielessIdentityGraphView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
]
