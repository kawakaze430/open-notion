"""Isolated DRF & roadmap slug routes for R07-F47."""

from __future__ import annotations

from django.urls import path

from posthog.open_notion_core.features.f47_selector_resolver import SelectorResolverView

urlpatterns = [
    path(
        "api/v2/open_notion/f47/selector-resolver/", SelectorResolverView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/f47/selector-resolver/<str:record_id>/", SelectorResolverView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/self-healing-autocapture-selector-resolver/", SelectorResolverView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/self-healing-autocapture-selector-resolver/<str:record_id>/", SelectorResolverView.as_view()
    ),  # nosemgrep: api-route-path-underscore
]
