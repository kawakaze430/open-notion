"""Isolated DRF & roadmap slug routes for R07-F40."""

from __future__ import annotations

from django.urls import path

from posthog.open_notion_core.features.f40_final_platform_integration import FinalPlatformIntegrationView

urlpatterns = [
    path(
        "api/v2/open_notion/f40/platform-integration/", FinalPlatformIntegrationView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/f40/platform-integration/<str:record_id>/", FinalPlatformIntegrationView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/final-platform-integration/", FinalPlatformIntegrationView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/final-platform-integration/<str:record_id>/", FinalPlatformIntegrationView.as_view()
    ),  # nosemgrep: api-route-path-underscore
]
