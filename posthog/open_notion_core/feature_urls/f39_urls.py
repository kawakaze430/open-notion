"""Isolated DRF & roadmap slug routes for R07-F39."""

from __future__ import annotations

from django.urls import path

from posthog.open_notion_core.features.f39_standalone_desktop_app import StandaloneDesktopApplicationView

urlpatterns = [
    path(
        "api/v2/open_notion/f39/desktop-sync/", StandaloneDesktopApplicationView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/f39/desktop-sync/<str:record_id>/", StandaloneDesktopApplicationView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/standalone-desktop-application/", StandaloneDesktopApplicationView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/standalone-desktop-application/<str:record_id>/", StandaloneDesktopApplicationView.as_view()
    ),  # nosemgrep: api-route-path-underscore
]
