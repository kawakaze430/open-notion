"""Isolated DRF & roadmap slug routes for R07-F38."""

from __future__ import annotations

from django.urls import path

from posthog.open_notion_core.features.f38_standalone_web_app import StandaloneWebApplicationView

urlpatterns = [
    path(
        "api/v2/open_notion/f38/web-bootstrap/", StandaloneWebApplicationView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/f38/web-bootstrap/<str:record_id>/", StandaloneWebApplicationView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/standalone-web-application/", StandaloneWebApplicationView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/standalone-web-application/<str:record_id>/", StandaloneWebApplicationView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path("api/v2/session/bootstrap/", StandaloneWebApplicationView.as_view()),
]
