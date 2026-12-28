"""Isolated DRF & roadmap slug routes for R07-F68."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f68_live_a11y_rum_auditor import LiveA11yRumAuditorView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f68/live-a11y-rum-auditor/?$", LiveA11yRumAuditorView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/f68/live-a11y-rum-auditor/(?P<record_id>[^/]+)/?$", LiveA11yRumAuditorView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/live-accessibility-aria-focus-rum-auditor/?$", LiveA11yRumAuditorView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/live-accessibility-aria-focus-rum-auditor/(?P<record_id>[^/]+)/?$",
        LiveA11yRumAuditorView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
]
