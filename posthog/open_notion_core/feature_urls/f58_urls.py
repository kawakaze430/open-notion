"""Isolated DRF & roadmap slug routes for R07-F58."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f58_flag_blast_radius_killswitch import FlagBlastRadiusKillswitchView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f58/flag-killswitch/?$", FlagBlastRadiusKillswitchView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/f58/flag-killswitch/(?P<record_id>[^/]+)/?$", FlagBlastRadiusKillswitchView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/flag-blast-radius-auto-rollback-kill-switch/?$", FlagBlastRadiusKillswitchView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/flag-blast-radius-auto-rollback-kill-switch/(?P<record_id>[^/]+)/?$",
        FlagBlastRadiusKillswitchView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
]
