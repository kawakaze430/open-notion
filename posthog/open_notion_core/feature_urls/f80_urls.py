"""Isolated DRF & roadmap slug routes for R07-F80."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f80_autonomous_nl_ai_execution import AutonomousNlAiExecutionView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f80/autonomous-nl-ai-execution/?$", AutonomousNlAiExecutionView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/f80/autonomous-nl-ai-execution/(?P<record_id>[^/]+)/?$",
        AutonomousNlAiExecutionView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/autonomous-natural-language-ai-execution/?$", AutonomousNlAiExecutionView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/autonomous-natural-language-ai-execution/(?P<record_id>[^/]+)/?$",
        AutonomousNlAiExecutionView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
]
