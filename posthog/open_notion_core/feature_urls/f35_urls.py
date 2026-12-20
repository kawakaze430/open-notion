"""Isolated DRF & roadmap slug routes for R07-F35."""

from __future__ import annotations

from django.urls import path

from posthog.open_notion_core.features.f35_autonomous_domain_agent_v2 import AutonomousDomainAgentV2View

urlpatterns = [
    path(
        "api/v2/open_notion/f35/autonomous-agent-v2/", AutonomousDomainAgentV2View.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/f35/autonomous-agent-v2/<str:record_id>/", AutonomousDomainAgentV2View.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/self-optimizing-autonomous-domain-agent-v2/", AutonomousDomainAgentV2View.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/self-optimizing-autonomous-domain-agent-v2/<str:record_id>/",
        AutonomousDomainAgentV2View.as_view(),
    ),  # nosemgrep: api-route-path-underscore
]
