"""Isolated DRF & roadmap slug routes for R07-F41."""

from __future__ import annotations

from django.urls import path

from posthog.open_notion_core.features.f41_agent_trajectory_debugger import AgentTrajectoryDebuggerView

urlpatterns = [
    path(
        "api/v2/open_notion/f41/agent-trajectory/", AgentTrajectoryDebuggerView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/f41/agent-trajectory/<str:record_id>/", AgentTrajectoryDebuggerView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/agent-trajectory-loop-failure-debugger/", AgentTrajectoryDebuggerView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/agent-trajectory-loop-failure-debugger/<str:record_id>/",
        AgentTrajectoryDebuggerView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
]
