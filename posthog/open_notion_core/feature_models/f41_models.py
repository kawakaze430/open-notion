"""Isolated Layer 1 Django ORM model for R07-F41."""

from __future__ import annotations

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF41AgentTrajectoryStep(OpenNotionFeatureStateBase):
    """R07-F41: Agent Trajectory & Loop-Failure Debugger records."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_agent_trajectory_steps_f41"
