"""Isolated Layer 1 Django ORM model for R07-F72."""

from __future__ import annotations

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF72ReleaseRegressionScorecard(OpenNotionFeatureStateBase):
    """R07-F72: Automated Release-Version Regression Scorecard records."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_release_regression_scorecards_f72"
