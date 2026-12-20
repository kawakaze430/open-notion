"""Isolated Layer 1 Django ORM model for R07-F52."""

from __future__ import annotations

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF52BotCrawlerClassification(OpenNotionFeatureStateBase):
    """R07-F52: Rust Bot, Scraper & AI-Crawler Classifier records."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_bot_crawler_classifications_f52"
