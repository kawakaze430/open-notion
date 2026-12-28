"""Isolated DRF & roadmap slug routes for R07-F52."""

from __future__ import annotations

from django.urls import path

from posthog.open_notion_core.features.f52_bot_crawler_classifier import BotCrawlerClassifierView

urlpatterns = [
    path(
        "api/v2/open_notion/f52/bot-classifier/", BotCrawlerClassifierView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/f52/bot-classifier/<str:record_id>/", BotCrawlerClassifierView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/rust-bot-scraper-ai-crawler-classifier/", BotCrawlerClassifierView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/rust-bot-scraper-ai-crawler-classifier/<str:record_id>/", BotCrawlerClassifierView.as_view()
    ),  # nosemgrep: api-route-path-underscore
]
