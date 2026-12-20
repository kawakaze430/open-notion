"""Isolated DRF & roadmap slug routes for R07-F02."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f02_streaming_evaluators import StreamingLlmQualityEvaluatorsView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f02/evaluators/?$",
        StreamingLlmQualityEvaluatorsView.as_view(),
        name="r07-f02-list",
    ),
    re_path(
        r"^api/v2/open_notion/f02/evaluators/(?P<record_id>[^/]+)/?$",
        StreamingLlmQualityEvaluatorsView.as_view(),
        name="r07-f02-detail",
    ),
    re_path(
        r"^api/v2/open_notion/streaming-llm-quality-evaluators/?$",
        StreamingLlmQualityEvaluatorsView.as_view(),
        name="r07-f02-slug-list",
    ),
    re_path(
        r"^api/v2/open_notion/streaming-llm-quality-evaluators/(?P<record_id>[^/]+)/?$",
        StreamingLlmQualityEvaluatorsView.as_view(),
        name="r07-f02-slug-detail",
    ),
]
