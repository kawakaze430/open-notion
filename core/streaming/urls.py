"""Django URL routing for R07-F02 Streaming LLM Quality Evaluators."""

from __future__ import annotations

from typing import Any

from core.streaming.api import DRF_AVAILABLE

urlpatterns: list[Any] = []

if DRF_AVAILABLE:
    from django.urls import path

    from core.streaming.api import StreamingLLMQualityEvaluatorsViewSet

    urlpatterns = [
        path(
            "",
            StreamingLLMQualityEvaluatorsViewSet.as_view({"get": "list", "post": "create"}),
            name="r07-f02-evaluators-root",
        ),
        path(
            "healthz",
            StreamingLLMQualityEvaluatorsViewSet.as_view({"get": "healthz"}),
            name="r07-f02-evaluators-healthz",
        ),
        path(
            "healthz/",
            StreamingLLMQualityEvaluatorsViewSet.as_view({"get": "healthz"}),
            name="r07-f02-evaluators-healthz-slash",
        ),
        path(
            "<str:record_id>/transition",
            StreamingLLMQualityEvaluatorsViewSet.as_view({"post": "transition"}),
            name="r07-f02-evaluators-transition",
        ),
        path(
            "<str:record_id>/transition/",
            StreamingLLMQualityEvaluatorsViewSet.as_view({"post": "transition"}),
            name="r07-f02-evaluators-transition-slash",
        ),
        path(
            "<str:record_id>/stream",
            StreamingLLMQualityEvaluatorsViewSet.as_view({"get": "stream"}),
            name="r07-f02-evaluators-stream",
        ),
        path(
            "<str:record_id>/stream/",
            StreamingLLMQualityEvaluatorsViewSet.as_view({"get": "stream"}),
            name="r07-f02-evaluators-stream-slash",
        ),
        path(
            "<str:record_id>",
            StreamingLLMQualityEvaluatorsViewSet.as_view({"get": "retrieve"}),
            name="r07-f02-evaluators-detail",
        ),
        path(
            "<str:record_id>/",
            StreamingLLMQualityEvaluatorsViewSet.as_view({"get": "retrieve"}),
            name="r07-f02-evaluators-detail-slash",
        ),
    ]
