"""Isolated DRF & roadmap slug routes for R07-F70."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f70_kafka_tail_sampling_engine import KafkaTailSamplingEngineView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f70/kafka-tail-sampling/?$", KafkaTailSamplingEngineView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/f70/kafka-tail-sampling/(?P<record_id>[^/]+)/?$", KafkaTailSamplingEngineView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/kafka-adaptive-tail-based-sampling-engine/?$", KafkaTailSamplingEngineView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/kafka-adaptive-tail-based-sampling-engine/(?P<record_id>[^/]+)/?$",
        KafkaTailSamplingEngineView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
]
