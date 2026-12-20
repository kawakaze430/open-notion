"""Isolated DRF & roadmap slug routes for R07-F79."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f79_open_weight_ai_registry import OpenWeightAiRegistryView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f79/open-weight-ai-registry/?$", OpenWeightAiRegistryView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/f79/open-weight-ai-registry/(?P<record_id>[^/]+)/?$", OpenWeightAiRegistryView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/open-weight-ai-model-research-unit-economics/?$", OpenWeightAiRegistryView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/open-weight-ai-model-research-unit-economics/(?P<record_id>[^/]+)/?$",
        OpenWeightAiRegistryView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
]
