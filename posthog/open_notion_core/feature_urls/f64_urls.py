"""Isolated DRF & roadmap slug routes for R07-F64."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f64_multimodal_token_efficiency import MultimodalTokenEfficiencyView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f64/multimodal-token-efficiency/?$", MultimodalTokenEfficiencyView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/f64/multimodal-token-efficiency/(?P<record_id>[^/]+)/?$",
        MultimodalTokenEfficiencyView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/multimodal-vision-audio-token-efficiency/?$", MultimodalTokenEfficiencyView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/multimodal-vision-audio-token-efficiency/(?P<record_id>[^/]+)/?$",
        MultimodalTokenEfficiencyView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
]
