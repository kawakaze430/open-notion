"""Isolated DRF & roadmap slug routes for R07-F60."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f60_llm_token_cache_optimizer import LlmTokenCacheOptimizerView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f60/token-cache-optimizer/?$", LlmTokenCacheOptimizerView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/f60/token-cache-optimizer/(?P<record_id>[^/]+)/?$", LlmTokenCacheOptimizerView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/llm-token-cache-prefix-hit-rate-optimizer/?$", LlmTokenCacheOptimizerView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/llm-token-cache-prefix-hit-rate-optimizer/(?P<record_id>[^/]+)/?$",
        LlmTokenCacheOptimizerView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
]
