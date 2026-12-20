"""Isolated DRF & roadmap slug routes for R07-F61."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f61_llm_ttft_outage_matrix import LlmTtftOutageMatrixView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f61/ttft-outage-matrix/?$", LlmTtftOutageMatrixView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/f61/ttft-outage-matrix/(?P<record_id>[^/]+)/?$", LlmTtftOutageMatrixView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/multi-provider-llm-ttft-outage-matrix/?$", LlmTtftOutageMatrixView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/multi-provider-llm-ttft-outage-matrix/(?P<record_id>[^/]+)/?$",
        LlmTtftOutageMatrixView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
]
