"""Isolated DRF & roadmap slug routes for R07-F01."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f01_llm_trace_explorer import LlmTraceAgenticSpanExplorerView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f01/traces/?$", LlmTraceAgenticSpanExplorerView.as_view(), name="r07-f01-list"
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/f01/traces/(?P<record_id>[^/]+)/?$",
        LlmTraceAgenticSpanExplorerView.as_view(),
        name="r07-f01-detail",
    ),
    re_path(
        r"^api/v2/open_notion/llm-trace-agentic-span-explorer/?$",
        LlmTraceAgenticSpanExplorerView.as_view(),
        name="r07-f01-slug-list",
    ),
    re_path(
        r"^api/v2/open_notion/llm-trace-agentic-span-explorer/(?P<record_id>[^/]+)/?$",
        LlmTraceAgenticSpanExplorerView.as_view(),
        name="r07-f01-slug-detail",
    ),
]
