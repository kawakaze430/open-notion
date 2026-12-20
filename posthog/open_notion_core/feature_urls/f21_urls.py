"""Isolated DRF & roadmap slug routes for R07-F21."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f21_edge_caching_streaming import EdgeCachingStreamingView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f21/perf-benchmarks/?$", EdgeCachingStreamingView.as_view(), name="r07-f21-list"
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/f21/perf-benchmarks/(?P<record_id>[^/]+)/?$",
        EdgeCachingStreamingView.as_view(),
        name="r07-f21-detail",
    ),
    re_path(
        r"^api/v2/open_notion/edge-caching-streaming-latency-optimization/?$",
        EdgeCachingStreamingView.as_view(),
        name="r07-f21-slug-list",
    ),
    re_path(
        r"^api/v2/open_notion/edge-caching-streaming-latency-optimization/(?P<record_id>[^/]+)/?$",
        EdgeCachingStreamingView.as_view(),
        name="r07-f21-slug-detail",
    ),
]
