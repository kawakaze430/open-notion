"""Isolated DRF & roadmap slug routes for R07-F75."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f75_high_cardinality_json_indexing import HighCardinalityJsonIndexingView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f75/high-cardinality-json-index/?$", HighCardinalityJsonIndexingView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/f75/high-cardinality-json-index/(?P<record_id>[^/]+)/?$",
        HighCardinalityJsonIndexingView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/high-cardinality-json-dynamic-indexing/?$", HighCardinalityJsonIndexingView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/high-cardinality-json-dynamic-indexing/(?P<record_id>[^/]+)/?$",
        HighCardinalityJsonIndexingView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
]
