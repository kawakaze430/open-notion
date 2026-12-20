"""Isolated DRF & roadmap slug routes for R07-F14."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f14_hybrid_search_adapter import R24HybridLexicalVectorSearchAdapterView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f14/hybrid-search/?$",
        R24HybridLexicalVectorSearchAdapterView.as_view(),
        name="r07-f14-list",
    ),
    re_path(
        r"^api/v2/open_notion/f14/hybrid-search/(?P<record_id>[^/]+)/?$",
        R24HybridLexicalVectorSearchAdapterView.as_view(),
        name="r07-f14-detail",
    ),
    re_path(
        r"^api/v2/open_notion/r24-hybrid-lexical-vector-search-adapter/?$",
        R24HybridLexicalVectorSearchAdapterView.as_view(),
        name="r07-f14-slug-list",
    ),
    re_path(
        r"^api/v2/open_notion/r24-hybrid-lexical-vector-search-adapter/(?P<record_id>[^/]+)/?$",
        R24HybridLexicalVectorSearchAdapterView.as_view(),
        name="r07-f14-slug-detail",
    ),
]
