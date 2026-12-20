"""Isolated DRF & roadmap slug routes for R07-F28."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f28_lightrag_multihop_graph import LightRagMultiHopGraphView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f28/lightrag-graph/?$", LightRagMultiHopGraphView.as_view(), name="r07-f28-list"
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/f28/lightrag-graph/(?P<record_id>[^/]+)/?$",
        LightRagMultiHopGraphView.as_view(),
        name="r07-f28-detail",
    ),
    re_path(
        r"^api/v2/open_notion/r42-lightrag-multi-hop-context-enrichment/?$",
        LightRagMultiHopGraphView.as_view(),
        name="r07-f28-slug-list",
    ),
    re_path(
        r"^api/v2/open_notion/r42-lightrag-multi-hop-context-enrichment/(?P<record_id>[^/]+)/?$",
        LightRagMultiHopGraphView.as_view(),
        name="r07-f28-slug-detail",
    ),
]
