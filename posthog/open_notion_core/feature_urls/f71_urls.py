"""Isolated DRF & roadmap slug routes for R07-F71."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f71_vector_semantic_cluster import VectorSemanticClusterView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f71/vector-semantic-cluster/?$", VectorSemanticClusterView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/f71/vector-semantic-cluster/(?P<record_id>[^/]+)/?$", VectorSemanticClusterView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/clickhouse-vector-semantic-error-session-cluster/?$", VectorSemanticClusterView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/clickhouse-vector-semantic-error-session-cluster/(?P<record_id>[^/]+)/?$",
        VectorSemanticClusterView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
]
