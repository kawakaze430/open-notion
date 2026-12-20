"""Isolated DRF & roadmap slug routes for R07-F36."""

from __future__ import annotations

from django.urls import path

from posthog.open_notion_core.features.f36_multi_region_geo_replication import MultiRegionGeoReplicationView

urlpatterns = [
    path(
        "api/v2/open_notion/f36/geo-replication/", MultiRegionGeoReplicationView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/f36/geo-replication/<str:record_id>/", MultiRegionGeoReplicationView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/active-active-multi-region-geo-replication/", MultiRegionGeoReplicationView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/active-active-multi-region-geo-replication/<str:record_id>/",
        MultiRegionGeoReplicationView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
]
