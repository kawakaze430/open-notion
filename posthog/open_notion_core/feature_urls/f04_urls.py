"""Isolated DRF & roadmap slug routes for R07-F04."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f04_clickhouse_tiering import ClickHouseS3ColdStorageTieringView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f04/tiering/?$",
        ClickHouseS3ColdStorageTieringView.as_view(),
        name="r07-f04-list",
    ),
    re_path(
        r"^api/v2/open_notion/f04/tiering/(?P<record_id>[^/]+)/?$",
        ClickHouseS3ColdStorageTieringView.as_view(),
        name="r07-f04-detail",
    ),
    re_path(
        r"^api/v2/open_notion/clickhouse-s3-cold-storage-tiering/?$",
        ClickHouseS3ColdStorageTieringView.as_view(),
        name="r07-f04-slug-list",
    ),
    re_path(
        r"^api/v2/open_notion/clickhouse-s3-cold-storage-tiering/(?P<record_id>[^/]+)/?$",
        ClickHouseS3ColdStorageTieringView.as_view(),
        name="r07-f04-slug-detail",
    ),
]
