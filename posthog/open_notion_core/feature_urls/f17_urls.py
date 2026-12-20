"""Isolated DRF & roadmap slug routes for R07-F17."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f17_postgres_partitioning_backup import PostgresPartitioningBackupView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f17/storage-partitions/?$",
        PostgresPartitioningBackupView.as_view(),
        name="r07-f17-list",
    ),
    re_path(
        r"^api/v2/open_notion/f17/storage-partitions/(?P<record_id>[^/]+)/?$",
        PostgresPartitioningBackupView.as_view(),
        name="r07-f17-detail",
    ),
    re_path(
        r"^api/v2/open_notion/postgres-object-store-partitioning-backup/?$",
        PostgresPartitioningBackupView.as_view(),
        name="r07-f17-slug-list",
    ),
    re_path(
        r"^api/v2/open_notion/postgres-object-store-partitioning-backup/(?P<record_id>[^/]+)/?$",
        PostgresPartitioningBackupView.as_view(),
        name="r07-f17-slug-detail",
    ),
]
