from __future__ import annotations

from typing import Any

from core.clickhouse.api import DRF_AVAILABLE

urlpatterns: list[Any] = []

if DRF_AVAILABLE:
    from django.urls import path

    from core.clickhouse.api import ClickHouseS3TieringViewSet

    _collection_view = ClickHouseS3TieringViewSet.as_view({"get": "list", "post": "create"})
    _healthz_view = ClickHouseS3TieringViewSet.as_view({"get": "healthz"})
    _detail_view = ClickHouseS3TieringViewSet.as_view({"get": "retrieve"})

    urlpatterns = [
        path("", _collection_view, name="clickhouse-s3-tiering-list-create"),
        path("healthz/", _healthz_view, name="clickhouse-s3-tiering-healthz"),
        path("healthz", _healthz_view, name="clickhouse-s3-tiering-healthz-noslash"),
        path("<str:pk>/", _detail_view, name="clickhouse-s3-tiering-detail"),
        path("<str:pk>", _detail_view, name="clickhouse-s3-tiering-detail-noslash"),
    ]
