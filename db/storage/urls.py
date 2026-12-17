from __future__ import annotations

from typing import Any

from .api import DRF_AVAILABLE

_DRF_IMPORT_ERRORS: tuple[type[BaseException], ...]
try:
    from django.core.exceptions import ImproperlyConfigured as _DjangoImproperlyConfigured

    _DRF_IMPORT_ERRORS = (ImportError, _DjangoImproperlyConfigured)
except ImportError:  # pragma: no cover
    _DRF_IMPORT_ERRORS = (ImportError,)

urlpatterns: list[Any] = []

if DRF_AVAILABLE:
    try:
        from django.conf import settings as _django_settings
        from django.core.exceptions import ImproperlyConfigured
        from django.urls import path

        if not _django_settings.configured:
            raise ImproperlyConfigured("Django settings are not configured")

        from .api import PartitionBackupViewSet

        _list_create_view = PartitionBackupViewSet.as_view({"get": "list", "post": "create"})
        _detail_view = PartitionBackupViewSet.as_view(
            {
                "get": "retrieve",
                "patch": "partial_update",
                "delete": "destroy",
            }
        )
        _verify_view = PartitionBackupViewSet.as_view({"get": "verify", "post": "verify"})
        _healthz_view = PartitionBackupViewSet.as_view({"get": "healthz"})

        urlpatterns = [
            path("", _list_create_view, name="r07-f17-partition-backup-list"),
            path("healthz/", _healthz_view, name="r07-f17-partition-backup-healthz"),
            path("<str:record_id>/", _detail_view, name="r07-f17-partition-backup-detail"),
            path("<str:record_id>/verify/", _verify_view, name="r07-f17-partition-backup-verify"),
        ]
    except _DRF_IMPORT_ERRORS:  # pragma: no cover
        urlpatterns = []
