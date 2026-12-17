from __future__ import annotations

from typing import Any

from .api import DRF_AVAILABLE, HybridSearchAdapterViewSet

try:
    from django.core.exceptions import ImproperlyConfigured

    _DRF_IMPORT_ERRORS: tuple[type[BaseException], ...] = (ImportError, ImproperlyConfigured)
except ImportError:
    _DRF_IMPORT_ERRORS = (ImportError,)

urlpatterns: list[Any] = []

if DRF_AVAILABLE and HybridSearchAdapterViewSet is not None:
    try:
        from django.conf import settings as _django_settings
        from django.core.exceptions import ImproperlyConfigured

        if not _django_settings.configured:
            raise ImproperlyConfigured("Django settings are not configured")

        from django.urls import path

        urlpatterns = [
            path(
                "",
                HybridSearchAdapterViewSet.as_view({"get": "list", "post": "create"}),
                name="r07-f14-list",
            ),
            path(
                "healthz/",
                HybridSearchAdapterViewSet.as_view({"get": "healthz"}),
                name="r07-f14-healthz",
            ),
            path(
                "<str:record_id>/",
                HybridSearchAdapterViewSet.as_view({"get": "retrieve"}),
                name="r07-f14-detail",
            ),
            path(
                "<str:record_id>/verify/",
                HybridSearchAdapterViewSet.as_view({"get": "verify"}),
                name="r07-f14-verify",
            ),
        ]
    except _DRF_IMPORT_ERRORS:
        urlpatterns = []
