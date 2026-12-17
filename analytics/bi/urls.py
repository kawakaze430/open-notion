from __future__ import annotations

from typing import Any

from .contracts import API_BASE_PATH

try:
    from django.core.exceptions import ImproperlyConfigured as _DjangoImproperlyConfigured

    _DRF_IMPORT_ERRORS: tuple[type[BaseException], ...] = (
        ImportError,
        _DjangoImproperlyConfigured,
        RuntimeError,
    )
except ImportError:
    _DRF_IMPORT_ERRORS = (ImportError, RuntimeError)

urlpatterns: list[Any] = []

try:
    from django.conf import settings as _django_settings
    from django.core.exceptions import ImproperlyConfigured as _ImproperlyConfigured

    if not _django_settings.configured:
        raise _ImproperlyConfigured("Django settings are not configured")

    from django.urls import include, path

    from rest_framework.routers import DefaultRouter

    from .api import DRF_AVAILABLE, R37EmbeddedAnalyticsViewSet

    if DRF_AVAILABLE:
        router = DefaultRouter()
        router.register(
            r"r37-embedded-analytics-executive-dashboards",
            R37EmbeddedAnalyticsViewSet,
            basename="r37-embedded-analytics-executive-dashboards",
        )
        urlpatterns = [
            path("api/v2/open_notion/", include(router.urls)),
        ]
except _DRF_IMPORT_ERRORS:
    urlpatterns = []

__all__ = ["API_BASE_PATH", "urlpatterns"]
