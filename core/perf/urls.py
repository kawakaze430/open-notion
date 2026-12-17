from __future__ import annotations

from typing import Any

from .api import DRF_AVAILABLE, EdgeCachingStreamingLatencyOptimizationViewSet
from .contracts import ENDPOINT_PATH

try:
    from django.core.exceptions import ImproperlyConfigured

    _DRF_IMPORT_ERRORS: tuple[type[BaseException], ...] = (ImportError, ImproperlyConfigured)
except ImportError:

    class ImproperlyConfigured(Exception):  # type: ignore[no-redef]
        """Fallback exception when Django is not installed."""

    _DRF_IMPORT_ERRORS = (ImportError, ImproperlyConfigured)

try:
    from django.conf import settings as _django_settings

    if not _django_settings.configured:
        raise ImproperlyConfigured("Django settings are not configured")
    from rest_framework.routers import SimpleRouter

    _ROUTER_AVAILABLE = True
except _DRF_IMPORT_ERRORS:
    _ROUTER_AVAILABLE = False


def get_urlpatterns() -> list[Any]:
    """Return DRF URL patterns for R07-F21 when Django and DRF are configured."""
    if not (DRF_AVAILABLE and _ROUTER_AVAILABLE and EdgeCachingStreamingLatencyOptimizationViewSet is not None):
        return []
    router = SimpleRouter(trailing_slash="/?")
    router.register(
        ENDPOINT_PATH.lstrip("/"),
        EdgeCachingStreamingLatencyOptimizationViewSet,
        basename="r07-f21-edge-caching-streaming-latency-optimization",
    )
    return list(router.urls)


urlpatterns: list[Any] = get_urlpatterns()
