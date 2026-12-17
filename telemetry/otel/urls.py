"""Django/DRF URL routing for R07-F11 telemetry metering hook."""

from __future__ import annotations

from typing import Any

from .api import R07TelemetryErrorUsageMeteringHookViewSet
from .contracts import ENDPOINT_PATH

ENDPOINT_PREFIX: str = ENDPOINT_PATH.lstrip("/")

try:
    from django.core.exceptions import ImproperlyConfigured as _DjangoImproperlyConfigured

    _DRF_IMPORT_ERRORS: tuple[type[BaseException], ...] = (ImportError, _DjangoImproperlyConfigured)
except ImportError:
    _DRF_IMPORT_ERRORS = (ImportError,)

_DJANGO_URLS_AVAILABLE: bool = False
_django_path: Any = None

try:
    from django.conf import settings as _django_settings
    from django.core.exceptions import ImproperlyConfigured as _ImproperlyConfigured

    if not _django_settings.configured:
        raise _ImproperlyConfigured("Django settings are not configured")
    from django.urls import path as _imported_path

    _django_path = _imported_path
    _DJANGO_URLS_AVAILABLE = True
except _DRF_IMPORT_ERRORS:
    _DJANGO_URLS_AVAILABLE = False


def get_urlpatterns() -> list[Any]:
    """Build Django URL patterns for /, /healthz/, /metrics/, /<record_id>/, and /<record_id>/verify/."""
    if not _DJANGO_URLS_AVAILABLE or _django_path is None:
        return []
    if not hasattr(R07TelemetryErrorUsageMeteringHookViewSet, "as_view"):
        return []
    return [
        _django_path(
            "",
            R07TelemetryErrorUsageMeteringHookViewSet.as_view({"get": "list", "post": "create"}),
            name="r07-f11-list-create",
        ),
        _django_path(
            "healthz/",
            R07TelemetryErrorUsageMeteringHookViewSet.as_view({"get": "healthz"}),
            name="r07-f11-healthz",
        ),
        _django_path(
            "metrics/",
            R07TelemetryErrorUsageMeteringHookViewSet.as_view({"get": "metrics"}),
            name="r07-f11-metrics",
        ),
        _django_path(
            "<str:record_id>/",
            R07TelemetryErrorUsageMeteringHookViewSet.as_view({"get": "retrieve"}),
            name="r07-f11-retrieve",
        ),
        _django_path(
            "<str:record_id>/verify/",
            R07TelemetryErrorUsageMeteringHookViewSet.as_view({"get": "verify", "post": "verify"}),
            name="r07-f11-verify",
        ),
    ]


urlpatterns: list[Any] = get_urlpatterns()
