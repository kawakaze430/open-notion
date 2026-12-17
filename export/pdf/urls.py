"""URL routing for R07-F24 deterministic PDF & branded report export."""

from __future__ import annotations

from typing import Any

from .api import R01PdfExportViewSet
from .contracts import ENDPOINT_PATH
from .r01_deterministic_pdf_branded_report_export_service import R01PdfExportService

try:
    from django.core.exceptions import ImproperlyConfigured as _DjangoImproperlyConfigured

    _DRF_IMPORT_ERRORS: tuple[type[BaseException], ...] = (ImportError, _DjangoImproperlyConfigured)
except ImportError:
    _DRF_IMPORT_ERRORS = (ImportError,)

_DefaultRouter: Any = None
_django_include: Any = None
_django_path: Any = None

try:
    from django.conf import settings as _django_settings
    from django.core.exceptions import ImproperlyConfigured

    if not _django_settings.configured:
        raise ImproperlyConfigured("Django settings are not configured")

    from django.urls import include, path

    from rest_framework.routers import DefaultRouter

    _DefaultRouter = DefaultRouter
    _django_include = include
    _django_path = path
    DRF_URLS_AVAILABLE = True
except _DRF_IMPORT_ERRORS:
    DRF_URLS_AVAILABLE = False

ROUTE_PREFIX = ENDPOINT_PATH.lstrip("/")


def get_urlpatterns(service: R01PdfExportService | None = None) -> list[Any]:
    """Build DRF URL patterns for R07-F24 when Django and DRF are configured."""
    if not DRF_URLS_AVAILABLE:
        return []

    viewset_cls: type[Any] = R01PdfExportViewSet
    if service is not None:
        viewset_cls = type(
            "BoundR01PdfExportViewSet",
            (R01PdfExportViewSet,),
            {"service": service},
        )

    router = _DefaultRouter()
    router.register(
        ROUTE_PREFIX,
        viewset_cls,
        basename="r01-deterministic-pdf-branded-report-export",
    )
    return [_django_path("", _django_include(router.urls))]


urlpatterns: list[Any] = get_urlpatterns()
