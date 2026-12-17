from __future__ import annotations

from typing import Any

from .api import HAS_DRF, UsageMeteringBillingPipelineViewSet
from .usage_metering_billing_pipeline_service import UsageMeteringBillingPipelineService

try:
    from django.core.exceptions import ImproperlyConfigured

    _DRF_IMPORT_ERRORS: tuple[type[BaseException], ...] = (ImportError, ImproperlyConfigured)
except ImportError:
    _DRF_IMPORT_ERRORS = (ImportError,)

_django_path: Any = None
HAS_DJANGO_URLS: bool = False

try:
    from django.urls import path as _imported_path

    _django_path = _imported_path
    HAS_DJANGO_URLS = True
except _DRF_IMPORT_ERRORS:
    HAS_DJANGO_URLS = False


def get_urlpatterns(service: UsageMeteringBillingPipelineService | None = None) -> list[Any]:
    """Build Django/DRF URL patterns for R07-F08 endpoints."""
    if not (HAS_DRF and HAS_DJANGO_URLS and _django_path is not None):
        return []

    initkwargs: dict[str, Any] = {}
    if service is not None:
        initkwargs["service"] = service

    collection_view = UsageMeteringBillingPipelineViewSet.as_view(
        {"get": "list", "post": "create"},
        **initkwargs,
    )
    healthz_view = UsageMeteringBillingPipelineViewSet.as_view(
        {"get": "healthz"},
        **initkwargs,
    )
    detail_view = UsageMeteringBillingPipelineViewSet.as_view(
        {"get": "retrieve"},
        **initkwargs,
    )
    verify_view = UsageMeteringBillingPipelineViewSet.as_view(
        {"get": "verify"},
        **initkwargs,
    )

    return [
        _django_path("", collection_view, name="usage-metering-billing-pipeline-list"),
        _django_path("healthz/", healthz_view, name="usage-metering-billing-pipeline-healthz"),
        _django_path("<str:record_id>/", detail_view, name="usage-metering-billing-pipeline-detail"),
        _django_path("<str:record_id>/verify/", verify_view, name="usage-metering-billing-pipeline-verify"),
    ]


urlpatterns: list[Any] = get_urlpatterns()
