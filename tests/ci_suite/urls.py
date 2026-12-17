"""Django / DRF URL patterns for R07-F15 Automated Contract, Load & Regression CI Suite."""

from __future__ import annotations

from typing import Any

from .api import DRF_AVAILABLE, AutomatedContractLoadRegressionCISuiteViewSet
from .automated_contract_load_regression_ci_suite_service import AutomatedContractLoadRegressionCISuiteService

try:
    from django.core.exceptions import ImproperlyConfigured

    _DRF_IMPORT_ERRORS: tuple[type[BaseException], ...] = (ImportError, ImproperlyConfigured)
except ImportError:  # pragma: no cover

    class ImproperlyConfigured(Exception):  # type: ignore[no-redef]
        """Fallback exception when Django is not installed."""

    _DRF_IMPORT_ERRORS = (ImportError,)


try:
    from django.conf import settings as _django_settings

    if not _django_settings.configured:
        raise ImproperlyConfigured("Django settings are not configured")
    from django.urls import path as _django_path

    DJANGO_URLS_AVAILABLE = True
except _DRF_IMPORT_ERRORS:  # pragma: no cover
    DJANGO_URLS_AVAILABLE = False
    _django_path = None  # type: ignore[assignment]


def get_urlpatterns(
    service: AutomatedContractLoadRegressionCISuiteService | None = None,
) -> list[Any]:
    """Build Django/DRF URL patterns for /, /healthz/, /<record_id>/, and /<record_id>/verify/."""
    if not (DJANGO_URLS_AVAILABLE and DRF_AVAILABLE):  # pragma: no cover
        return []

    initkwargs: dict[str, Any] = {"service": service} if service is not None else {}
    list_create_view = AutomatedContractLoadRegressionCISuiteViewSet.as_view(
        {"get": "list", "post": "create"},
        **initkwargs,
    )
    healthz_view = AutomatedContractLoadRegressionCISuiteViewSet.as_view(
        {"get": "healthz"},
        **initkwargs,
    )
    retrieve_view = AutomatedContractLoadRegressionCISuiteViewSet.as_view(
        {"get": "retrieve"},
        **initkwargs,
    )
    verify_view = AutomatedContractLoadRegressionCISuiteViewSet.as_view(
        {"get": "verify"},
        **initkwargs,
    )
    return [
        _django_path("", list_create_view, name="r07-f15-ci-suite-list"),
        _django_path("healthz/", healthz_view, name="r07-f15-ci-suite-healthz"),
        _django_path("<str:record_id>/", retrieve_view, name="r07-f15-ci-suite-detail"),
        _django_path("<str:record_id>/verify/", verify_view, name="r07-f15-ci-suite-verify"),
    ]


urlpatterns: list[Any] = get_urlpatterns()
