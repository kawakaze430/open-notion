"""DRF URL routing for R07-F20 Stripe/Usage Metering & Self-Serve Billing."""

from __future__ import annotations

from typing import Any

from .api import DRF_AVAILABLE, StripeUsageMeteringBillingViewSet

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
    from django.core.exceptions import ImproperlyConfigured

    if not _django_settings.configured:
        raise ImproperlyConfigured("Django settings are not configured")

    from rest_framework.routers import DefaultRouter

    if DRF_AVAILABLE and StripeUsageMeteringBillingViewSet is not None:
        router = DefaultRouter(trailing_slash=False)
        router.register(
            r"stripe-usage-metering-self-serve-billing",
            StripeUsageMeteringBillingViewSet,
            basename="r07-f20-stripe-usage-metering-self-serve-billing",
        )
        urlpatterns = list(router.urls)
except _DRF_IMPORT_ERRORS:
    urlpatterns = []


def get_urlpatterns() -> list[Any]:
    """Return registered DRF URL patterns (empty when Django/DRF is unconfigured)."""
    return list(urlpatterns)
