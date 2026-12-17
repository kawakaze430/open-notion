from __future__ import annotations

from typing import Any

from .api import DRF_AVAILABLE, ZeroKnowledgeE2EEVaultViewSet
from .contracts import API_ENDPOINT

try:
    from django.core.exceptions import ImproperlyConfigured as _DjangoImproperlyConfigured

    _DRF_IMPORT_ERRORS: tuple[type[BaseException], ...] = (ImportError, _DjangoImproperlyConfigured)
except ImportError:
    _DRF_IMPORT_ERRORS = (ImportError,)

urlpatterns: list[Any] = []

if DRF_AVAILABLE and ZeroKnowledgeE2EEVaultViewSet is not None:
    try:
        from django.conf import settings as _django_settings
        from django.core.exceptions import ImproperlyConfigured

        if not _django_settings.configured:
            raise ImproperlyConfigured("Django settings are not configured")

        from rest_framework.routers import DefaultRouter

        router = DefaultRouter()
        router.register(
            r"r08-zero-knowledge-e2ee-sensitive-vault-mode",
            ZeroKnowledgeE2EEVaultViewSet,
            basename="r08-zero-knowledge-e2ee-sensitive-vault-mode",
        )
        urlpatterns = list(router.urls)
    except _DRF_IMPORT_ERRORS:
        urlpatterns = []

__all__ = ["API_ENDPOINT", "urlpatterns"]
