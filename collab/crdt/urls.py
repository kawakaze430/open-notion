from __future__ import annotations

from typing import Any

from .api import R11CRDTMultiplayerViewSet
from .contracts import ENDPOINT_PATH

ENDPOINT_PREFIX = ENDPOINT_PATH.lstrip("/")

try:
    from django.core.exceptions import ImproperlyConfigured as _DjangoImproperlyConfigured

    _DRF_IMPORT_ERRORS: tuple[type[BaseException], ...] = (ImportError, _DjangoImproperlyConfigured)
except ImportError:
    _DRF_IMPORT_ERRORS = (ImportError,)

urlpatterns: list[Any] = []

try:
    from django.conf import settings as _django_settings
    from django.core.exceptions import ImproperlyConfigured

    if not _django_settings.configured:
        raise ImproperlyConfigured("Django settings are not configured")
    from rest_framework.routers import DefaultRouter

    router = DefaultRouter()
    router.register(
        ENDPOINT_PREFIX,
        R11CRDTMultiplayerViewSet,
        basename="r11-crdt-multiplayer-co-editing-presence",
    )
    urlpatterns = list(router.urls)
except _DRF_IMPORT_ERRORS:
    urlpatterns = []
