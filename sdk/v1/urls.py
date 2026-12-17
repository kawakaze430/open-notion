"""Django and DRF URL patterns for R07-F16 Frozen v1.0 OpenAPI/gRPC & Typed Client SDKs."""

from __future__ import annotations

from typing import Any

from .api import DRF_AVAILABLE, FrozenSDKViewSet
from .contracts import ENDPOINT_PATH

try:
    from django.core.exceptions import ImproperlyConfigured

    _DRF_IMPORT_ERRORS: tuple[type[BaseException], ...] = (ImportError, ImproperlyConfigured)
except ImportError:
    _DRF_IMPORT_ERRORS = (ImportError,)

try:
    from django.conf import settings as _django_settings
    from django.core.exceptions import ImproperlyConfigured as _ImproperlyConfigured

    if not _django_settings.configured:
        raise _ImproperlyConfigured("Django settings are not configured")
    from django.urls import path

    DJANGO_URLS_AVAILABLE = True
except _DRF_IMPORT_ERRORS:
    DJANGO_URLS_AVAILABLE = False
    path = None  # type: ignore[assignment]


def get_urlpatterns(viewset_cls: type[FrozenSDKViewSet] = FrozenSDKViewSet) -> list[Any]:
    """Build URL patterns for /, /healthz/, /<record_id>/, and /<record_id>/verify/."""
    if not (DJANGO_URLS_AVAILABLE and DRF_AVAILABLE and path is not None):
        return []
    as_view = getattr(viewset_cls, "as_view", None)
    if not callable(as_view):
        return []
    return [
        path("", as_view({"get": "list", "post": "create"}), name="r07-f16-list"),
        path("healthz/", as_view({"get": "healthz"}), name="r07-f16-healthz"),
        path(
            "<str:record_id>/",
            as_view({"get": "retrieve", "patch": "partial_update", "delete": "destroy"}),
            name="r07-f16-detail",
        ),
        path(
            "<str:record_id>/verify/",
            as_view({"get": "verify", "post": "verify"}),
            name="r07-f16-verify",
        ),
    ]


urlpatterns: list[Any] = get_urlpatterns()

__all__ = [
    "DJANGO_URLS_AVAILABLE",
    "ENDPOINT_PATH",
    "get_urlpatterns",
    "urlpatterns",
]
