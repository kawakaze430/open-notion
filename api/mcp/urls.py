from __future__ import annotations

from typing import Any

from .api import DRF_AVAILABLE, TypedMCPServerViewSet

try:
    from django.core.exceptions import ImproperlyConfigured as _DjangoImproperlyConfigured

    _DJANGO_URL_IMPORT_ERRORS: tuple[type[BaseException], ...] = (ImportError, _DjangoImproperlyConfigured)
except ImportError:
    _DJANGO_URL_IMPORT_ERRORS = (ImportError,)

_django_path: Any = None

try:
    from django.conf import settings as _django_settings
    from django.core.exceptions import ImproperlyConfigured

    if not _django_settings.configured:
        raise ImproperlyConfigured("Django settings are not configured")

    from django.urls import path as _url_path

    DJANGO_URLS_AVAILABLE = True
    _django_path = _url_path
except _DJANGO_URL_IMPORT_ERRORS:
    DJANGO_URLS_AVAILABLE = False

app_name = "mcp_r07_f12"


def get_urlpatterns() -> list[Any]:
    """Build Django/DRF URL patterns for /, /healthz/, /<record_id>/, and /<record_id>/verify/."""
    if not (DRF_AVAILABLE and DJANGO_URLS_AVAILABLE):
        return []
    return [
        _django_path(
            "",
            TypedMCPServerViewSet.as_view({"get": "list", "post": "create"}),
            name="mcp-invocation-list",
        ),
        _django_path(
            "healthz/",
            TypedMCPServerViewSet.as_view({"get": "healthz"}),
            name="mcp-healthz",
        ),
        _django_path(
            "<str:pk>/",
            TypedMCPServerViewSet.as_view({"get": "retrieve", "patch": "partial_update"}),
            name="mcp-invocation-detail",
        ),
        _django_path(
            "<str:pk>/verify/",
            TypedMCPServerViewSet.as_view({"get": "verify"}),
            name="mcp-invocation-verify",
        ),
    ]


urlpatterns: list[Any] = get_urlpatterns()
