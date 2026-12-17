from __future__ import annotations

from typing import Any

from .api import ZeroFrictionImporterViewSet
from .zero_friction_importer_interactive_templates_service import ZeroFrictionOnboardingService

try:
    from django.core.exceptions import ImproperlyConfigured

    _DRF_IMPORT_ERRORS: tuple[type[BaseException], ...] = (
        ImportError,
        ImproperlyConfigured,
        RuntimeError,
    )
except ImportError:
    _DRF_IMPORT_ERRORS = (ImportError, RuntimeError)

try:
    from django.conf import settings as _django_settings

    if not _django_settings.configured:
        raise ImproperlyConfigured("Django settings are not configured")

    from rest_framework.routers import DefaultRouter as _ImportedDefaultRouter

    _DefaultRouter: Any = _ImportedDefaultRouter
    DRF_ROUTER_AVAILABLE: bool = True
except _DRF_IMPORT_ERRORS:
    _DefaultRouter = None
    DRF_ROUTER_AVAILABLE = False

ROUTE_PREFIX: str = "api/v2/open_notion/zero-friction-importer-interactive-templates"


def get_urlpatterns(service: ZeroFrictionOnboardingService | None = None) -> list[Any]:
    """Build DRF urlpatterns for R07-F19 when Django and DRF are configured."""
    if not DRF_ROUTER_AVAILABLE or _DefaultRouter is None:
        return []

    viewset_cls: type[Any] = ZeroFrictionImporterViewSet
    if service is not None:
        viewset_cls = type(
            "BoundZeroFrictionImporterViewSet",
            (ZeroFrictionImporterViewSet,),
            {"service": service},
        )

    router = _DefaultRouter()
    router.register(
        ROUTE_PREFIX,
        viewset_cls,
        basename="r07-f19-zero-friction-importer-interactive-templates",
    )
    return list(router.urls)


urlpatterns: list[Any] = get_urlpatterns()
