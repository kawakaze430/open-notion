from __future__ import annotations

from typing import Any

from .api import DRF_AVAILABLE, EdgeEvaluatedFeatureFlagsViewSet
from .auth import LocalRBACPolicy
from .edge_evaluated_feature_flags_service import EdgeEvaluatedFeatureFlagsService

try:
    from django.core.exceptions import ImproperlyConfigured as _ImpCfg  # type: ignore[import-untyped]
except ImportError:
    _URL_IMPORT_ERRORS: tuple[type[Exception], ...] = (ImportError,)
else:
    _URL_IMPORT_ERRORS = (ImportError, _ImpCfg)

if DRF_AVAILABLE:
    try:
        from django.urls import path  # type: ignore[import-untyped]
    except _URL_IMPORT_ERRORS:
        path = None
else:
    path = None


def get_urlpatterns(
    *,
    service: EdgeEvaluatedFeatureFlagsService | None = None,
    rbac_policy: LocalRBACPolicy | None = None,
) -> list[Any]:
    """Build DRF-guarded Django URL patterns for '', 'healthz/', and '<str:pk>/'."""
    if not DRF_AVAILABLE or path is None or EdgeEvaluatedFeatureFlagsViewSet is None:
        return []

    view_kwargs: dict[str, Any] = {}
    if service is not None:
        view_kwargs["service"] = service
    if rbac_policy is not None:
        view_kwargs["rbac_policy"] = rbac_policy

    return [
        path(
            "",
            EdgeEvaluatedFeatureFlagsViewSet.as_view(
                {"get": "list", "post": "create"},
                **view_kwargs,
            ),
            name="r07-f06-list-create",
        ),
        path(
            "healthz/",
            EdgeEvaluatedFeatureFlagsViewSet.as_view(
                {"get": "healthz"},
                **view_kwargs,
            ),
            name="r07-f06-healthz",
        ),
        path(
            "<str:pk>/",
            EdgeEvaluatedFeatureFlagsViewSet.as_view(
                {"get": "retrieve"},
                **view_kwargs,
            ),
            name="r07-f06-detail",
        ),
    ]


urlpatterns: list[Any] = get_urlpatterns()
