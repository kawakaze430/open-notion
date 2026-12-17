from __future__ import annotations

from typing import Any

from .api import DRF_AVAILABLE, R38UnifiedAIRouterViewSet

try:
    from django.core.exceptions import ImproperlyConfigured

    _DRF_IMPORT_ERRORS: tuple[type[BaseException], ...] = (ImportError, ImproperlyConfigured)
except ImportError:
    _DRF_IMPORT_ERRORS = (ImportError,)

urlpatterns: list[Any] = []

if DRF_AVAILABLE:
    try:
        from django.urls import path

        _collection_view = R38UnifiedAIRouterViewSet.as_view({"get": "list", "post": "create"})
        _healthz_view = R38UnifiedAIRouterViewSet.as_view({"get": "healthz"})
        _detail_view = R38UnifiedAIRouterViewSet.as_view({"get": "retrieve"})
        _verify_view = R38UnifiedAIRouterViewSet.as_view({"get": "verify"})

        urlpatterns = [
            path("", _collection_view, name="r38-ai-router-list-create"),
            path("healthz/", _healthz_view, name="r38-ai-router-healthz"),
            path("<str:record_id>/verify/", _verify_view, name="r38-ai-router-verify"),
            path("<str:record_id>/", _detail_view, name="r38-ai-router-detail"),
        ]
    except _DRF_IMPORT_ERRORS:
        urlpatterns = []
