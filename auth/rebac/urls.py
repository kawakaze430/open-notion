"""DRF/Django URL patterns for R07-F09 (R22 Authzed ReBAC & Tenant Isolation)."""

from __future__ import annotations

from typing import Any

from .api import DRF_AVAILABLE, R22AuthzedRebacViewSet

try:
    from django.core.exceptions import ImproperlyConfigured

    _DRF_IMPORT_ERRORS: tuple[type[BaseException], ...] = (ImportError, ImproperlyConfigured)
except ImportError:
    _DRF_IMPORT_ERRORS = (ImportError,)

urlpatterns: list[Any] = []

if DRF_AVAILABLE:
    try:
        from django.urls import path

        urlpatterns = [
            path(
                "",
                R22AuthzedRebacViewSet.as_view({"get": "list", "post": "create"}),
                name="r07-f09-list-create",
            ),
            path(
                "healthz/",
                R22AuthzedRebacViewSet.as_view({"get": "healthz"}),
                name="r07-f09-healthz",
            ),
            path(
                "<str:record_id>/",
                R22AuthzedRebacViewSet.as_view({"get": "retrieve", "delete": "destroy"}),
                name="r07-f09-detail",
            ),
            path(
                "<str:record_id>/verify/",
                R22AuthzedRebacViewSet.as_view({"get": "verify", "post": "verify"}),
                name="r07-f09-verify",
            ),
        ]
    except _DRF_IMPORT_ERRORS:
        urlpatterns = []
