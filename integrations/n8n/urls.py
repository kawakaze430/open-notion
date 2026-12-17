"""Django/DRF URL routing for R07-F13 CloudEvents & Durable Workflow Bridge."""

from __future__ import annotations

from typing import Any

from .api import CloudEventsWorkflowBridgeViewSet

app_name = "r07_f13_cloudevents_bridge"

try:
    from django.core.exceptions import ImproperlyConfigured as _ImproperlyConfigured

    _DJANGO_URL_IMPORT_ERRORS: tuple[type[BaseException], ...] = (ImportError, _ImproperlyConfigured)
except ImportError:
    _DJANGO_URL_IMPORT_ERRORS = (ImportError,)


def get_urlpatterns(viewset_cls: Any | None = None) -> list[Any]:
    """Build Django/DRF URL patterns for the R07-F13 workflow bridge."""
    try:
        from django.conf import settings as _django_settings  # noqa: PLC0415
        from django.core.exceptions import ImproperlyConfigured  # noqa: PLC0415

        if not _django_settings.configured:
            raise ImproperlyConfigured("Django settings are not configured")
        from django.urls import path  # noqa: PLC0415
    except _DJANGO_URL_IMPORT_ERRORS:
        return []

    target_viewset = viewset_cls or CloudEventsWorkflowBridgeViewSet
    if not hasattr(target_viewset, "as_view"):
        return []

    return [
        path(
            "",
            target_viewset.as_view({"get": "list", "post": "create"}),
            name="r07-f13-outbox-list-create",
        ),
        path(
            "healthz/",
            target_viewset.as_view({"get": "healthz"}),
            name="r07-f13-healthz",
        ),
        path(
            "dispatch/",
            target_viewset.as_view({"post": "dispatch_batch"}),
            name="r07-f13-dispatch",
        ),
        path(
            "metrics/",
            target_viewset.as_view({"get": "metrics"}),
            name="r07-f13-metrics",
        ),
        path(
            "stream/",
            target_viewset.as_view({"get": "stream"}),
            name="r07-f13-stream",
        ),
        path(
            "<str:record_id>/",
            target_viewset.as_view({"get": "retrieve"}),
            name="r07-f13-outbox-detail",
        ),
        path(
            "<str:record_id>/verify/",
            target_viewset.as_view({"get": "verify"}),
            name="r07-f13-outbox-verify",
        ),
        path(
            "<str:record_id>/replay/",
            target_viewset.as_view({"post": "replay"}),
            name="r07-f13-outbox-replay",
        ),
    ]


urlpatterns: list[Any] = get_urlpatterns()
