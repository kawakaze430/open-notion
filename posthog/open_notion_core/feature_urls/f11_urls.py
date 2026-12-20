"""Isolated DRF & roadmap slug routes for R07-F11."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f11_telemetry_metering_hook import R07TelemetryErrorUsageMeteringHookView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f11/telemetry-hooks/?$",
        R07TelemetryErrorUsageMeteringHookView.as_view(),
        name="r07-f11-list",
    ),
    re_path(
        r"^api/v2/open_notion/f11/telemetry-hooks/(?P<record_id>[^/]+)/?$",
        R07TelemetryErrorUsageMeteringHookView.as_view(),
        name="r07-f11-detail",
    ),
    re_path(
        r"^api/v2/open_notion/r07-telemetry-error-usage-metering-hook/?$",
        R07TelemetryErrorUsageMeteringHookView.as_view(),
        name="r07-f11-slug-list",
    ),
    re_path(
        r"^api/v2/open_notion/r07-telemetry-error-usage-metering-hook/(?P<record_id>[^/]+)/?$",
        R07TelemetryErrorUsageMeteringHookView.as_view(),
        name="r07-f11-slug-detail",
    ),
]
