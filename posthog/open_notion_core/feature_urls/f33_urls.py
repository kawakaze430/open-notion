"""Isolated DRF & roadmap slug routes for R07-F33."""

from __future__ import annotations

from django.urls import path

from posthog.open_notion_core.features.f33_i18n_rtl_compliance_pack import I18nRtlCompliancePackView

urlpatterns = [
    path(
        "api/v2/open_notion/f33/i18n-pack/", I18nRtlCompliancePackView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/f33/i18n-pack/<str:record_id>/", I18nRtlCompliancePackView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/full-i18n-rtl-regional-compliance-pack/", I18nRtlCompliancePackView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/full-i18n-rtl-regional-compliance-pack/<str:record_id>/",
        I18nRtlCompliancePackView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
]
