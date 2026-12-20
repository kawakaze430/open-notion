"""Isolated DRF & roadmap slug routes for R07-F24."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f24_deterministic_pdf_export import DeterministicPdfExportView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f24/pdf-exports/?$", DeterministicPdfExportView.as_view(), name="r07-f24-list"
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/f24/pdf-exports/(?P<record_id>[^/]+)/?$",
        DeterministicPdfExportView.as_view(),
        name="r07-f24-detail",
    ),
    re_path(
        r"^api/v2/open_notion/r01-deterministic-pdf-branded-report-export/?$",
        DeterministicPdfExportView.as_view(),
        name="r07-f24-slug-list",
    ),
    re_path(
        r"^api/v2/open_notion/r01-deterministic-pdf-branded-report-export/(?P<record_id>[^/]+)/?$",
        DeterministicPdfExportView.as_view(),
        name="r07-f24-slug-detail",
    ),
]
