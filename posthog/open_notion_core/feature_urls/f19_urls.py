"""Isolated DRF & roadmap slug routes for R07-F19."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f19_importer_interactive_templates import ImporterInteractiveTemplatesView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f19/onboarding-importer/?$",
        ImporterInteractiveTemplatesView.as_view(),
        name="r07-f19-list",
    ),
    re_path(
        r"^api/v2/open_notion/f19/onboarding-importer/(?P<record_id>[^/]+)/?$",
        ImporterInteractiveTemplatesView.as_view(),
        name="r07-f19-detail",
    ),
    re_path(
        r"^api/v2/open_notion/zero-friction-importer-interactive-templates/?$",
        ImporterInteractiveTemplatesView.as_view(),
        name="r07-f19-slug-list",
    ),
    re_path(
        r"^api/v2/open_notion/zero-friction-importer-interactive-templates/(?P<record_id>[^/]+)/?$",
        ImporterInteractiveTemplatesView.as_view(),
        name="r07-f19-slug-detail",
    ),
]
