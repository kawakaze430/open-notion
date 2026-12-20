"""Isolated DRF & roadmap slug routes for R07-F57."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f57_schema_evolution_radar import SchemaEvolutionRadarView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f57/schema-radar/?$", SchemaEvolutionRadarView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/f57/schema-radar/(?P<record_id>[^/]+)/?$", SchemaEvolutionRadarView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/schema-evolution-breaking-property-radar/?$", SchemaEvolutionRadarView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/schema-evolution-breaking-property-radar/(?P<record_id>[^/]+)/?$",
        SchemaEvolutionRadarView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
]
