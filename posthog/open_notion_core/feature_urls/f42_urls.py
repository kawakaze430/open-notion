"""Isolated DRF & roadmap slug routes for R07-F42."""

from __future__ import annotations

from django.urls import path

from posthog.open_notion_core.features.f42_rag_citation_faithfulness import RagCitationFaithfulnessView

urlpatterns = [
    path(
        "api/v2/open_notion/f42/rag-faithfulness/", RagCitationFaithfulnessView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/f42/rag-faithfulness/<str:record_id>/", RagCitationFaithfulnessView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/rag-citation-faithfulness-live-telemetry/", RagCitationFaithfulnessView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/rag-citation-faithfulness-live-telemetry/<str:record_id>/",
        RagCitationFaithfulnessView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
]
