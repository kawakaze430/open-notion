"""Isolated DRF & roadmap slug routes for R07-F30."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f30_neural_ocr_attachment_ingest import NeuralOcrAttachmentIngestView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f30/neural-ocr/?$", NeuralOcrAttachmentIngestView.as_view(), name="r07-f30-list"
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/f30/neural-ocr/(?P<record_id>[^/]+)/?$",
        NeuralOcrAttachmentIngestView.as_view(),
        name="r07-f30-detail",
    ),
    re_path(
        r"^api/v2/open_notion/r34-neural-ocr-r43-attachment-ingestion/?$",
        NeuralOcrAttachmentIngestView.as_view(),
        name="r07-f30-slug-list",
    ),
    re_path(
        r"^api/v2/open_notion/r34-neural-ocr-r43-attachment-ingestion/(?P<record_id>[^/]+)/?$",
        NeuralOcrAttachmentIngestView.as_view(),
        name="r07-f30-slug-detail",
    ),
]
