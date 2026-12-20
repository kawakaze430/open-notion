"""Isolated DRF & roadmap slug routes for R07-F10."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f10_ai_router_dlp import R38UnifiedAiRouterDlpGuardrailsView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f10/ai-router/?$",
        R38UnifiedAiRouterDlpGuardrailsView.as_view(),
        name="r07-f10-list",
    ),
    re_path(
        r"^api/v2/open_notion/f10/ai-router/(?P<record_id>[^/]+)/?$",
        R38UnifiedAiRouterDlpGuardrailsView.as_view(),
        name="r07-f10-detail",
    ),
    re_path(
        r"^api/v2/open_notion/r38-unified-ai-router-dlp-guardrails/?$",
        R38UnifiedAiRouterDlpGuardrailsView.as_view(),
        name="r07-f10-slug-list",
    ),
    re_path(
        r"^api/v2/open_notion/r38-unified-ai-router-dlp-guardrails/(?P<record_id>[^/]+)/?$",
        R38UnifiedAiRouterDlpGuardrailsView.as_view(),
        name="r07-f10-slug-detail",
    ),
]
