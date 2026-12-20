"""Isolated DRF & roadmap slug routes for R07-F44."""

from __future__ import annotations

from django.urls import path

from posthog.open_notion_core.features.f44_prompt_injection_telemetry import PromptInjectionTelemetryView

urlpatterns = [
    path(
        "api/v2/open_notion/f44/guardrail-telemetry/", PromptInjectionTelemetryView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/f44/guardrail-telemetry/<str:record_id>/", PromptInjectionTelemetryView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/prompt-injection-guardrail-trip-telemetry/", PromptInjectionTelemetryView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/prompt-injection-guardrail-trip-telemetry/<str:record_id>/",
        PromptInjectionTelemetryView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
]
