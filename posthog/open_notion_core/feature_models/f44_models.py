"""Isolated Layer 1 Django ORM model for R07-F44."""

from __future__ import annotations

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF44PromptInjectionAlert(OpenNotionFeatureStateBase):
    """R07-F44: Prompt-Injection & Guardrail-Trip Telemetry records."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_prompt_injection_alerts_f44"
