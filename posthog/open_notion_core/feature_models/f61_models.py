"""Isolated Layer 1 Django ORM model for R07-F61."""

from __future__ import annotations

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF61LlmTtftOutageMatrix(OpenNotionFeatureStateBase):
    """R07-F61: Multi-Provider LLM TTFT & Outage Matrix records."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_llm_ttft_outage_matrices_f61"
