"""Isolated Layer 1 Django ORM model for R07-F42."""

from __future__ import annotations

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF42RagCitationEval(OpenNotionFeatureStateBase):
    """R07-F42: RAG Citation-Faithfulness Live Telemetry records."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_rag_citation_evals_f42"
