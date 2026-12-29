"""Authenticated R07-F01 API and roadmap alias."""

from __future__ import annotations

from collections.abc import Iterator

from rest_framework import serializers

from posthog.open_notion_core.auth_guard import AuthenticatedPrincipal, AuthGuardError
from posthog.open_notion_core.batch1_repository import Batch1Repository
from posthog.open_notion_core.feature_api import FeatureView, Result, Row, frame
from posthog.open_notion_core.feature_models.f01_models import OpenNotionF01TraceState
from posthog.open_notion_core.features.f01_trace import (
    TraceKeyUnavailable,
    compile_trace_payload,
    event_id,
    resume_progress,
    validate_span_dag,
)

__all__ = ["LlmTraceAgenticSpanExplorerView", "compile_trace_payload", "validate_span_dag"]


class LlmTraceAgenticSpanExplorerView(FeatureView):
    feature = "R07-F01"
    repo = Batch1Repository(OpenNotionF01TraceState)
    fields = frozenset({"trace_name", "spans", "encrypt_metadata"})
    service = "r07-f01-trace"

    def compute(self, who: AuthenticatedPrincipal, key: str, data: Row, degraded: bool) -> Result:
        try:
            return compile_trace_payload(
                tenant_id=who.tenant_id,
                trace_name=data.get("trace_name", ""),
                spans=data.get("spans", []),
                encrypt_metadata=data.get("encrypt_metadata", False),
                fallback_used=degraded,
            )
        except TraceKeyUnavailable as exc:
            raise AuthGuardError(503, "key_unavailable", "Trace encryption is unavailable.") from exc

    def progress(self, row: Row, cursor: str) -> Iterator[str]:
        try:
            for step in resume_progress(row, cursor):
                yield frame("progress", {"record_id": row["id"], **step}, event_id(row, step))
        except ValueError as exc:
            raise serializers.ValidationError("Invalid checkpoint.") from exc
        yield frame("completed", row["payload_json"]["cloudevent"])
