"""Authenticated R07-F02 API and roadmap alias."""

from __future__ import annotations

from posthog.open_notion_core.auth_guard import AuthenticatedPrincipal, AuthGuardError
from posthog.open_notion_core.batch1_repository import Batch1Repository
from posthog.open_notion_core.feature_api import FeatureView, Result, Row
from posthog.open_notion_core.feature_models.f02_models import OpenNotionF02EvaluatorState
from posthog.open_notion_core.features.f02_pipeline import evaluate_streaming_chunks


class StreamingLlmQualityEvaluatorsView(FeatureView):
    feature = "R07-F02"
    repo = Batch1Repository(OpenNotionF02EvaluatorState)
    fields = frozenset({"evaluator_name", "chunks", "max_concurrency"})
    service = "r07-f02-evaluators"

    def compute(self, who: AuthenticatedPrincipal, key: str, data: Row, degraded: bool) -> Result:
        name = data.get("evaluator_name")
        if not isinstance(name, str) or not 0 < len(name.strip()) <= 128:
            raise ValueError("Invalid evaluator name.")
        try:
            payload, checksum = evaluate_streaming_chunks(
                tenant_id=who.tenant_id,
                evaluator_name=name,
                chunks=data.get("chunks", []),
                max_concurrency=data.get("max_concurrency", 8),
                fallback_used=degraded,
            )
        except PermissionError as exc:
            raise AuthGuardError(403, "tenant_mismatch", "Cross-project chunk refused.") from exc
        except BufferError as exc:
            raise AuthGuardError(429, "capacity", "Retry after the active batch finishes.") from exc
        return Result(payload, checksum, payload["accepted_chunks"], 0)
