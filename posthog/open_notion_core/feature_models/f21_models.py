"""Isolated Layer 1 Django ORM model for R07-F21."""

from __future__ import annotations

from django.db import models

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF21PerfBenchmarkRunState(OpenNotionFeatureStateBase):
    """R07-F21: Edge Caching, Streaming & Latency Optimization persistent state."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_perf_benchmark_runs_f21"
        indexes = [
            models.Index(fields=["tenant_id", "is_deleted", "created_at"], name="idx_on_f21_tenant_del_ts"),
            models.Index(fields=["tenant_id", "idempotency_key"], name="idx_on_f21_tenant_idem"),
        ]
