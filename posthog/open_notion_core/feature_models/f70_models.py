"""Isolated Layer 1 Django ORM model for R07-F70."""

from __future__ import annotations

from posthog.open_notion_core.batch1_models import OpenNotionFeatureStateBase


class OpenNotionF70KafkaTailSamplingEngine(OpenNotionFeatureStateBase):
    """R07-F70: Kafka Adaptive Tail-Based Sampling Engine records."""

    class Meta:
        app_label = "open_notion_core"
        db_table = "open_notion_kafka_tail_sampling_engines_f70"
