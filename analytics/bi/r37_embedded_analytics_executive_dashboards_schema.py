from __future__ import annotations

from typing import Any

from .contracts import (
    ADAPTER_MODE,
    API_BASE_PATH,
    CLOUDEVENT_TYPE,
    EMBED_JWT_CONTRACT,
    FEATURE_ID,
    MAX_EMBED_JWT_TTL_SECONDS,
    OWNER_ID,
    OWNERSHIP_CONTRACT,
    PRIMARY_TABLE_NAME,
    WIDGET_RENDER_P95_SLA_MS,
    DeliveryChannel,
    EmbedSigningAlgorithm,
    EmbedTokenMintRequest,
    EmbedTokenMintResponse,
    EmbedTokenVerifyRequest,
    EmbedTokenVerifyResponse,
    MetricsSnapshot,
    ReportScheduleCreateRequest,
    ReportScheduleRecord,
    ReportScheduleUpdateRequest,
    ScheduleFrequency,
    ScheduleStatus,
    WidgetRenderRequest,
    WidgetRenderResponse,
    WidgetType,
)

REPORT_SCHEDULES_DDL = f"""
CREATE TABLE IF NOT EXISTS {PRIMARY_TABLE_NAME} (
    schedule_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    owner_id TEXT NOT NULL,
    name TEXT NOT NULL,
    dashboard_id TEXT NOT NULL,
    widget_ids_json TEXT NOT NULL,
    frequency TEXT NOT NULL,
    cron_expression TEXT NOT NULL,
    delivery_channel TEXT NOT NULL,
    recipients_json TEXT NOT NULL,
    timezone TEXT NOT NULL,
    status TEXT NOT NULL,
    rls_workspace_id TEXT,
    metadata_json TEXT NOT NULL,
    degraded_mode INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_{PRIMARY_TABLE_NAME}_tenant
    ON {PRIMARY_TABLE_NAME} (tenant_id, created_at DESC);
"""

IDEMPOTENCY_DDL = """
CREATE TABLE IF NOT EXISTS open_notion_idempotency_f23 (
    tenant_id TEXT NOT NULL,
    scope TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, scope, idempotency_key)
);
"""

AUDIT_CHAIN_DDL = """
CREATE TABLE IF NOT EXISTS open_notion_audit_chain_f23 (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    entry_id TEXT NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    action TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_open_notion_audit_chain_f23_tenant
    ON open_notion_audit_chain_f23 (tenant_id, seq DESC);
"""

WIDGET_CACHE_DDL = """
CREATE TABLE IF NOT EXISTS open_notion_widget_cache_f23 (
    tenant_id TEXT NOT NULL,
    dashboard_id TEXT NOT NULL,
    widget_id TEXT NOT NULL,
    widget_type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, dashboard_id, widget_id)
);
"""

ALL_SQLITE_DDL: tuple[str, ...] = (
    REPORT_SCHEDULES_DDL,
    IDEMPOTENCY_DDL,
    AUDIT_CHAIN_DDL,
    WIDGET_CACHE_DDL,
)


def get_contract_schema_bundle() -> dict[str, Any]:
    """Return JSON schemas and contract metadata for OpenAPI and contract testing."""
    return {
        "feature_id": FEATURE_ID,
        "owner": OWNER_ID,
        "ownership_contract": OWNERSHIP_CONTRACT,
        "adapter_mode": ADAPTER_MODE,
        "embed_jwt_contract": EMBED_JWT_CONTRACT,
        "api_base_path": API_BASE_PATH,
        "cloudevent_type": CLOUDEVENT_TYPE,
        "primary_table": PRIMARY_TABLE_NAME,
        "max_embed_jwt_ttl_seconds": MAX_EMBED_JWT_TTL_SECONDS,
        "widget_render_p95_sla_ms": WIDGET_RENDER_P95_SLA_MS,
        "schemas": {
            "EmbedTokenMintRequest": EmbedTokenMintRequest.model_json_schema(),
            "EmbedTokenMintResponse": EmbedTokenMintResponse.model_json_schema(),
            "EmbedTokenVerifyRequest": EmbedTokenVerifyRequest.model_json_schema(),
            "EmbedTokenVerifyResponse": EmbedTokenVerifyResponse.model_json_schema(),
            "ReportScheduleCreateRequest": ReportScheduleCreateRequest.model_json_schema(),
            "ReportScheduleUpdateRequest": ReportScheduleUpdateRequest.model_json_schema(),
            "ReportScheduleRecord": ReportScheduleRecord.model_json_schema(),
            "WidgetRenderRequest": WidgetRenderRequest.model_json_schema(),
            "WidgetRenderResponse": WidgetRenderResponse.model_json_schema(),
            "MetricsSnapshot": MetricsSnapshot.model_json_schema(),
        },
    }


try:
    from django.core.exceptions import ImproperlyConfigured as _DjangoImproperlyConfigured

    _DRF_IMPORT_ERRORS: tuple[type[BaseException], ...] = (
        ImportError,
        _DjangoImproperlyConfigured,
        RuntimeError,
    )
except ImportError:
    _DRF_IMPORT_ERRORS = (ImportError, RuntimeError)

DRF_SERIALIZERS_AVAILABLE = False
SERIALIZER_REGISTRY: dict[str, Any] = {}

try:
    from django.conf import settings as _django_settings
    from django.core.exceptions import ImproperlyConfigured as _ImproperlyConfigured

    if not _django_settings.configured:
        raise _ImproperlyConfigured("Django settings are not configured")

    from rest_framework import serializers as _drf_serializers

    class ReportScheduleCreateSerializer(_drf_serializers.Serializer):  # type: ignore[type-arg]
        name = _drf_serializers.CharField(max_length=200)
        dashboard_id = _drf_serializers.CharField(max_length=128)
        widget_ids = _drf_serializers.ListField(child=_drf_serializers.CharField(max_length=128), min_length=1)
        frequency = _drf_serializers.ChoiceField(
            choices=[item.value for item in ScheduleFrequency],
            default=ScheduleFrequency.DAILY.value,
        )
        cron_expression = _drf_serializers.CharField(default="0 8 * * *", max_length=64)
        delivery_channel = _drf_serializers.ChoiceField(
            choices=[item.value for item in DeliveryChannel],
            default=DeliveryChannel.EMAIL.value,
        )
        recipients = _drf_serializers.ListField(child=_drf_serializers.CharField(max_length=256), default=list)
        timezone = _drf_serializers.CharField(default="UTC", max_length=64)
        rls_workspace_id = _drf_serializers.CharField(required=False, allow_null=True, max_length=128)
        metadata = _drf_serializers.DictField(default=dict)

    class ReportScheduleResponseSerializer(_drf_serializers.Serializer):  # type: ignore[type-arg]
        schedule_id = _drf_serializers.CharField()
        tenant_id = _drf_serializers.CharField()
        owner_id = _drf_serializers.CharField()
        name = _drf_serializers.CharField()
        dashboard_id = _drf_serializers.CharField()
        widget_ids = _drf_serializers.ListField(child=_drf_serializers.CharField())
        frequency = _drf_serializers.ChoiceField(choices=[item.value for item in ScheduleFrequency])
        cron_expression = _drf_serializers.CharField()
        delivery_channel = _drf_serializers.ChoiceField(choices=[item.value for item in DeliveryChannel])
        recipients = _drf_serializers.ListField(child=_drf_serializers.CharField())
        timezone = _drf_serializers.CharField()
        status = _drf_serializers.ChoiceField(choices=[item.value for item in ScheduleStatus])
        rls_workspace_id = _drf_serializers.CharField(allow_null=True, required=False)
        metadata = _drf_serializers.DictField()
        degraded_mode = _drf_serializers.BooleanField()
        created_at = _drf_serializers.DateTimeField()
        updated_at = _drf_serializers.DateTimeField()

    class EmbedTokenMintSerializer(_drf_serializers.Serializer):  # type: ignore[type-arg]
        dashboard_id = _drf_serializers.CharField(max_length=128)
        allowed_widget_ids = _drf_serializers.ListField(child=_drf_serializers.CharField(max_length=128), min_length=1)
        ttl_seconds = _drf_serializers.IntegerField(min_value=1, max_value=MAX_EMBED_JWT_TTL_SECONDS, default=300)
        algorithm = _drf_serializers.ChoiceField(
            choices=[item.value for item in EmbedSigningAlgorithm],
            default=EmbedSigningAlgorithm.RS256.value,
        )
        rls_workspace_id = _drf_serializers.CharField(required=False, allow_null=True, max_length=128)
        rls_region = _drf_serializers.CharField(required=False, allow_null=True, max_length=64)
        allowed_department_ids = _drf_serializers.ListField(
            child=_drf_serializers.CharField(max_length=128),
            default=list,
        )
        subject = _drf_serializers.CharField(required=False, allow_null=True, max_length=128)

    class EmbedTokenVerifySerializer(_drf_serializers.Serializer):  # type: ignore[type-arg]
        token = _drf_serializers.CharField()
        expected_dashboard_id = _drf_serializers.CharField(required=False, allow_null=True, max_length=128)
        required_widget_id = _drf_serializers.CharField(required=False, allow_null=True, max_length=128)

    class WidgetRenderSerializer(_drf_serializers.Serializer):  # type: ignore[type-arg]
        embed_token = _drf_serializers.CharField()
        dashboard_id = _drf_serializers.CharField(max_length=128)
        widget_id = _drf_serializers.CharField(max_length=128)
        widget_type = _drf_serializers.ChoiceField(
            choices=[item.value for item in WidgetType],
            default=WidgetType.KPI_CARD.value,
        )
        filters = _drf_serializers.DictField(default=dict)

    class AuditVerificationSerializer(_drf_serializers.Serializer):  # type: ignore[type-arg]
        valid = _drf_serializers.BooleanField()
        total_entries = _drf_serializers.IntegerField()
        verified_entries = _drf_serializers.IntegerField()
        broken_at_seq = _drf_serializers.IntegerField(allow_null=True)
        reason = _drf_serializers.CharField(allow_null=True)
        head_hash = _drf_serializers.CharField()

    class MetricsSnapshotSerializer(_drf_serializers.Serializer):  # type: ignore[type-arg]
        feature_id = _drf_serializers.CharField()
        owner = _drf_serializers.CharField()
        engine_status = _drf_serializers.CharField()
        total_schedules = _drf_serializers.IntegerField()
        total_tokens_minted = _drf_serializers.IntegerField()
        total_tokens_verified = _drf_serializers.IntegerField()
        total_widgets_rendered = _drf_serializers.IntegerField()
        fallback_render_count = _drf_serializers.IntegerField()
        p50_render_ms = _drf_serializers.FloatField()
        p95_render_ms = _drf_serializers.FloatField()
        sla_target_ms = _drf_serializers.FloatField()
        sla_compliant = _drf_serializers.BooleanField()
        idempotency_hits = _drf_serializers.IntegerField()
        idempotency_conflicts = _drf_serializers.IntegerField()
        audit_chain_length = _drf_serializers.IntegerField()
        captured_at = _drf_serializers.DateTimeField()

    SERIALIZER_REGISTRY.update(
        {
            "ReportScheduleCreateSerializer": ReportScheduleCreateSerializer,
            "ReportScheduleResponseSerializer": ReportScheduleResponseSerializer,
            "EmbedTokenMintSerializer": EmbedTokenMintSerializer,
            "EmbedTokenVerifySerializer": EmbedTokenVerifySerializer,
            "WidgetRenderSerializer": WidgetRenderSerializer,
            "AuditVerificationSerializer": AuditVerificationSerializer,
            "MetricsSnapshotSerializer": MetricsSnapshotSerializer,
        }
    )
    DRF_SERIALIZERS_AVAILABLE = True
except _DRF_IMPORT_ERRORS:
    DRF_SERIALIZERS_AVAILABLE = False
