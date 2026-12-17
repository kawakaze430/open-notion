from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

FEATURE_ID = "R07-F23"
OWNER_ID = "R37"
OWNERSHIP_CONTRACT = "OWN-15"
ADAPTER_MODE = "THIN-ADAPTER"
EMBED_JWT_CONTRACT = "contracts.bi.embed.jwt.v1"
API_BASE_PATH = "/api/v2/open_notion/r37-embedded-analytics-executive-dashboards"
CLOUDEVENT_TYPE = "com.strataiq.r07.r37_embedded_analytics_executive_dashboards.v1"
CLOUDEVENT_SOURCE = "/strataiq/analytics/bi/r37-embedded-analytics-executive-dashboards"
CLOUDEVENT_SPECVERSION = "1.0"
PRIMARY_TABLE_NAME = "open_notion_report_schedules_f23"
MAX_EMBED_JWT_TTL_SECONDS = 900
DEFAULT_EMBED_JWT_TTL_SECONDS = 300
WIDGET_RENDER_P95_SLA_MS = 250.0


def utc_now() -> datetime:
    return datetime.now(tz=UTC)


class EmbedSigningAlgorithm(StrEnum):
    RS256 = "RS256"
    HS256 = "HS256"


class ScheduleFrequency(StrEnum):
    HOURLY = "hourly"
    DAILY = "daily"
    WEEKLY = "weekly"
    MONTHLY = "monthly"


class ScheduleStatus(StrEnum):
    ACTIVE = "active"
    PAUSED = "paused"
    DEGRADED = "degraded"
    ARCHIVED = "archived"


class DeliveryChannel(StrEnum):
    EMAIL = "email"
    SLACK = "slack"
    WEBHOOK = "webhook"
    EMBED_SNAPSHOT = "embed_snapshot"


class WidgetType(StrEnum):
    KPI_CARD = "kpi_card"
    TIME_SERIES = "time_series"
    FUNNEL = "funnel"
    COHORT_TABLE = "cohort_table"
    EXECUTIVE_SUMMARY = "executive_summary"


class EngineHealthStatus(StrEnum):
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    UNAVAILABLE = "unavailable"


class BIError(Exception):
    status_code: int = 500
    code: str = "bi_internal_error"

    def __init__(self, detail: str, *, status_code: int | None = None, code: str | None = None) -> None:
        super().__init__(detail)
        self.detail = detail
        if status_code is not None:
            self.status_code = status_code
        if code is not None:
            self.code = code


class AuthenticationError(BIError):
    status_code = 401
    code = "authentication_failed"


class AuthorizationError(BIError):
    status_code = 403
    code = "permission_denied"


class TenantIsolationError(BIError):
    status_code = 403
    code = "tenant_isolation_violation"


class NotFoundError(BIError):
    status_code = 404
    code = "resource_not_found"


class IdempotencyConflictError(BIError):
    status_code = 409
    code = "idempotency_conflict"


class ValidationError(BIError):
    status_code = 422
    code = "validation_error"


class EmbedTokenError(BIError):
    status_code = 401
    code = "embed_token_invalid"


class TenantRLSFilter(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(min_length=1, max_length=128)
    workspace_id: str | None = Field(default=None, max_length=128)
    region: str | None = Field(default=None, max_length=64)
    allowed_department_ids: list[str] = Field(default_factory=list)
    row_filter_expression: str = Field(default="", max_length=512)


class EmbedJWTClaims(BaseModel):
    model_config = ConfigDict(extra="forbid")

    iss: str = Field(min_length=1)
    sub: str = Field(min_length=1)
    aud: str = Field(min_length=1)
    iat: int
    exp: int
    jti: str = Field(min_length=1)
    kid: str = Field(min_length=1)
    contract: str = Field(default=EMBED_JWT_CONTRACT)
    tenant_id: str = Field(min_length=1)
    rls: TenantRLSFilter
    dashboard_id: str = Field(min_length=1)
    allowed_widget_ids: list[str] = Field(min_length=1)


class EmbedTokenMintRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    dashboard_id: str = Field(min_length=1, max_length=128)
    allowed_widget_ids: list[str] = Field(min_length=1)
    ttl_seconds: int = Field(default=DEFAULT_EMBED_JWT_TTL_SECONDS)
    algorithm: EmbedSigningAlgorithm = Field(default=EmbedSigningAlgorithm.RS256)
    rls_workspace_id: str | None = Field(default=None, max_length=128)
    rls_region: str | None = Field(default=None, max_length=64)
    allowed_department_ids: list[str] = Field(default_factory=list)
    subject: str | None = Field(default=None, max_length=128)

    @field_validator("ttl_seconds")
    @classmethod
    def _validate_ttl(cls, value: int) -> int:
        if value < 1 or value > MAX_EMBED_JWT_TTL_SECONDS:
            raise ValueError(f"ttl_seconds must be between 1 and {MAX_EMBED_JWT_TTL_SECONDS} (15 minutes)")
        return value

    @field_validator("allowed_widget_ids")
    @classmethod
    def _validate_widgets(cls, value: list[str]) -> list[str]:
        cleaned = [item.strip() for item in value if item.strip()]
        if not cleaned:
            raise ValueError("allowed_widget_ids must contain at least one non-empty widget identifier")
        return list(dict.fromkeys(cleaned))


class EmbedTokenMintResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token: str
    kid: str
    algorithm: EmbedSigningAlgorithm
    contract: str = Field(default=EMBED_JWT_CONTRACT)
    issued_at: datetime
    expires_at: datetime
    ttl_seconds: int
    claims: EmbedJWTClaims


class EmbedTokenVerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token: str = Field(min_length=10)
    expected_dashboard_id: str | None = Field(default=None, max_length=128)
    required_widget_id: str | None = Field(default=None, max_length=128)


class EmbedTokenVerifyResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    valid: bool
    claims: EmbedJWTClaims | None = None
    reason: str | None = None
    remaining_ttl_seconds: int = 0


class ReportScheduleCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=200)
    dashboard_id: str = Field(min_length=1, max_length=128)
    widget_ids: list[str] = Field(min_length=1)
    frequency: ScheduleFrequency = Field(default=ScheduleFrequency.DAILY)
    cron_expression: str = Field(default="0 8 * * *", min_length=5, max_length=64)
    delivery_channel: DeliveryChannel = Field(default=DeliveryChannel.EMAIL)
    recipients: list[str] = Field(default_factory=list)
    timezone: str = Field(default="UTC", min_length=1, max_length=64)
    rls_workspace_id: str | None = Field(default=None, max_length=128)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("widget_ids")
    @classmethod
    def _validate_widget_ids(cls, value: list[str]) -> list[str]:
        cleaned = [item.strip() for item in value if item.strip()]
        if not cleaned:
            raise ValueError("widget_ids must contain at least one non-empty widget identifier")
        return list(dict.fromkeys(cleaned))


class ReportScheduleUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=200)
    widget_ids: list[str] | None = Field(default=None, min_length=1)
    frequency: ScheduleFrequency | None = None
    cron_expression: str | None = Field(default=None, min_length=5, max_length=64)
    delivery_channel: DeliveryChannel | None = None
    recipients: list[str] | None = None
    timezone: str | None = Field(default=None, min_length=1, max_length=64)
    status: ScheduleStatus | None = None
    metadata: dict[str, Any] | None = None


class ReportScheduleRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schedule_id: str
    tenant_id: str
    owner_id: str
    name: str
    dashboard_id: str
    widget_ids: list[str]
    frequency: ScheduleFrequency
    cron_expression: str
    delivery_channel: DeliveryChannel
    recipients: list[str]
    timezone: str
    status: ScheduleStatus
    rls_workspace_id: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    degraded_mode: bool = False
    created_at: datetime
    updated_at: datetime


class WidgetRenderRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    embed_token: str = Field(min_length=10)
    dashboard_id: str = Field(min_length=1, max_length=128)
    widget_id: str = Field(min_length=1, max_length=128)
    widget_type: WidgetType = Field(default=WidgetType.KPI_CARD)
    filters: dict[str, Any] = Field(default_factory=dict)


class WidgetRenderResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    render_id: str
    tenant_id: str
    dashboard_id: str
    widget_id: str
    widget_type: WidgetType
    render_ms: float
    sla_target_ms: float = Field(default=WIDGET_RENDER_P95_SLA_MS)
    within_sla: bool
    served_from_fallback: bool
    data: dict[str, Any]
    rendered_at: datetime


class AuditEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    seq: int
    entry_id: str
    tenant_id: str
    actor_id: str
    action: str
    resource_id: str
    payload_hash: str
    prev_hash: str
    entry_hash: str
    created_at: datetime


class AuditVerificationReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    valid: bool
    total_entries: int
    verified_entries: int
    broken_at_seq: int | None = None
    reason: str | None = None
    head_hash: str


class CloudEventEnvelope(BaseModel):
    model_config = ConfigDict(extra="forbid")

    specversion: str = Field(default=CLOUDEVENT_SPECVERSION)
    id: str
    source: str = Field(default=CLOUDEVENT_SOURCE)
    type: str = Field(default=CLOUDEVENT_TYPE)
    subject: str
    time: datetime
    datacontenttype: str = Field(default="application/json")
    tenantid: str
    data: dict[str, Any]


class MetricsSnapshot(BaseModel):
    model_config = ConfigDict(extra="forbid")

    feature_id: str = Field(default=FEATURE_ID)
    owner: str = Field(default=OWNER_ID)
    engine_status: EngineHealthStatus
    total_schedules: int
    total_tokens_minted: int
    total_tokens_verified: int
    total_widgets_rendered: int
    fallback_render_count: int
    p50_render_ms: float
    p95_render_ms: float
    sla_target_ms: float = Field(default=WIDGET_RENDER_P95_SLA_MS)
    sla_compliant: bool
    idempotency_hits: int
    idempotency_conflicts: int
    audit_chain_length: int
    captured_at: datetime
