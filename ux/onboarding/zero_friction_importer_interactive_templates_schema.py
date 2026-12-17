from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from .contracts import (
    CLOUDEVENT_SOURCE,
    CLOUDEVENT_TYPE,
    FEATURE_ID,
    ImportSourceFormat,
    OnboardingStage,
    TemplateCategory,
)


class NormalizedBlock(BaseModel):
    model_config = ConfigDict(extra="forbid")

    block_id: str
    block_type: str
    text: str
    level: int = 0
    checked: bool | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    children: list[NormalizedBlock] = Field(default_factory=list)


class NormalizedDocumentAST(BaseModel):
    model_config = ConfigDict(extra="forbid")

    document_id: str
    title: str
    source_format: ImportSourceFormat
    blocks: list[NormalizedBlock]
    sanitized: bool = True
    stripped_unsafe_tokens: int = 0
    content_sha256: str
    warnings: list[str] = Field(default_factory=list)


class InteractiveTemplateSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    template_id: str
    name: str
    category: TemplateCategory
    description: str
    estimated_setup_ms: float
    variables: list[str] = Field(default_factory=list)
    blocks: list[NormalizedBlock] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)


class StartOnboardingRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    workspace_name: str = Field(min_length=1, max_length=120)
    lcp_ms: float = Field(default=420.0, ge=0.0)
    enforce_lcp_sla: bool = True
    metadata: dict[str, Any] = Field(default_factory=dict)


class ConnectSourceRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_format: ImportSourceFormat
    source_name: str = Field(min_length=1, max_length=160)
    raw_content: str = Field(min_length=1)
    lcp_ms: float = Field(default=380.0, ge=0.0)
    enforce_lcp_sla: bool = True


class SelectTemplateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    template_id: str = Field(min_length=1, max_length=100)
    template_variables: dict[str, str] = Field(default_factory=dict)
    lcp_ms: float = Field(default=350.0, ge=0.0)
    enforce_lcp_sla: bool = True


class ExecuteImportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_space: str = Field(default="General", min_length=1, max_length=120)
    merge_with_template: bool = True
    lcp_ms: float = Field(default=490.0, ge=0.0)
    enforce_lcp_sla: bool = True


class ActivateWorkspaceRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    lcp_ms: float = Field(default=310.0, ge=0.0)
    enforce_lcp_sla: bool = True
    enable_guided_tour: bool = True


class TransitionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_stage: OnboardingStage
    lcp_ms: float = Field(default=350.0, ge=0.0)
    enforce_lcp_sla: bool = True
    source_format: ImportSourceFormat | None = None
    source_name: str | None = None
    raw_content: str | None = None
    template_id: str | None = None
    template_variables: dict[str, str] = Field(default_factory=dict)
    target_space: str = "General"
    merge_with_template: bool = True
    enable_guided_tour: bool = True


class AuditTrailEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    entry_id: str
    sequence: int
    tenant_id: str
    progress_id: str
    actor: str
    action: str
    from_stage: OnboardingStage | None = None
    to_stage: OnboardingStage
    lcp_ms: float
    timestamp: str
    payload_hash: str
    prev_hash: str
    entry_hash: str


class AuditVerificationReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    progress_id: str
    tenant_id: str
    valid: bool
    checked_entries: int
    broken_at_sequence: int | None = None
    reason: str | None = None


class OnboardingProgressRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    progress_id: str
    tenant_id: str
    owner_subject: str
    workspace_name: str
    stage: OnboardingStage
    source_format: ImportSourceFormat | None = None
    source_name: str | None = None
    imported_ast: NormalizedDocumentAST | None = None
    selected_template_id: str | None = None
    instantiated_template_blocks: list[NormalizedBlock] = Field(default_factory=list)
    merged_blocks: list[NormalizedBlock] = Field(default_factory=list)
    target_space: str | None = None
    lcp_samples_ms: list[float] = Field(default_factory=list)
    max_lcp_ms: float = 0.0
    lcp_sla_compliant: bool = True
    degraded_mode: bool = False
    fallback_reason: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    created_at: str
    updated_at: str
    version: int = 1


class CloudEventEnvelope(BaseModel):
    model_config = ConfigDict(extra="forbid")

    specversion: str = "1.0"
    id: str
    source: str = CLOUDEVENT_SOURCE
    type: str = CLOUDEVENT_TYPE
    subject: str
    time: str
    datacontenttype: str = "application/json"
    tenantid: str
    featureid: str = FEATURE_ID
    data: dict[str, Any] = Field(default_factory=dict)


class OtelMetricsSnapshot(BaseModel):
    model_config = ConfigDict(extra="forbid")

    service_name: str = "strataiq.ux.onboarding.r07_f19"
    feature_id: str = FEATURE_ID
    generated_at: str
    counters: dict[str, int] = Field(default_factory=dict)
    gauges: dict[str, float] = Field(default_factory=dict)
    histograms: dict[str, dict[str, float]] = Field(default_factory=dict)
