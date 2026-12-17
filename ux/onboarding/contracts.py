from __future__ import annotations

import json
import hashlib
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

FEATURE_ID: str = "R07-F19"
CANONICAL_OWNER: str = "R07"
CONTRACT_NAMESPACE: str = "internal.core.v1"
API_ENDPOINT: str = "/api/v2/open_notion/zero-friction-importer-interactive-templates"
CLOUDEVENT_TYPE: str = "com.strataiq.r07.zero_friction_importer_interactive_templates.v1"
CLOUDEVENT_SOURCE: str = "/strataiq/r07/ux/onboarding/zero-friction-importer-interactive-templates"
PRIMARY_TABLE: str = "open_notion_onboarding_progress_f19"
LCP_SLA_BUDGET_MS: float = 1200.0
GENESIS_AUDIT_HASH: str = "0" * 64


class OnboardingStage(StrEnum):
    STARTED = "STARTED"
    SOURCE_CONNECTED = "SOURCE_CONNECTED"
    TEMPLATE_SELECTED = "TEMPLATE_SELECTED"
    IMPORTED = "IMPORTED"
    ACTIVATED = "ACTIVATED"


VALID_STAGE_TRANSITIONS: dict[OnboardingStage, frozenset[OnboardingStage]] = {
    OnboardingStage.STARTED: frozenset({OnboardingStage.SOURCE_CONNECTED}),
    OnboardingStage.SOURCE_CONNECTED: frozenset({OnboardingStage.TEMPLATE_SELECTED}),
    OnboardingStage.TEMPLATE_SELECTED: frozenset({OnboardingStage.IMPORTED}),
    OnboardingStage.IMPORTED: frozenset({OnboardingStage.ACTIVATED}),
    OnboardingStage.ACTIVATED: frozenset(),
}


class ImportSourceFormat(StrEnum):
    MARKDOWN = "markdown"
    NOTION = "notion"
    CONFLUENCE = "confluence"
    CSV = "csv"


class TemplateCategory(StrEnum):
    PRODUCT_WIKI = "product_wiki"
    PROJECT_TRACKER = "project_tracker"
    MEETING_NOTES = "meeting_notes"
    CRM_PIPELINE = "crm_pipeline"
    ENGINEERING_RFC = "engineering_rfc"


class Role(StrEnum):
    VIEWER = "viewer"
    EDITOR = "editor"
    ADMIN = "admin"


class OperationErrorCode(StrEnum):
    UNAUTHORIZED = "UNAUTHORIZED"
    FORBIDDEN = "FORBIDDEN"
    TENANT_MISMATCH = "TENANT_MISMATCH"
    NOT_FOUND = "NOT_FOUND"
    INVALID_TRANSITION = "INVALID_TRANSITION"
    IDEMPOTENCY_CONFLICT = "IDEMPOTENCY_CONFLICT"
    VALIDATION_ERROR = "VALIDATION_ERROR"
    LCP_SLA_BREACH = "LCP_SLA_BREACH"
    AUDIT_INTEGRITY_ERROR = "AUDIT_INTEGRITY_ERROR"


class OnboardingError(Exception):
    def __init__(
        self,
        detail: str,
        *,
        status_code: int = 400,
        error_code: OperationErrorCode = OperationErrorCode.VALIDATION_ERROR,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(detail)
        self.detail = detail
        self.status_code = status_code
        self.error_code = error_code
        self.metadata: dict[str, Any] = metadata or {}

    def to_payload(self) -> dict[str, Any]:
        return {
            "error": self.error_code.value,
            "detail": self.detail,
            "feature_id": FEATURE_ID,
            "metadata": self.metadata,
        }


class AuthenticationError(OnboardingError):
    def __init__(self, detail: str = "Authentication required") -> None:
        super().__init__(detail, status_code=401, error_code=OperationErrorCode.UNAUTHORIZED)


class AuthorizationError(OnboardingError):
    def __init__(
        self,
        detail: str = "Insufficient permissions",
        *,
        error_code: OperationErrorCode = OperationErrorCode.FORBIDDEN,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(detail, status_code=403, error_code=error_code, metadata=metadata)


class TenantIsolationError(AuthorizationError):
    def __init__(self, detail: str = "Cross-tenant access denied") -> None:
        super().__init__(detail, error_code=OperationErrorCode.TENANT_MISMATCH)


class ResourceNotFoundError(OnboardingError):
    def __init__(self, detail: str = "Resource not found") -> None:
        super().__init__(detail, status_code=404, error_code=OperationErrorCode.NOT_FOUND)


class InvalidStageTransitionError(OnboardingError):
    def __init__(self, current_stage: OnboardingStage, target_stage: OnboardingStage) -> None:
        super().__init__(
            f"Invalid onboarding transition from {current_stage.value} to {target_stage.value}",
            status_code=409,
            error_code=OperationErrorCode.INVALID_TRANSITION,
            metadata={"current_stage": current_stage.value, "target_stage": target_stage.value},
        )


class IdempotencyConflictError(OnboardingError):
    def __init__(self, idempotency_key: str) -> None:
        super().__init__(
            f"Idempotency key '{idempotency_key}' was already used with a conflicting payload",
            status_code=409,
            error_code=OperationErrorCode.IDEMPOTENCY_CONFLICT,
            metadata={"idempotency_key": idempotency_key},
        )


class PayloadValidationError(OnboardingError):
    def __init__(self, detail: str, *, metadata: dict[str, Any] | None = None) -> None:
        super().__init__(
            detail,
            status_code=422,
            error_code=OperationErrorCode.VALIDATION_ERROR,
            metadata=metadata,
        )


class LcpSlaBreachError(OnboardingError):
    def __init__(self, lcp_ms: float, budget_ms: float = LCP_SLA_BUDGET_MS) -> None:
        super().__init__(
            f"Measured LCP {lcp_ms:.1f}ms exceeds SLA budget (< {budget_ms:.1f}ms)",
            status_code=422,
            error_code=OperationErrorCode.LCP_SLA_BREACH,
            metadata={"lcp_ms": lcp_ms, "budget_ms": budget_ms},
        )


def utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def canonical_json(data: Any) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def compute_sha256_hex(payload: str) -> str:
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def is_valid_transition(current_stage: OnboardingStage, target_stage: OnboardingStage) -> bool:
    return target_stage in VALID_STAGE_TRANSITIONS.get(current_stage, frozenset())
