-- Layer 1 PostgreSQL DDL migration for R07-F72: Automated Release-Version Regression Scorecard (Issue #3)
-- Idempotent normalized schema with composite tenant_id indexes, optimistic locking version,
-- and hardened indexed domain columns (domain_ref, actor_id, risk_score, cost_usd_micros).

CREATE TABLE IF NOT EXISTS open_notion_release_regression_scorecards_f72 (
    id UUID PRIMARY KEY,
    tenant_id VARCHAR(128) NOT NULL,
    idempotency_key VARCHAR(255) NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'completed',
    domain_ref VARCHAR(128) NOT NULL DEFAULT '',
    actor_id VARCHAR(128) NOT NULL DEFAULT '',
    risk_score DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    cost_usd_micros BIGINT NOT NULL DEFAULT 0,
    payload_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    audit_checksum VARCHAR(64) NOT NULL,
    latency_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    version INTEGER NOT NULL DEFAULT 1,
    is_deleted BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_on_f72_tenant_del_ts
    ON open_notion_release_regression_scorecards_f72 (tenant_id, is_deleted, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_on_f72_tenant_idem
    ON open_notion_release_regression_scorecards_f72 (tenant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_on_f72_tenant_domain_ref
    ON open_notion_release_regression_scorecards_f72 (tenant_id, domain_ref);

CREATE INDEX IF NOT EXISTS idx_on_f72_tenant_risk_cost
    ON open_notion_release_regression_scorecards_f72 (tenant_id, risk_score DESC, cost_usd_micros DESC);
