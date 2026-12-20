-- Open-Notion Core PostgreSQL DDL Migration (0001)
-- Normalized tenant-scoped persistence tables with composite indexes and optimistic locking.

CREATE TABLE IF NOT EXISTS open_notion_api_keys (
    id UUID PRIMARY KEY,
    tenant_id VARCHAR(128) NOT NULL,
    actor_id VARCHAR(128) NOT NULL,
    name VARCHAR(255) NOT NULL,
    key_prefix VARCHAR(16) NOT NULL,
    lookup_hash CHAR(64) NOT NULL UNIQUE,
    roles JSONB NOT NULL DEFAULT '[]'::jsonb,
    permissions JSONB NOT NULL DEFAULT '[]'::jsonb,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    expires_at TIMESTAMPTZ NULL,
    last_used_at TIMESTAMPTZ NULL,
    version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_on_apikey_tenant_active
    ON open_notion_api_keys (tenant_id, is_active);
CREATE INDEX IF NOT EXISTS idx_on_apikey_tenant_actor
    ON open_notion_api_keys (tenant_id, actor_id);

CREATE TABLE IF NOT EXISTS open_notion_tenant_memberships (
    id UUID PRIMARY KEY,
    tenant_id VARCHAR(128) NOT NULL,
    actor_id VARCHAR(128) NOT NULL,
    roles JSONB NOT NULL DEFAULT '[]'::jsonb,
    permissions JSONB NOT NULL DEFAULT '[]'::jsonb,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_on_membership_tenant_actor UNIQUE (tenant_id, actor_id)
);

CREATE INDEX IF NOT EXISTS idx_on_member_actor_active
    ON open_notion_tenant_memberships (actor_id, is_active);

CREATE TABLE IF NOT EXISTS open_notion_idempotency_records (
    id UUID PRIMARY KEY,
    tenant_id VARCHAR(128) NOT NULL,
    route_key VARCHAR(255) NOT NULL,
    idempotency_key VARCHAR(255) NOT NULL,
    request_sha256 CHAR(64) NOT NULL,
    status_code SMALLINT NOT NULL,
    response_body JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_on_idem_tenant_route_key UNIQUE (tenant_id, route_key, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_on_idem_tenant_created
    ON open_notion_idempotency_records (tenant_id, created_at DESC);

CREATE TABLE IF NOT EXISTS open_notion_rate_limit_buckets (
    id UUID PRIMARY KEY,
    tenant_id VARCHAR(128) NOT NULL,
    bucket_key VARCHAR(128) NOT NULL,
    tokens DOUBLE PRECISION NOT NULL DEFAULT 60.0,
    capacity DOUBLE PRECISION NOT NULL DEFAULT 60.0,
    refill_per_sec DOUBLE PRECISION NOT NULL DEFAULT 1.0,
    last_refill_epoch DOUBLE PRECISION NOT NULL,
    version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
    CONSTRAINT uq_on_rl_tenant_bucket UNIQUE (tenant_id, bucket_key)
);

CREATE TABLE IF NOT EXISTS open_notion_circuit_breakers (
    id UUID PRIMARY KEY,
    tenant_id VARCHAR(128) NOT NULL,
    service_key VARCHAR(128) NOT NULL,
    failure_timestamps JSONB NOT NULL DEFAULT '[]'::jsonb,
    state VARCHAR(16) NOT NULL DEFAULT 'closed' CHECK (state IN ('closed', 'open', 'half_open')),
    opened_until_epoch DOUBLE PRECISION NULL,
    version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_on_cb_tenant_service UNIQUE (tenant_id, service_key)
);

CREATE TABLE IF NOT EXISTS open_notion_usage_ledger (
    id UUID PRIMARY KEY,
    tenant_id VARCHAR(128) NOT NULL,
    feature_id VARCHAR(32) NOT NULL,
    actor_id VARCHAR(128) NOT NULL,
    resource_id VARCHAR(128) NOT NULL,
    units_consumed BIGINT NOT NULL DEFAULT 0 CHECK (units_consumed >= 0),
    cost_usd_micros BIGINT NOT NULL DEFAULT 0 CHECK (cost_usd_micros >= 0),
    entry_hash CHAR(64) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_on_ledger_tenant_feat_ts
    ON open_notion_usage_ledger (tenant_id, feature_id, created_at DESC);
