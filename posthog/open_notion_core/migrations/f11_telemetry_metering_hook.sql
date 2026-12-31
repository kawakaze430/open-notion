-- Additional indexes on the feature table created by the matching Django migration.
CREATE INDEX idx_on_f11_tenant_del_ts
    ON open_notion_telemetry_slo_windows_f11 (tenant_id, is_deleted, created_at DESC);
CREATE INDEX idx_on_f11_tenant_idem
    ON open_notion_telemetry_slo_windows_f11 (tenant_id, actor_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;
CREATE INDEX idx_on_f11_tenant_domain_ref
    ON open_notion_telemetry_slo_windows_f11 (tenant_id, domain_ref);
CREATE INDEX idx_on_f11_tenant_risk_cost
    ON open_notion_telemetry_slo_windows_f11 (tenant_id, risk_score DESC, cost_usd_micros DESC);
