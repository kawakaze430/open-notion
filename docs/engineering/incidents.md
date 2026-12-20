# Security & Production Incident Runbook (open-notion)

## 1. Auth Secret Rotation (`OPEN_NOTION_SIGNING_SECRET`)
- Rotate via deployment secret manager with >= 32-byte cryptographically random secret.
- The auth guard fails closed (HTTP 503 `auth_configuration_error`) if the secret is missing or weak.

## 2. API Key Compromise
- Set `OpenNotionApiKey.is_active = False` for the compromised `lookup_hash`; revocation takes effect immediately on the next request (HTTP 401).

## 3. Circuit Breaker / Rate Limit Storms
- Inspect `open_notion_circuit_breakers` and `open_notion_rate_limit_buckets` scoped by `tenant_id`.
- Reset via `record_circuit_success(tenant_id, service_key)` once downstream dependency health recovers.
