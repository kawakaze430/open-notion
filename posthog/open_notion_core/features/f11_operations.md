# Telemetry collection and recovery

Set OPEN_NOTION_OTLP_URL to the collector's HTTPS origin and OPEN_NOTION_OTLP_TOKEN to its scoped bearer credential. Use a collector that accepts OTLP/HTTP JSON on /v1/traces and deduplicates by trace and span ID. Schedule export_pending(tenant, limit=10) from features.f11_telemetry_metering_hook for each tenant in a worker. Keep secrets out of customer configuration.

Each accepted window records the original count and total microdollar cost in the ledger atomically. Reconcile ledger units with total_traces, including windows with no exported spans. Errors, high latency and anomalous costs take priority over head samples within the 1,000-span tenant queue. If critical spans cannot fit, retry the original request with the same key after draining. Monitor pending age, overflow_count and 429s.

A timeout or partial rejection leaves the window pending. Restore the collector and rerun the worker. A crash between acceptance and commit can resend the same IDs. Alert on repeated failures and never delete pending rows to clear a backlog. Retain delivered spans only for the tenant's tracing retention period. Preserve ledger totals and replay receipts through the billing and retry windows.

Use the F11 migration and table in place of the legacy #14 implementation. Before rollback stop producers, drain pending windows, archive receipts and reconcile the ledger. Back up the feature table before reversing the migration, which removes it.

Run the exporter outside a database transaction. The worker releases its row lock before contacting the collector. A crashed worker leaves a 30-second reservation. The next worker retries the same document with the same delivery key. A malformed or partial acknowledgement leaves the window pending.
