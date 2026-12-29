# R07-F03 FinOps reconciliation

Set `OPEN_NOTION_FINOPS_RATES` to a JSON map from tenant to provider to integer microdollars per token. For example, `{"17":{"model":2}}` prices four model tokens at eight microdollars. Missing tenant rates fail closed. Preserve event IDs and clocks through provider retries.

Run an ASGI server with DJANGO_SETTINGS_MODULE set and `posthog.open_notion_core.features.f03_asgi:application` behind a TLS WebSocket proxy on `/api/v2/open_notion/f03/finops/stream/`. Forward the Authorization header. Do not pass credentials in the query string. Limit frames to 2 MiB plus the binary header and checksum. Use `f03_frames.py` for the binary contract. DELTA_PUSH takes the REST payload plus idempotency_key. RECONNECT_CATCHUP takes a period. A reconnect reads the latest active snapshot, excluding internal receipts.

The reconciler serializes each tenant and period in PostgreSQL. A duplicated provider event cannot charge the ledger twice. For a disputed delta, preserve prior receipts and reconcile with the provider before retrying.

## Deployment and recovery

Apply the registered `0003_f03_finops_margin` migration after `0002_immutable_ledger`. Before integrating further features, align the dependency and the migration pointer with the current app leaf. Test upgrade and reversal on a disposable copy. Start the API only after migration.

Exercise the migrated API with `uv run python -m pytest -c ci/pytest-open-notion.ini --confcutdir=posthog/open_notion_core posthog/open_notion_core/tests/test_f03_*.py` using the test settings and PostgreSQL variables from Open Notion verification. After building the frontend, explicitly run the same command with `posthog/open_notion_core/tests/browser_f03.py` and Chromium installed.

DELETE is version-checked and soft. Keep usage and replay history immutable under the tenant retention policy. For recovery, drain writers, snapshot the database and roll back the application first. Reversing the migration drops the feature table. Export retained records, verify the backup and confirm no dependent migrations before any reversal. Do not roll back usage history.
