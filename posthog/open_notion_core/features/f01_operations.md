# R07-F01 Trace replay

Supply a dedicated 32-byte random key encoded as base64 in `OPEN_NOTION_TRACE_ENCRYPTION_KEY` for encrypted metadata. Never reuse the login key. Keep previous keys recoverable for the retention period. When configuration is missing, encrypted creation fails with HTTP 503.

Use the record detail URL with `Accept: text/event-stream`. Save each progress ID and present it in `Last-Event-ID` on reconnect. A checkpoint belongs to one tenant-visible trace and version. A stale cursor returns 400 and requires a fresh read. The stream reads the checkpoints of the persisted execution. An outage in the pool selects the local deterministic compiler.

## Deployment and recovery

Apply the registered `0003_f01_llm_trace_explorer` migration after `0002_immutable_ledger`. Before integrating further features, align the dependency and the migration pointer with the current app leaf. Test upgrade and reversal on a disposable copy. Start the API only after migration.

Exercise the migrated API with `uv run python -m pytest -c ci/pytest-open-notion.ini --confcutdir=posthog/open_notion_core posthog/open_notion_core/tests/test_f01_*.py` using the test settings and PostgreSQL variables from Open Notion verification. After building the frontend, explicitly run the same command with `posthog/open_notion_core/tests/browser_f01.py` and Chromium installed.

DELETE is version-checked and soft. Keep usage and replay history immutable under the tenant retention policy. For recovery, drain writers, snapshot the database and roll back the application first. Reversing the migration drops the feature table. Export retained records, verify the backup and confirm no dependent migrations before any reversal. Do not roll back usage history.
