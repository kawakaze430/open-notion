# R07-F02 Streaming evaluator

Run `python manage.py serve_evaluators --cert /run/tls/server.crt --key /run/tls/server.key --bind 127.0.0.1:8443 --workers 8` with service credentials mounted read-only. Route TLS traffic for `/strataiq.r07.Evaluator/EvaluateStream` to that listener. Set a client deadline. Supply the authorization and idempotency-key metadata and optionally evaluator-name.

Send binary UTF-8 JSON messages with consecutive integer sequence numbers starting at zero and a text field. Read progress concurrently. Half-close the request to commit the batch. A cancelled partial stream has no usage entry. Retry an uncertain completion using the same key and exact batch. Back off on RESOURCE_EXHAUSTED. The REST trigger and gRPC commit share the same bounded evaluator and write path.

## Deployment and recovery

Apply the registered `0003_f02_streaming_evaluators` migration after `0002_immutable_ledger`. Before integrating further features, align the dependency and the migration pointer with the current app leaf. Test upgrade and reversal on a disposable copy. Start the API only after migration.

Exercise the migrated API with `uv run python -m pytest -c ci/pytest-open-notion.ini --confcutdir=posthog/open_notion_core posthog/open_notion_core/tests/test_f02_*.py` using the test settings and PostgreSQL variables from Open Notion verification. After building the frontend, explicitly run the same command with `posthog/open_notion_core/tests/browser_f02.py` and Chromium installed.

DELETE is version-checked and soft. Keep usage and replay history immutable under the tenant retention policy. For recovery, drain writers, snapshot the database and roll back the application first. Reversing the migration drops the feature table. Export retained records, verify the backup and confirm no dependent migrations before any reversal. Do not roll back usage history.
