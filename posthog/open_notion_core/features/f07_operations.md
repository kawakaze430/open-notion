# R07-F07 Scrubbed ingress delivery

Configure a dedicated random `OPEN_NOTION_PII_KEY` of at least 32 characters separately from the bearer signing key. Configure `OPEN_NOTION_PII_ROUTES` with per-tenant Kafka topics such as `{"17":{"default":"scrubbed-17"}}`. Supply the operator-controlled producer JSON in `OPEN_NOTION_PII_KAFKA` via the secret manager with bootstrap.servers, TLS and the appropriate client credentials.

Schedule `python manage.py dispatch_scrubbed --tenant 17 --limit 20` on a restricted worker. The worker claims due redacted rows, sends the stored CloudEvent, and records delivery acknowledgments. An outage schedules bounded retries followed by a retained dead letter. A delivery acknowledgment can be lost after Kafka accepted the event. Consumers must deduplicate on the stable event ID.

After correcting delivery, a privileged operator can call `features.f07_dispatch.replay_dead_letter` in the application shell with tenant, record ID, event_id and expected_version. This requeues the redacted payload and does not create usage. Do not reload the original ingress request for replay.

## Deployment and recovery

Apply the registered `0003_f07_zero_pii_scrubbing` migration after `0002_immutable_ledger`. Before integrating further features, align the dependency and the migration pointer with the current app leaf. Test upgrade and reversal on a disposable copy. Start the API only after migration.

Exercise the migrated API with `uv run python -m pytest -c ci/pytest-open-notion.ini --confcutdir=posthog/open_notion_core posthog/open_notion_core/tests/test_f07_*.py` using the test settings and PostgreSQL variables from Open Notion verification. After building the frontend, explicitly run the same command with `posthog/open_notion_core/tests/browser_f07.py` and Chromium installed.

DELETE is version-checked and soft. Keep usage and replay history immutable under the tenant retention policy. For recovery, drain writers, snapshot the database and roll back the application first. Reversing the migration drops the feature table. Export retained records, verify the backup and confirm no dependent migrations before any reversal. Do not roll back usage history.
