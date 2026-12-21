# Open Notion deployment and incident runbook

## Deploy and roll back

1. Snapshot PostgreSQL and test restoring the snapshot on a disposable database. Confirm `open_notion_*` tables are absent for first deployment. Stop if manually installed legacy tables exist. Export and reconcile their schemas, actor ownership and ledger history before migration. Never fake the initial migration or guess actors on historic replays.
2. With the migration role, run `python manage.py migrate open_notion_core --plan` then `python manage.py migrate open_notion_core`. Confirm `0002_immutable_ledger` applied and the update/delete trigger is enabled. Restrict the application role to SELECT and INSERT on the ledger.
3. Provision principals as described in [controls](controls.md), deploy the backend before the frontend, and verify an allowed and a denied report request. Confirm a replay produces one row and one usage entry.
4. For rollback, stop writes, retain a verified snapshot and deploy the previous client and server. Keep the tables and trigger in place. Reversing the initial migration drops history. Only rehearse reversal on an empty disposable database. Restore the snapshot to a new database if the data itself requires recovery and reconcile the tenant sequence and hash chain before resuming writes.

## Rotate signing material

Generate a random secret of at least 32 bytes in the deployment secret manager. Use a separate key for each environment and purpose. Rotate `OPEN_NOTION_SIGNING_SECRET` across all replicas in one coordinated rollout and reissue bearer tokens. Old signatures must fail. Missing or short secrets return 503. Never print credentials or store raw API keys in reports.

## Revoke access

Deactivate an API key by its lookup hash or set the matching membership inactive for a session or bearer. Revoke machine keys separately. Verify denial on a fresh request and on replay. Inspect the tenant ledger for subsequent events and retain the evidence.

## Recover a provider

Inspect tenant buckets and circuit state. After five failures in 30 seconds the circuit opens. A single probe can hold the half-open state for 15 seconds. Record success only after the provider responds successfully. Record failure to reopen the circuit. Investigate sustained throttling before changing quotas.
