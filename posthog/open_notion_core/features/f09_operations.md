# R22 relationship checks

Set OPEN_NOTION_R22_URL to the HTTPS base of the trusted Authzed gateway and mount OPEN_NOTION_R22_TOKEN from the service secret store. Configure workspace and user identifiers as tenant/local-id. The API binds both IDs to the authenticated tenant. Every call needs a fresh positive decision and a revision, including repeated requests. Never supply tuples as client evidence of access.

Read access uses the view permission on the tenant workspace. Grant and revoke require manage on the specified resource. The audit row and queued mutation commit with usage and idempotency. A successful enqueue does not grant a permission. Authorization is effective only when the provider confirms it. A denied or unavailable provider blocks authorization. A worker can call replay_tenant_outbox for one tenant in batches of at most 100. A failed delivery remains pending and holds later events in order. Reconcile an operator revocation before resuming replay.

R22 checks share a per-tenant bucket with 60 tokens and refill at one token per second. Each check costs one token plus one for each provider failure in the last 30 seconds. Five failures in that window open the circuit for 30 seconds, including when some calls succeeded. A successful recovery probe closes it. A limited request returns 429 before contacting R22. A blocked outbox item stays pending.

Apply the reversible migration after the Foundation ledger. Keep the existing reliability incident table and outbox names. Retain audit and replay records according to tenant policy. Drain the worker and back up both tables before a rollback. Reversing the migration drops those tables. Never reverse the usage ledger to undo a relationship.

Run the migrated tests in test_f09_isolated.py and the contract tests in test_f09_permissions.py. For a live browser test, provision the disposable user in R22 and run browser_f09.py after building the frontend.
