# Typed tool gateway

Configure OPEN_NOTION_MCP_TOOLS with a JSON object keyed by tool name. Each entry needs a nonempty version, R22 scope, requires_approval boolean and closed JSON Schema object. See tests/test_f12_approval.py for a search policy. Configure OPEN_NOTION_R22_URL and OPEN_NOTION_R38_URL as HTTPS origins and provision the corresponding \_TOKEN credentials. Set OPEN_NOTION_MCP_RECEIPT_KEY to an independent random signing key of at least 32 bytes.

POST the tool name and arguments. A protected tool returns an awaiting_approval record. A user with the R22 approve permission can PATCH its detail URL with decision approved or rejected and expected_version. The original caller resubmits the same tool and arguments with approval_id and a new idempotency key within five minutes. Any schema, scope, version, actor or argument change invalidates the grant. Revocation takes effect before response replay.

R38 must enforce the signed receipt and deduplicate by invocation ID, including across a local rollback. It must return the same binding and invocation_id with its result. R22 and R38 failures deny access or return a retryable error. Never execute a local fallback. Retain receipts through the retry window and purge expired records per tenant policy. Never retain raw arguments in approval records.

Use the F12 migration and ledger instead of the separate legacy #15 store. Stop invocations, reconcile remote receipts and archive grants before reversing the migration.
