# Open Notion access and usage controls

## Provisioning

The tenant identifier is the decimal PostHog team ID. For a session, provision exactly one active `OpenNotionTenantMembership` for the pair of team ID and user primary key. Assign a JSON list of explicit `open_notion:read`, `open_notion:write` or `open_notion:admin` permissions. Write includes read. Legacy `r07` permissions have equivalent scope. A PostHog user must still have access to the current team. A session without project context must have exactly one membership. Never derive grants from headers or the request body.

Machine identities use separate, high-entropy keys. Store only a short display prefix and the SHA-256 lookup hash in `OpenNotionApiKey`, together with a tenant, actor, expiration and least-privilege grants. Keep human and machine actor IDs distinct. Bearer tokens use `OPEN_NOTION_SIGNING_SECRET`, last at most one hour and require an active membership. See [rotation and rollback](incidents.md).

## Saved reports

Open **Usage reports** at the project route `/open-notion`. Use `/api/v2/open-notion/projects/{project_id}/usage-views/` for GET and POST. Append `{id}/` for detail GET, PATCH and DELETE. GET returns `items`, `next_cursor` and `can_write`. Request 1–100 rows with `limit` and pass the returned opaque `cursor` without modification. Amounts are decimal integer strings in microdollars. A GET with `stream=1`, `stream=true` or `Accept: text/event-stream` returns one `usage.snapshot` event and closes.

Send a new `Idempotency-Key` for each logical write and reuse it for transport retries. Session clients echo the GET response's `X-CSRFToken` header. Create with a JSON object such as `{"name":"Trace costs","feature_id":"R07-F01"}`. Supply both fields and the last observed `expected_version` on PATCH. DELETE takes only `expected_version`. Reload on HTTP 409. Report edits append one nonbillable `control-plane` unit. They never delete previous usage or refund data.

## Integrating another module

Use a Django migration and register the model in the application before exposing a URL. Adopt the same server-side checks, including rejection of tenant, actor, role, permission, user and organization headers. In one outer transaction reserve the key with `check_idempotency(tenant, actor, route, key, payload)`, supply the verified actor through repository `extra_fields`, version-check edits and deletes, append usage, then call `save_idempotency` with the same scope and response. Do not cache secrets. Preserve all prior entries. The API role must lack TRUNCATE, DDL and trigger-management privileges. Administrative migrations use a separate role.

See [verification](verification.md) for test commands. Before integrating a stacked PR, update its older helper calls and replace manual table deletion with transaction-isolated tests.
