# R03 workflow outbox

Set OPEN_NOTION_R03_URL to the HTTPS endpoint and OPEN_NOTION_R03_SIGNING_KEY to an independent signing secret of 32 bytes or more. Run dispatch_pending(tenant, limit=20) on a recurring worker for each tenant. The F13 record itself is the outbox. It commits with its ledger entry and replay response. Never import the legacy #16 queue as a second producer.

Supply a producer event_id when several actors or requests can submit one logical event. A second enqueue for the same tenant, workflow, source and event ID returns 409. Always retry with the original request key. A receiver must verify the HMAC over the exact bytes, durably deduplicate the Idempotency-Key with the side effect, and return HTTP 2xx with the matching id and accepted set to true on both original and duplicate delivery. This covers worker failure after remote acceptance but before local commit.

Monitor next_attempt and dead_letter counts. Investigate routing and signatures during outages. PATCH the record with action replay and the current expected_version after remediation. The worker keeps the same event ID and signed body. A soft delete hides an audit record, leaving delivery obligations intact. Retain signed receipts and deduplication keys beyond the retry and replay period. Drain the outbox, archive receipts and back up the table before reversing the migration.

Run the dispatcher outside any surrounding database transaction. A worker claims an event for 30 seconds and releases its database lock before sending. A worker that loses the acknowledgement can retry the same event after the lease expires. A late response from an earlier worker cannot replace the new result.
