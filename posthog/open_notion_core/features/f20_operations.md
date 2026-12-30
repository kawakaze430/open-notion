# Stripe test billing

Use a Stripe **test** endpoint at `/api/v2/open_notion/f20/stripe-billing/webhook/`. Subscribe to `invoice.paid`, `invoice.payment_succeeded`, and `customer.subscription.deleted`. Live events cannot activate a plan.

- Set `OPEN_NOTION_STRIPE_WEBHOOK_SECRETS` to the endpoint signing secret. During rotation supply the new and old secrets separated by a comma. Remove the old secret when Stripe stops signing with it.
- Map each test customer ID to its project ID string in the `OPEN_NOTION_STRIPE_CUSTOMERS` JSON object. Never reassign a customer between projects.
- Map each recurring price ID to `pro` or `enterprise` in the `OPEN_NOTION_STRIPE_PRICES` JSON object. An invoice must contain one mapped non-credit line and the entire line list. Investigate rejected invoices before retrying them.

Stripe signs the raw body. Keep the server clock in sync. The receiver accepts signatures within five minutes and stores normalized receipts. A second delivery of one invoice cannot add another ledger entry. Stripe supplies the amount paid after proration. Credits never activate a second tier. The paid interval includes its start and excludes its end. Cancellation ends access for that subscription even when older payments arrive later.

Submit usage to `/api/v2/open_notion/stripe-usage-metering-self-serve-billing/` with a fresh `Idempotency-Key` per operation. Retry the same body and key after an uncertain result. Use unique window IDs per project across all reporters. A sliding window must contain incremental usage only. Clients can check an expected tier but cannot activate it. Removing a report retains its usage and window IDs.

The process cache holds up to 1,024 plan and invoice ID pairs. Reads check the latest project receipt in PostgreSQL and the effective second. Append cancellations and corrections through the webhook. Editing or deleting existing receipts in place can invalidate those assumptions. Quota calculations always read the stored usage.

During a provider outage the last verified paid interval still applies until cancellation or expiry. Projects without an active receipt use the free limits. Reconcile rejected or delayed deliveries in the Stripe test dashboard and resend missing events. Check the ledger and receipt count before resuming usage submissions.

Keep receipts, deduplication records and window history through the full replay and financial retention period. Before reversing to `0002_immutable_ledger`, stop submissions and webhook delivery, export the F20 tables and back up the ledger and replay records together. Reversal drops the F20 tables. Restore them consistently before re-enabling delivery so prior retry records still reference valid data.
