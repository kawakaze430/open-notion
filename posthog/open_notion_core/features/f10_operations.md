# R38 routing

Set OPEN_NOTION_R38_URL to the operator-managed HTTPS gateway and supply OPEN_NOTION_R38_TOKEN via the service secret store. OPEN_NOTION_R38_CATALOG is a JSON object keyed by tenant ID. Each tenant needs a cumulative budget_micros and models with model_id, provider, cost_per_1k_micros, p95_latency_ms and quality_score. Optional weights are ordered cost, latency, quality. Keep catalog updates under operator control.

The advisory lock covers the budget check through ledger commit. The gateway must enforce the supplied budget cap, return total_tokens and deduplicate the operation key. Only an explicit throttle selects another frontier model. An ambiguous failure returns an error so the caller can retry the same operation. The stored response omits the prompt and contains screened output.

Apply the registered migration after Foundation. Retain the immutable ledger even when routing traces are deleted. For rollback stop routing first and back up the trace table before reversing the migration. Run test_f10_policy.py, test_f10_isolated.py and the built-client browser_f10.py with a disposable R38 project before deploying.
