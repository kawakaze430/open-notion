# Architectural & Security Controls (open-notion)

- **Zero Spoofable Identity Headers**: Enforced centrally in `posthog/open_notion_core/auth_guard.py` and statically audited by `scripts/ci/verify-pr-evidence.mjs`.
- **Immutable Usage Ledgers**: `open_notion_usage_ledger` is append-only; soft-deleting traces or sessions NEVER deletes or refunds ledger entries.
- **Branch Protection**: `master` requires passing `Lint, Typecheck & Regression Suite` and `Fail-Closed PR Evidence & Diff Gate` checks, 0 `continue-on-error` steps, and `Part of #2` / `Part of #3` references (never `Closes #2` or `Fixes #2`).
