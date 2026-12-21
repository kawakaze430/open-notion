# Standing Engineering Guide & Verification Gate (open-notion)

All PRs targeting `master` MUST pass:

1. `Lint, Typecheck & Regression Suite` (`ruff format --check`, `ruff check`, `mypy`, `pytest` with 0 failed / 0 skipped).
2. `Fail-Closed PR Evidence & Diff Gate` (`scripts/ci/verify-pr-evidence.mjs`).
3. 4-Layer 100% Production Completion (Django ORM + PostgreSQL DDL SQL, real crypto & domain logic, fail-closed server-side auth, mounted React/TS CRUD UI).
4. Commit/PR reference uses `Part of #2` or `Part of #3` (NEVER `Closes #2` / `Fixes #2`).
