#!/usr/bin/env bash
# Run both adapters, selecting the loopback gateway when no live key is configured.
# Usage:
#   bash e2e/run-e2e.sh              # both adapters, both suites
#   bash e2e/run-e2e.sh -t "(codex)" # only the codex arm (vitest -t name filter)
# Env overrides: POSTHOG_CODE_E2E_GATEWAY_URL, POSTHOG_CODE_E2E_CLAUDE_MODEL, POSTHOG_CODE_E2E_CODEX_MODEL, E2E_DEBUG=1
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AGENT_DIR="$(cd "$HERE/.." && pwd)"

cd "$AGENT_DIR"
pnpm test:e2e "$@"
