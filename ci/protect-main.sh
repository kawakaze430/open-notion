#!/usr/bin/env bash
set -euo pipefail
REPO="${1:-kawakaze430/open-notion}"
gh api --method POST -H "Accept: application/vnd.github+json" \
  "/repos/${REPO}/rulesets" --input ci/main-rules.json
echo "Applied branch protection ruleset to ${REPO} (master)."
