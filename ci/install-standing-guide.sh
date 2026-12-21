#!/usr/bin/env bash
set -euo pipefail
REPO="${1:-kawakaze430/open-notion}"
gh issue create --repo "${REPO}" \
  --title "Standing Engineering Guide & Verification Gate" \
  --body-file ci/standing-guide-issue.md
