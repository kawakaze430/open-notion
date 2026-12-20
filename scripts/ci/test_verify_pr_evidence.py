"""Positive and negative regression tests for scripts/ci/verify-pr-evidence.mjs."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "verify-pr-evidence.mjs"


def _run_gate(*extra_args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["node", str(SCRIPT), *extra_args],
        capture_output=True,
        text=True,
        check=False,
    )


def test_passes_with_clean_report_and_diff(tmp_path: Path) -> None:
    report = tmp_path / "report.json"
    report.write_text(json.dumps({"total": 12, "passed": 12, "failed": 0, "skipped": 0}), encoding="utf-8")
    diff = tmp_path / "clean.diff"
    diff.write_text("+++ b/posthog/open_notion_core/feature.py\n+digest = hashlib.sha256(b'ok').hexdigest()\n")
    res = _run_gate("--test-report", str(report), "--diff", str(diff), "--commit-msg", "feat: Part of #2 (R07-F01)")
    assert res.returncode == 0
    assert "PASSED" in res.stdout


def test_fails_closed_on_skipped_or_failed_tests(tmp_path: Path) -> None:
    report = tmp_path / "bad.json"
    report.write_text(json.dumps({"total": 5, "passed": 4, "failed": 0, "skipped": 1}), encoding="utf-8")
    res = _run_gate("--test-report", str(report))
    assert res.returncode == 1
    assert "skipped" in res.stderr


def test_fails_closed_on_spoofable_header_and_toy_hash_and_closes_issue(tmp_path: Path) -> None:
    report = tmp_path / "ok.json"
    report.write_text(json.dumps({"total": 3, "passed": 3, "failed": 0, "skipped": 0}), encoding="utf-8")
    diff = tmp_path / "bad.diff"
    diff.write_text(
        "+++ b/posthog/open_notion_core/bad.py\n"
        '+tid = request.headers.get("x-tenant-id")\n'
        "+h = hashlib.md5(b'bad').hexdigest()\n"
        '+sec = os.environ.get("OPEN_NOTION_SIGNING_SECRET", "hardcoded-fallback")\n'
    )
    res = _run_gate("--test-report", str(report), "--diff", str(diff), "--commit-msg", "Closes #2")
    assert res.returncode == 1
    assert "spoofable-identity-header-trust" in res.stderr
    assert "toy-hash-fnv-or-md5" in res.stderr
    assert "hardcoded-signing-secret-fallback" in res.stderr
    assert "Closes #2" in res.stderr
