"""Positive and negative regression tests for scripts/ci/verify-pr-evidence.mjs."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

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


@pytest.mark.parametrize(
    "body",
    [
        "{}",
        "not json",
        '{"total":"1","passed":1,"failed":0,"skipped":0}',
        '{"total":1,"passed":1,"failed":-1,"skipped":0}',
        '{"total":0,"passed":0,"failed":0,"skipped":0}',
    ],
)
def test_report_requires_exact_real_counts(tmp_path: Path, body: str) -> None:
    report = tmp_path / "counts"
    report.write_text(body)
    diff = tmp_path / "changes"
    diff.write_text("+++ b/main.py\n+import math\n")
    result = _run_gate("--test-report", str(report), "--diff", str(diff), "--commit-msg", "Part of #3")
    assert result.returncode == 1
    assert "report" in result.stderr


def test_event_and_diff_are_enforced(tmp_path: Path) -> None:
    event = tmp_path / "event"
    report = tmp_path / "results"
    diff = tmp_path / "changes"
    report.write_text(json.dumps({"total": 7, "passed": 7, "failed": 0, "skipped": 0}))
    event.write_text(json.dumps({"pull_request": {"title": "Feature", "body": "Fix #3"}}))
    diff.write_text("+++ b/posthog/open_notion_core/views.py\n+import math\n")
    args = ("--test-report", str(report), "--diff", str(diff), "--event", str(event), "--commit-msg", "Part of #2")
    assert _run_gate(*args).returncode == 1
    event.write_text(json.dumps({"pull_request": {"title": "Feature", "body": "Part of #3"}}))
    assert _run_gate(*args).returncode == 0
    diff.write_text("")
    assert _run_gate(*args).returncode == 1
    diff.write_text("+++ b/.github/workflows/open-notion.yml\n+ continue-on-error: true\n")
    assert "workflow-continue-on-error" in _run_gate(*args).stderr
