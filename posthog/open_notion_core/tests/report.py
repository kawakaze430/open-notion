"""Convert pytest's JUnit results without parsing human-facing console output."""

import sys
import json
from pathlib import Path

from defusedxml import ElementTree


def report(path: Path) -> dict[str, int]:
    root = ElementTree.parse(path).getroot()
    cases = root.findall(".//testcase")
    total = sum(int(x.attrib["tests"]) for x in root.iter("testsuite"))
    if not cases or total != len(cases):
        raise ValueError("Incomplete JUnit report")
    failed = sum(c.find("failure") is not None or c.find("error") is not None for c in cases)
    skipped = sum(c.find("skipped") is not None for c in cases)
    return {"total": total, "passed": total - failed - skipped, "failed": failed, "skipped": skipped}


if __name__ == "__main__":
    json.dump(report(Path(sys.argv[1])), sys.stdout)
