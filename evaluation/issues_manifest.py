"""Machine-readable contract validation for the issue-demo dataset."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

FindingKey = tuple[str, str, str]


def load_issues_manifest(path: Path) -> list[dict[str, Any]]:
    """Load and minimally validate the reviewed issue-demo contract."""
    items = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(items, list):
        raise ValueError("issues manifest must be a JSON array")
    for item in items:
        required = {
            "rule_id",
            "expected_status",
            "expected_severity",
            "expected_count",
            "description",
        }
        missing = required - set(item)
        if missing:
            raise ValueError(f"issues manifest entry is missing fields: {sorted(missing)}")
    return items


def validate_issues_manifest(
    findings: list[dict[str, Any]], manifest: list[dict[str, Any]]
) -> dict[str, list[dict[str, Any]]]:
    """Compare the complete finding multiset against the reviewed demo manifest."""
    actual = Counter(
        (item["rule_id"], item["status"], item["severity"])
        for item in findings
    )
    expected = Counter(
        {
            (item["rule_id"], item["expected_status"], item["expected_severity"]): item[
                "expected_count"
            ]
            for item in manifest
        }
    )
    missing = [
        {"rule_id": key[0], "status": key[1], "severity": key[2], "count": count}
        for key, count in (expected - actual).items()
    ]
    unexpected = [
        {"rule_id": key[0], "status": key[1], "severity": key[2], "count": count}
        for key, count in (actual - expected).items()
    ]
    return {"missing": missing, "unexpected": unexpected}
