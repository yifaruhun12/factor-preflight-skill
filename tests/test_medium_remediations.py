from __future__ import annotations

import json
from pathlib import Path

import pandas as pd
import pytest
from typer.testing import CliRunner

from evaluation.issues_manifest import load_issues_manifest, validate_issues_manifest
from factor_preflight.cli import app
from factor_preflight.coverage_audit import audit_coverage_dataframe
from factor_preflight.key_audit import audit_key_dataframe
from factor_preflight.models import AuditConfig

ROOT = Path(__file__).resolve().parents[1]
runner = CliRunner()


def config_with_example_limit(limit: int) -> AuditConfig:
    return AuditConfig.model_validate(
        {
            "thresholds": {
                "minimum_daily_observations": 1,
                "minimum_coverage_rate": 0.0,
                "minimum_unique_values": 1,
                "maximum_missing_rate": 1.0,
                "maximum_outlier_rate": 1.0,
                "maximum_identical_value_ratio": 1.0,
                "maximum_universe_change_rate": 1.0,
                "minimum_ic_observations": 2,
                "quantile_groups": 2,
            },
            "runtime": {"max_examples_per_finding": limit},
        }
    )


@pytest.mark.parametrize(("limit", "expected_examples"), [(0, 0), (1, 1), (5, 2)])
def test_date_gap_counts_are_independent_of_example_limit(
    limit: int, expected_examples: int
) -> None:
    frame = pd.DataFrame(
        {
            "date": ["2026-01-01", "2026-01-03", "2026-01-06"],
            "security_id": ["A", "A", "A"],
            "factor_value": [1.0, 2.0, 3.0],
        }
    )
    finding = next(
        item
        for item in audit_coverage_dataframe(frame, config_with_example_limit(limit))
        if item.rule_id == "COVERAGE_DATE_GAP"
    )

    assert finding.status == "warning"
    assert finding.severity == "warning"
    assert finding.evidence["gap_count"] == 2
    assert len(finding.evidence["examples"]) == expected_examples


def test_zero_example_limit_does_not_show_or_hide_full_duplicate_finding() -> None:
    frame = pd.DataFrame(
        {
            "date": ["2026-01-01", "2026-01-01"],
            "security_id": ["A", "A"],
            "factor_value": [1.0, 1.0],
        }
    )
    finding = next(
        item
        for item in audit_key_dataframe(frame, config_with_example_limit(0))
        if item.rule_id == "KEY_FULL_DUPLICATE_ROWS"
    )
    assert finding.evidence["duplicate_row_count"] == 2
    assert finding.evidence["examples"] == []


def test_issue_demo_manifest_matches_complete_finding_multiset() -> None:
    result = runner.invoke(
        app,
        [
            "validate",
            "--input",
            str(ROOT / "examples" / "factor_data_with_issues.csv"),
            "--config",
            str(ROOT / "examples" / "audit_config.yaml"),
        ],
    )
    payload = json.loads(result.stdout)
    manifest = load_issues_manifest(ROOT / "examples" / "issues_manifest.json")

    assert result.exit_code == 0
    assert validate_issues_manifest(payload["findings"], manifest) == {
        "missing": [],
        "unexpected": [],
    }


def test_issue_demo_manifest_reports_a_missing_expected_rule() -> None:
    manifest = load_issues_manifest(ROOT / "examples" / "issues_manifest.json")
    findings = [
        {
            "rule_id": "SCHEMA_FACTOR_MISSING",
            "status": "failed",
            "severity": "error",
        }
    ]
    comparison = validate_issues_manifest(findings, manifest)

    assert comparison["missing"]
    assert any(item["rule_id"] == "COVERAGE_DATE_GAP" for item in comparison["missing"])
