from __future__ import annotations

import hashlib
import json
import re
import shutil
from collections import Counter
from pathlib import Path
from typing import Any

import pytest
from pydantic import TypeAdapter
from typer.testing import CliRunner

from evaluation.golden_cases import GOLDEN_CASES
from evaluation.metrics import (
    evidence_contract_exact,
    precision_recall_f1,
    score_finding_sets,
)
from factor_preflight.cli import app
from factor_preflight.models import AuditResult

ROOT = Path(__file__).resolve().parents[1]
TEST_WORK = ROOT / "work" / "stage10-evaluation"
runner = CliRunner()


def case_dir(case_id: str) -> Path:
    path = TEST_WORK / case_id
    if path.exists():
        shutil.rmtree(path)
    path.mkdir(parents=True)
    return path


def _write_case_files(case: dict[str, Any]) -> tuple[Path, Path]:
    base = case_dir(case["case_id"])
    input_path = base / ("missing.csv" if case["missing_input"] else f"input{case['file_suffix']}")
    config_path = base / "config.yaml"
    if not case["missing_input"]:
        input_path.write_text(case["input_data"], encoding="utf-8")
    config_path.write_text(case["config_overrides"], encoding="utf-8")
    return input_path, config_path


def _run_case(case: dict[str, Any]):
    input_path, config_path = _write_case_files(case)
    args = [
        case["command"],
        "--input",
        str(input_path),
        "--config",
        str(config_path),
    ]
    if case["command"] == "audit" and case.get("output_error"):
        args.extend(["--output", str(input_path.parent)])
    return runner.invoke(app, args)


def _normalized_payload(payload: dict[str, Any]) -> str:
    cleaned = json.loads(json.dumps(payload, sort_keys=True))
    cleaned.pop("artifacts", None)
    return json.dumps(cleaned, sort_keys=True, separators=(",", ":"))


def test_stage10_golden_catalog_has_required_shape() -> None:
    assert len(GOLDEN_CASES) >= 70
    required = {
        "case_id",
        "category",
        "description",
        "input_data",
        "config_overrides",
        "expected_findings",
        "expected_error_codes",
        "expected_exit_code",
    }
    for case in GOLDEN_CASES:
        assert required <= set(case)
        assert "expected_rule_id" not in case
        assert case["expected_findings"]
        finding_keys = [
            (item["rule_id"], item["status"], item["severity"])
            for item in case["expected_findings"]
        ]
        assert len(finding_keys) == len(set(finding_keys))


@pytest.mark.parametrize("case", GOLDEN_CASES, ids=lambda item: item["case_id"])
def test_stage10_golden_case_cli_expectations(case: dict[str, Any]) -> None:
    result = _run_case(case)
    payload = json.loads(result.stdout)
    score = score_finding_sets(case["expected_findings"], payload["findings"])
    actual_error_codes = [item["error_code"] for item in payload["errors"]]

    assert result.exit_code == case["expected_exit_code"]
    assert score["exact"], {
        "false_positive": score["false_positive_findings"],
        "false_negative": score["false_negative_findings"],
    }
    assert evidence_contract_exact(case["expected_findings"], payload["findings"])
    assert Counter(actual_error_codes) == Counter(case["expected_error_codes"])


def test_stage10_result_schema_compliance_for_clean_and_issue_demos() -> None:
    adapter = TypeAdapter(AuditResult)
    for input_name in ["factor_data_clean.csv", "factor_data_with_issues.csv"]:
        result = runner.invoke(
            app,
            [
                "validate",
                "--input",
                str(ROOT / "examples" / input_name),
                "--config",
                str(ROOT / "examples" / "audit_config.yaml"),
            ],
        )
        adapter.validate_json(result.stdout)


def test_stage10_markdown_report_contains_required_sections() -> None:
    base = case_dir("markdown")
    report_path = base / "report.md"
    result = runner.invoke(
        app,
        [
            "audit",
            "--input",
            str(ROOT / "examples" / "factor_data_with_issues.csv"),
            "--config",
            str(ROOT / "examples" / "audit_config.yaml"),
            "--report",
            str(report_path),
        ],
    )
    markdown = report_path.read_text(encoding="utf-8")

    assert result.exit_code == 0
    assert "# FactorPreflight Audit" in markdown
    assert "## Summary" in markdown
    assert "## Findings" in markdown
    assert "## Scope Notes" in markdown


def test_stage10_exit_code_matrix() -> None:
    ok = runner.invoke(
        app,
        [
            "validate",
            "--input",
            str(ROOT / "examples" / "factor_data_clean.csv"),
            "--config",
            str(ROOT / "examples" / "audit_config.yaml"),
        ],
    )
    strict = runner.invoke(
        app,
        [
            "validate",
            "--input",
            str(ROOT / "examples" / "factor_data_with_issues.csv"),
            "--config",
            str(ROOT / "examples" / "strict_audit_config.yaml"),
        ],
    )
    missing = runner.invoke(app, ["validate", "--input", str(TEST_WORK / "missing.csv")])

    assert ok.exit_code == 0
    assert strict.exit_code == 1
    assert missing.exit_code == 3


def test_stage10_determinism_hash_consistency_over_ten_runs() -> None:
    hashes: set[str] = set()
    for _ in range(10):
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
        hashes.add(hashlib.sha256(_normalized_payload(payload).encode("utf-8")).hexdigest())

    assert len(hashes) == 1


def test_stage10_finding_scorer_counts_true_false_positive_and_false_negative() -> None:
    expected = [
        {"rule_id": "RULE_A", "status": "failed", "severity": "error"},
        {"rule_id": "RULE_B", "status": "warning", "severity": "warning"},
    ]
    actual = [
        {"rule_id": "RULE_A", "status": "failed", "severity": "error"},
        {"rule_id": "RULE_C", "status": "passed", "severity": "info"},
    ]

    score = score_finding_sets(expected, actual)
    metrics = precision_recall_f1(
        score["true_positive"], score["false_positive"], score["false_negative"]
    )

    assert score["true_positive"] == 1
    assert score["false_positive"] == 1
    assert score["false_negative"] == 1
    assert score["exact"] is False
    assert score["false_positive_findings"][0]["rule_id"] == "RULE_C"
    assert score["false_negative_findings"][0]["rule_id"] == "RULE_B"
    assert metrics == {"precision": 0.5, "recall": 0.5, "f1": 0.5}


def test_stage10_finding_scorer_treats_wrong_severity_as_fp_and_fn() -> None:
    expected = [{"rule_id": "RULE_A", "status": "failed", "severity": "error"}]
    actual = [{"rule_id": "RULE_A", "status": "failed", "severity": "warning"}]

    score = score_finding_sets(expected, actual)

    assert score["true_positive"] == 0
    assert score["false_positive"] == 1
    assert score["false_negative"] == 1


def test_stage10_generated_report_uses_complete_set_confusion_counts() -> None:
    report = (ROOT / "reports" / "evaluation_report.md").read_text(encoding="utf-8")
    expected_finding_count = sum(len(case["expected_findings"]) for case in GOLDEN_CASES)

    def integer_metric(label: str) -> int:
        match = re.search(rf"^- {re.escape(label)}: `([0-9]+)`$", report, re.MULTILINE)
        assert match is not None
        return int(match.group(1))

    assert f"- Expected finding instances: `{expected_finding_count}`" in report
    true_positive = integer_metric("TP")
    false_positive = integer_metric("FP")
    false_negative = integer_metric("FN")
    actual_finding_count = integer_metric("Actual finding instances")
    assert true_positive + false_negative == expected_finding_count
    assert true_positive + false_positive == actual_finding_count
    assert "complete findings Exact Match" in report
    assert "former single-target 100% result is not reused" in report
