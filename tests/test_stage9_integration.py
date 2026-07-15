from __future__ import annotations

import json
import shutil
from pathlib import Path

from typer.testing import CliRunner

from factor_preflight.cli import app

ROOT = Path(__file__).resolve().parents[1]
TEST_WORK = ROOT / "work" / "stage9-integration"
runner = CliRunner()


def case_dir(case_id: str) -> Path:
    path = TEST_WORK / case_id
    if path.exists():
        shutil.rmtree(path)
    path.mkdir(parents=True)
    return path


def test_stage9_audit_writes_json_jsonl_markdown_and_artifact_paths() -> None:
    base = case_dir("artifacts")
    result_path = base / "result.json"
    details_path = base / "findings.jsonl"
    report_path = base / "report.md"

    result = runner.invoke(
        app,
        [
            "audit",
            "--input",
            str(ROOT / "examples" / "factor_data_with_issues.csv"),
            "--config",
            str(ROOT / "examples" / "audit_config.yaml"),
            "--output",
            str(result_path),
            "--details-output",
            str(details_path),
            "--report",
            str(report_path),
        ],
    )
    payload = json.loads(result.stdout)
    result_payload = json.loads(result_path.read_text(encoding="utf-8"))
    jsonl_lines = [
        json.loads(line) for line in details_path.read_text(encoding="utf-8").splitlines()
    ]
    markdown = report_path.read_text(encoding="utf-8")

    assert result.exit_code == 0
    assert payload["artifacts"]["result"] == str(result_path)
    assert payload["artifacts"]["details"] == str(details_path)
    assert payload["artifacts"]["report"] == str(report_path)
    assert result_payload["artifacts"] == payload["artifacts"]
    assert len(jsonl_lines) == payload["summary"]["total_findings"]
    assert "# FactorPreflight Audit" in markdown
    assert "LABEL_RETURN_NUMERIC" in markdown


def test_stage9_validate_clean_demo_stdout_json_passes() -> None:
    result = runner.invoke(
        app,
        [
            "validate",
            "--input",
            str(ROOT / "examples" / "factor_data_clean.csv"),
            "--config",
            str(ROOT / "examples" / "audit_config.yaml"),
        ],
    )
    payload = json.loads(result.stdout)

    assert result.exit_code == 0
    assert payload["summary"]["status"] == "passed"
    assert payload["metrics"]["extra"]["label_module"] == "completed"


def test_stage9_strict_issue_demo_exits_one_with_json_stdout() -> None:
    result = runner.invoke(
        app,
        [
            "audit",
            "--input",
            str(ROOT / "examples" / "factor_data_with_issues.csv"),
            "--config",
            str(ROOT / "examples" / "strict_audit_config.yaml"),
        ],
    )
    payload = json.loads(result.stdout)

    assert result.exit_code == 1
    assert payload["summary"]["failed_findings"] > 0
    assert any(
        finding["severity"] in {"error", "critical"} and finding["status"] == "failed"
        for finding in payload["findings"]
    )


def test_stage9_input_error_exits_three_with_structured_json() -> None:
    result = runner.invoke(app, ["validate", "--input", str(TEST_WORK / "missing.csv")])
    payload = json.loads(result.stdout)

    assert result.exit_code == 3
    assert payload["errors"][0]["error_code"] == "INPUT_NOT_FOUND"


def test_stage9_output_write_error_exits_four_with_structured_json() -> None:
    base = case_dir("output-error")
    result = runner.invoke(
        app,
        [
            "audit",
            "--input",
            str(ROOT / "examples" / "factor_data_clean.csv"),
            "--config",
            str(ROOT / "examples" / "audit_config.yaml"),
            "--output",
            str(base),
        ],
    )
    payload = json.loads(result.stdout)

    assert result.exit_code == 4
    assert payload["errors"][0]["error_code"] == "OUTPUT_WRITE_ERROR"


def test_stage9_skill_files_and_references_exist() -> None:
    skill_root = ROOT / ".agents" / "skills" / "factor-preflight"

    assert (skill_root / "SKILL.md").read_text(encoding="utf-8").startswith("---\n")
    assert (skill_root / "references" / "input-schema.md").exists()
    assert (skill_root / "references" / "rule-catalog.md").exists()
    assert (skill_root / "references" / "examples.md").exists()
    assert (skill_root / "scripts" / "run_example.sh").exists()
    assert "Do not replace the CLI" in (skill_root / "SKILL.md").read_text(encoding="utf-8")


def test_stage9_integration_report_exists() -> None:
    report = ROOT / "reports" / "integration_report.md"

    assert report.exists()
    assert "Stage 9" in report.read_text(encoding="utf-8")
