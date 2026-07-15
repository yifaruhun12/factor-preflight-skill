from __future__ import annotations

import json
import shutil
from pathlib import Path

from typer.testing import CliRunner

from factor_preflight.cli import app

runner = CliRunner()
ROOT = Path(__file__).resolve().parents[1]
TEST_WORK = ROOT / "work" / "stage2-test-files" / "cli"


def case_dir(name: str) -> Path:
    path = TEST_WORK / name
    if path.exists():
        shutil.rmtree(path)
    path.mkdir(parents=True)
    return path


def _json_output(result) -> dict:
    return json.loads(result.stdout)


def test_cli_help() -> None:
    result = runner.invoke(app, ["--help"])

    assert result.exit_code == 0
    assert "version" in result.stdout
    assert "schema" in result.stdout
    assert "rules" in result.stdout


def test_version_command_outputs_json() -> None:
    result = runner.invoke(app, ["version"])

    assert result.exit_code == 0
    assert _json_output(result)["name"] == "factor-preflight"


def test_schema_command_outputs_json_schema() -> None:
    result = runner.invoke(app, ["schema"])

    assert result.exit_code == 0
    payload = _json_output(result)
    assert payload["type"] == "object"
    assert "columns" in payload["properties"]


def test_rules_command_outputs_stable_catalog() -> None:
    result = runner.invoke(app, ["rules"])

    assert result.exit_code == 0
    payload = _json_output(result)
    rule_ids = [item["rule_id"] for item in payload["rules"]]
    assert rule_ids == sorted(rule_ids)
    assert "SCHEMA_REQUIRED_COLUMNS" in rule_ids


def test_validate_schema_audit_loads_input_and_outputs_json() -> None:
    base = case_dir("validate-integrated")
    data_path = base / "factor.csv"
    config_path = base / "config.yaml"
    data_path.write_text(
        "date,security_id,factor_value,universe_member\n"
        "2026-01-01,AAA,1.0,true\n"
        "2026-01-01,BBB,2.0,true\n",
        encoding="utf-8",
    )
    config_path.write_text(
        "thresholds:\n"
        "  minimum_daily_observations: 1\n"
        "  minimum_coverage_rate: 1.0\n"
        "  minimum_unique_values: 2\n"
        "  maximum_identical_value_ratio: 1.0\n"
        "  maximum_outlier_rate: 1.0\n"
        "  quantile_groups: 2\n",
        encoding="utf-8",
    )

    result = runner.invoke(
        app, ["validate", "--input", str(data_path), "--config", str(config_path)]
    )

    assert result.exit_code == 0
    payload = _json_output(result)
    assert payload["summary"]["status"] == "passed"
    assert payload["summary"]["row_count"] == 2
    assert payload["findings"] == []


def test_audit_schema_audit_writes_requested_outputs() -> None:
    base = case_dir("audit-integrated")
    data_path = base / "factor.jsonl"
    config_path = base / "config.yaml"
    output_path = base / "result.json"
    details_path = base / "findings.jsonl"
    report_path = base / "report.md"
    data_path.write_text(
        '{"date":"2026-01-01","security_id":"AAA","factor_value":1.0,"universe_member":true}\n'
        '{"date":"2026-01-01","security_id":"BBB","factor_value":2.0,"universe_member":true}\n',
        encoding="utf-8",
    )
    config_path.write_text(
        "thresholds:\n"
        "  minimum_daily_observations: 1\n"
        "  minimum_coverage_rate: 1.0\n"
        "  minimum_unique_values: 2\n"
        "  maximum_identical_value_ratio: 1.0\n"
        "  maximum_outlier_rate: 1.0\n"
        "  quantile_groups: 2\n",
        encoding="utf-8",
    )

    result = runner.invoke(
        app,
        [
            "audit",
            "--input",
            str(data_path),
            "--config",
            str(config_path),
            "--output",
            str(output_path),
            "--details-output",
            str(details_path),
            "--report",
            str(report_path),
        ],
    )

    assert result.exit_code == 0
    assert _json_output(result)["summary"]["status"] == "passed"
    assert output_path.exists()
    assert details_path.read_text(encoding="utf-8") == ""
    assert "FactorPreflight Audit" in report_path.read_text(encoding="utf-8")


def test_cli_missing_input_outputs_structured_error_json() -> None:
    result = runner.invoke(
        app, ["validate", "--input", str(case_dir("missing-input") / "missing.csv")]
    )

    assert result.exit_code == 3
    payload = _json_output(result)
    assert payload["errors"][0]["error_code"] == "INPUT_NOT_FOUND"
    assert payload["summary"]["status"] == "failed"
