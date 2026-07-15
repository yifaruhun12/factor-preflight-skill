from __future__ import annotations

import json
import shutil
from pathlib import Path

from typer.testing import CliRunner

from factor_preflight.cli import app
from factor_preflight.config import load_config
from factor_preflight.schema_audit import audit_schema_file

ROOT = Path(__file__).resolve().parents[1]
TEST_WORK = ROOT / "work" / "stage3-golden-cases"
runner = CliRunner()


def case_dir(case_id: str) -> Path:
    path = TEST_WORK / case_id
    if path.exists():
        shutil.rmtree(path)
    path.mkdir(parents=True)
    return path


def write_csv(case_id: str, text: str) -> Path:
    path = case_dir(case_id) / "input.csv"
    path.write_text(text, encoding="utf-8")
    return path


def write_jsonl(case_id: str, lines: list[dict[str, object]]) -> Path:
    path = case_dir(case_id) / "input.jsonl"
    path.write_text(
        "".join(json.dumps(line, ensure_ascii=False) + "\n" for line in lines),
        encoding="utf-8",
    )
    return path


def write_config(case_id: str, text: str) -> Path:
    path = case_dir(case_id) / "config.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def rule_ids_for(path: Path) -> list[str]:
    result = audit_schema_file(path, load_config())
    return [finding.rule_id for finding in result.findings]


def test_schema_golden_clean_csv_passes() -> None:
    path = write_csv("schema_001_clean_csv", "date,security_id,factor_value\n2026-01-01,AAA,1.2\n")

    result = audit_schema_file(path, load_config())

    assert result.summary.status == "passed"
    assert result.findings == []


def test_schema_golden_clean_jsonl_passes() -> None:
    path = write_jsonl(
        "schema_002_clean_jsonl",
        [{"date": "2026-01-01", "security_id": "AAA", "factor_value": 1.2}],
    )

    result = audit_schema_file(path, load_config())

    assert result.summary.status == "passed"
    assert result.summary.row_count == 1


def test_schema_golden_missing_required_column() -> None:
    path = write_csv("schema_003_missing_required", "date,security_id\n2026-01-01,AAA\n")

    assert "SCHEMA_REQUIRED_COLUMNS" in rule_ids_for(path)


def test_schema_golden_duplicate_columns() -> None:
    path = write_csv(
        "schema_004_duplicate_columns",
        "date,security_id,factor_value,factor_value\n2026-01-01,AAA,1.2,1.2\n",
    )

    assert "SCHEMA_DUPLICATE_COLUMNS" in rule_ids_for(path)


def test_schema_golden_bad_date() -> None:
    path = write_csv("schema_005_bad_date", "date,security_id,factor_value\nnot-a-date,AAA,1.2\n")

    assert "SCHEMA_DATE_PARSE" in rule_ids_for(path)


def test_schema_blank_dates_are_reported_as_date_parse_failures() -> None:
    path = write_csv(
        "schema_blank_dates",
        "date,security_id,factor_value\n,A,1.0\n ,B,2.0\n",
    )

    result = audit_schema_file(path, load_config())
    finding = next(item for item in result.findings if item.rule_id == "SCHEMA_DATE_PARSE")

    assert finding.status == "failed"
    assert finding.severity == "error"
    assert finding.evidence["missing_count"] == 2
    assert finding.evidence["invalid_count"] == 0
    assert finding.evidence["affected_count"] == 2


def test_schema_golden_empty_security() -> None:
    path = write_csv(
        "schema_006_empty_security", "date,security_id,factor_value\n2026-01-01, ,1.2\n"
    )

    assert "SCHEMA_SECURITY_EMPTY" in rule_ids_for(path)


def test_schema_golden_factor_not_numeric() -> None:
    path = write_csv(
        "schema_007_factor_not_numeric", "date,security_id,factor_value\n2026-01-01,AAA,bad\n"
    )

    assert "SCHEMA_FACTOR_NUMERIC" in rule_ids_for(path)


def test_schema_golden_factor_nan() -> None:
    path = write_csv("schema_008_factor_nan", "date,security_id,factor_value\n2026-01-01,AAA,NaN\n")

    assert "SCHEMA_FACTOR_MISSING" in rule_ids_for(path)


def test_schema_missing_rate_below_threshold_remains_warning() -> None:
    path = write_csv(
        "schema_missing_below",
        "date,security_id,factor_value\n"
        + "\n".join(
            f"2026-01-01,S{index:02d},{'NaN' if index == 20 else index}" for index in range(1, 21)
        )
        + "\n",
    )
    config_path = write_config(
        "schema_missing_below_config",
        "thresholds:\n  maximum_missing_rate: 0.10\n",
    )

    result = audit_schema_file(path, load_config(config_path))
    finding = next(item for item in result.findings if item.rule_id == "SCHEMA_FACTOR_MISSING")

    assert finding.status == "warning"
    assert finding.severity == "warning"
    assert finding.evidence["missing_rate"] == 0.05
    assert finding.evidence["threshold"] == 0.10
    assert finding.evidence["threshold_exceeded"] is False


def test_schema_missing_rate_equal_threshold_is_not_failed() -> None:
    path = write_csv(
        "schema_missing_equal",
        "date,security_id,factor_value\n"
        + "\n".join(
            f"2026-01-01,S{index:02d},{'NaN' if index == 20 else index}" for index in range(1, 21)
        )
        + "\n",
    )
    config_path = write_config(
        "schema_missing_equal_config",
        "thresholds:\n  maximum_missing_rate: 0.05\n",
    )

    result = audit_schema_file(path, load_config(config_path))
    finding = next(item for item in result.findings if item.rule_id == "SCHEMA_FACTOR_MISSING")

    assert finding.status == "warning"
    assert finding.severity == "warning"
    assert finding.evidence["missing_rate"] == finding.evidence["threshold"]
    assert finding.evidence["threshold_exceeded"] is False


def test_schema_missing_rate_above_threshold_is_failed_error() -> None:
    path = write_csv(
        "schema_missing_above",
        "date,security_id,factor_value\n"
        + "\n".join(
            f"2026-01-01,S{index:02d},{'NaN' if index >= 19 else index}" for index in range(1, 21)
        )
        + "\n",
    )
    config_path = write_config(
        "schema_missing_above_config",
        "thresholds:\n  maximum_missing_rate: 0.05\n",
    )

    result = audit_schema_file(path, load_config(config_path))
    finding = next(item for item in result.findings if item.rule_id == "SCHEMA_FACTOR_MISSING")

    assert finding.status == "failed"
    assert finding.severity == "error"
    assert finding.evidence["missing_rate"] == 0.10
    assert finding.evidence["threshold"] == 0.05
    assert finding.evidence["threshold_exceeded"] is True


def test_schema_missing_rate_above_threshold_blocks_strict_cli() -> None:
    base = case_dir("schema_missing_strict")
    data_path = base / "input.csv"
    config_path = base / "config.yaml"
    data_path.write_text(
        "date,security_id,factor_value,universe_member\n"
        "2026-01-01,A,1,true\n"
        "2026-01-01,B,2,true\n"
        "2026-01-01,C,3,true\n"
        "2026-01-01,D,NaN,true\n",
        encoding="utf-8",
    )
    config_path.write_text(
        "thresholds:\n"
        "  minimum_daily_observations: 1\n"
        "  minimum_coverage_rate: 0.0\n"
        "  minimum_unique_values: 1\n"
        "  maximum_missing_rate: 0.20\n"
        "  maximum_outlier_rate: 1.0\n"
        "  maximum_identical_value_ratio: 1.0\n"
        "  maximum_universe_change_rate: 1.0\n"
        "  minimum_ic_observations: 2\n"
        "  quantile_groups: 2\n"
        "label_analysis:\n  enabled: false\n"
        "runtime:\n  strict: true\n",
        encoding="utf-8",
    )

    result = runner.invoke(
        app, ["validate", "--input", str(data_path), "--config", str(config_path)]
    )
    payload = json.loads(result.stdout)
    finding = next(
        item for item in payload["findings"] if item["rule_id"] == "SCHEMA_FACTOR_MISSING"
    )

    assert result.exit_code == 1
    assert finding["status"] == "failed"
    assert finding["severity"] == "error"


def test_schema_golden_factor_positive_infinity() -> None:
    path = write_csv(
        "schema_009_factor_pos_inf", "date,security_id,factor_value\n2026-01-01,AAA,inf\n"
    )

    assert "SCHEMA_FACTOR_INFINITE" in rule_ids_for(path)


def test_schema_golden_factor_negative_infinity() -> None:
    path = write_csv(
        "schema_010_factor_neg_inf", "date,security_id,factor_value\n2026-01-01,AAA,-inf\n"
    )

    assert "SCHEMA_FACTOR_INFINITE" in rule_ids_for(path)


def test_schema_golden_zero_records() -> None:
    path = write_csv("schema_011_zero_records", "date,security_id,factor_value\n")

    result = audit_schema_file(path, load_config())

    assert result.errors[0].error_code == "INPUT_EMPTY"
    assert result.findings[0].rule_id == "SCHEMA_EMPTY_INPUT"


def test_schema_golden_unsupported_format() -> None:
    path = case_dir("schema_012_unsupported_format") / "input.parquet"
    path.write_text("not parquet", encoding="utf-8")

    result = audit_schema_file(path, load_config())

    assert result.errors[0].error_code == "INPUT_UNSUPPORTED_FORMAT"
    assert result.findings[0].rule_id == "SCHEMA_UNSUPPORTED_FORMAT"


def test_schema_golden_missing_file() -> None:
    path = case_dir("schema_013_missing_file") / "missing.csv"

    result = audit_schema_file(path, load_config())

    assert result.errors[0].error_code == "INPUT_NOT_FOUND"
    assert result.findings[0].rule_id == "SCHEMA_INPUT_NOT_FOUND"


def test_schema_accepts_documented_universe_member_text_values() -> None:
    values = ["true", "false", "1", "0", "t", "f", "yes", "no", "y", "n"]
    rows = "\n".join(
        f"2026-01-01,S{index:02d},{index},{value}" for index, value in enumerate(values, start=1)
    )
    path = write_csv(
        "schema_valid_universe_text",
        "date,security_id,factor_value,universe_member\n" + rows + "\n",
    )

    result = audit_schema_file(path, load_config())

    assert "SCHEMA_UNIVERSE_MEMBER_INVALID" not in {finding.rule_id for finding in result.findings}


def test_schema_accepts_boolean_and_binary_numeric_universe_members_in_jsonl() -> None:
    path = write_jsonl(
        "schema_valid_universe_jsonl",
        [
            {
                "date": "2026-01-01",
                "security_id": f"S{index}",
                "factor_value": index,
                "universe_member": value,
            }
            for index, value in enumerate([True, False, 1, 0, 1.0, 0.0], start=1)
        ],
    )

    result = audit_schema_file(path, load_config())

    assert "SCHEMA_UNIVERSE_MEMBER_INVALID" not in {finding.rule_id for finding in result.findings}


def test_schema_rejects_invalid_universe_member_values() -> None:
    path = write_csv(
        "schema_invalid_universe",
        "date,security_id,factor_value,universe_member\n"
        "2026-01-01,A,1,maybe\n"
        "2026-01-01,B,2,2\n"
        "2026-01-01,C,3,-1\n"
        "2026-01-01,D,4,\n",
    )

    result = audit_schema_file(path, load_config())
    finding = next(
        item for item in result.findings if item.rule_id == "SCHEMA_UNIVERSE_MEMBER_INVALID"
    )

    assert finding.status == "failed"
    assert finding.severity == "error"
    assert finding.evidence["invalid_count"] == 4
    assert {example["value"] for example in finding.evidence["examples"]} == {
        "maybe",
        "2",
        "-1",
        None,
    }


def test_schema_invalid_universe_member_blocks_strict_cli() -> None:
    base = case_dir("schema_invalid_universe_strict")
    data_path = base / "input.csv"
    config_path = base / "config.yaml"
    data_path.write_text(
        "date,security_id,factor_value,universe_member\n2026-01-01,A,1,maybe\n",
        encoding="utf-8",
    )
    config_path.write_text("runtime:\n  strict: true\n", encoding="utf-8")

    result = runner.invoke(
        app, ["validate", "--input", str(data_path), "--config", str(config_path)]
    )
    payload = json.loads(result.stdout)

    assert result.exit_code == 1
    assert "SCHEMA_UNIVERSE_MEMBER_INVALID" in {
        finding["rule_id"] for finding in payload["findings"]
    }


def test_schema_golden_invalid_config_threshold_cli() -> None:
    data_path = write_csv(
        "schema_014_invalid_config_threshold",
        "date,security_id,factor_value\n2026-01-01,AAA,1.2\n",
    )
    config_path = write_config(
        "schema_014_invalid_config_threshold",
        "thresholds:\n  minimum_coverage_rate: 1.2\n",
    )

    result = runner.invoke(
        app, ["validate", "--input", str(data_path), "--config", str(config_path)]
    )
    payload = json.loads(result.stdout)

    assert result.exit_code == 2
    assert payload["findings"][0]["rule_id"] == "SCHEMA_INVALID_CONFIG"


def test_schema_golden_non_strict_continues_with_findings() -> None:
    path = write_csv(
        "schema_015_non_strict",
        "date,security_id,factor_value\nbad-date,AAA,bad\n2026-01-01,BBB,1.2\n",
    )

    result = runner.invoke(app, ["validate", "--input", str(path)])
    payload = json.loads(result.stdout)

    assert result.exit_code == 0
    assert payload["summary"]["status"] == "failed"
    assert {finding["rule_id"] for finding in payload["findings"]} >= {
        "SCHEMA_DATE_PARSE",
        "SCHEMA_FACTOR_NUMERIC",
    }


def test_schema_golden_strict_returns_nonzero() -> None:
    base = case_dir("schema_016_strict")
    data_path = base / "input.csv"
    config_path = base / "config.yaml"
    data_path.write_text("date,security_id,factor_value\nbad-date,AAA,1.2\n", encoding="utf-8")
    config_path.write_text("runtime:\n  strict: true\n", encoding="utf-8")

    result = runner.invoke(
        app, ["validate", "--input", str(data_path), "--config", str(config_path)]
    )
    payload = json.loads(result.stdout)

    assert result.exit_code == 1
    assert payload["findings"][0]["rule_id"] == "SCHEMA_DATE_PARSE"


def test_schema_findings_sort_stably_when_input_order_changes() -> None:
    first = write_csv(
        "schema_017_order_a",
        "date,security_id,factor_value\nbad-date,BBB,bad\n2026-01-01,,NaN\n",
    )
    second = write_csv(
        "schema_017_order_b",
        "date,security_id,factor_value\n2026-01-01,,NaN\nbad-date,BBB,bad\n",
    )

    first_rules = [finding.rule_id for finding in audit_schema_file(first, load_config()).findings]
    second_rules = [
        finding.rule_id for finding in audit_schema_file(second, load_config()).findings
    ]

    assert first_rules == second_rules
