from __future__ import annotations

import json
import shutil
from pathlib import Path

from typer.testing import CliRunner

from factor_preflight.cli import app
from factor_preflight.config import load_config
from factor_preflight.io import read_input_file
from factor_preflight.time_series_audit import audit_time_series_dataframe

ROOT = Path(__file__).resolve().parents[1]
TEST_WORK = ROOT / "work" / "stage7-golden-cases"
runner = CliRunner()


def case_dir(case_id: str) -> Path:
    path = TEST_WORK / case_id
    if path.exists():
        shutil.rmtree(path)
    path.mkdir(parents=True)
    return path


def write_csv(case_id: str, rows: list[tuple[str, str, str]]) -> Path:
    path = case_dir(case_id) / "input.csv"
    lines = ["date,security_id,factor_value,universe_member"]
    lines.extend(f"{date},{security},{value},true" for date, security, value in rows)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def write_config(case_id: str, text: str) -> Path:
    base = TEST_WORK / case_id
    base.mkdir(parents=True, exist_ok=True)
    path = base / "config.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def config_text(
    *,
    stale: int = 2,
    tolerance: float = 1.0e-12,
    missing_breaks: bool = True,
    window: int = 2,
    shift_threshold: float = 5.0,
) -> str:
    return (
        "thresholds:\n"
        "  minimum_daily_observations: 1\n"
        "  minimum_coverage_rate: 0.0\n"
        "  minimum_unique_values: 1\n"
        "  maximum_identical_value_ratio: 1.0\n"
        "  maximum_outlier_rate: 1.0\n"
        "  quantile_groups: 2\n"
        "time_series:\n"
        f"  maximum_stale_observations: {stale}\n"
        f"  equality_tolerance: {tolerance}\n"
        f"  missing_breaks_streak: {str(missing_breaks).lower()}\n"
        f"  distribution_shift_window: {window}\n"
        f"  distribution_shift_threshold: {shift_threshold}\n"
    )


def config_for(case_id: str, **kwargs):
    return load_config(write_config(case_id, config_text(**kwargs)))


def time_series_rule_ids_for(path: Path, case_id: str, **kwargs) -> list[str]:
    frame = read_input_file(path)
    findings = audit_time_series_dataframe(frame, config_for(case_id, **kwargs))
    return [finding.rule_id for finding in findings]


def test_time_series_golden_regular_data_passes() -> None:
    path = write_csv(
        "ts_001_regular",
        [
            ("2026-01-01", "A", "1.0"),
            ("2026-01-02", "A", "2.0"),
            ("2026-01-03", "A", "3.0"),
            ("2026-01-01", "B", "2.0"),
            ("2026-01-02", "B", "3.0"),
            ("2026-01-03", "B", "4.0"),
        ],
    )

    assert time_series_rule_ids_for(path, "ts_001_regular_cfg", stale=3, window=10) == []


def test_time_series_golden_stale_factor_exact_same() -> None:
    path = write_csv(
        "ts_002_stale_same",
        [
            ("2026-01-01", "A", "1.0"),
            ("2026-01-02", "A", "1.0"),
            ("2026-01-03", "A", "1.0"),
        ],
    )

    assert "TIME_SERIES_STALE_FACTOR" in time_series_rule_ids_for(
        path, "ts_002_stale_same_cfg", stale=2
    )


def test_time_series_golden_stale_factor_with_tolerance() -> None:
    path = write_csv(
        "ts_003_stale_tolerance",
        [
            ("2026-01-01", "A", "1.0000000"),
            ("2026-01-02", "A", "1.0000004"),
            ("2026-01-03", "A", "1.0000008"),
        ],
    )

    assert "TIME_SERIES_STALE_FACTOR" in time_series_rule_ids_for(
        path, "ts_003_stale_tolerance_cfg", stale=2, tolerance=1.0e-6
    )


def test_time_series_golden_missing_breaks_stale_sequence() -> None:
    path = write_csv(
        "ts_004_missing_breaks",
        [
            ("2026-01-01", "A", "1.0"),
            ("2026-01-02", "A", "NaN"),
            ("2026-01-03", "A", "1.0"),
            ("2026-01-04", "A", "1.0"),
        ],
    )

    assert "TIME_SERIES_STALE_FACTOR" not in time_series_rule_ids_for(
        path, "ts_004_missing_breaks_cfg", stale=2, missing_breaks=True
    )


def test_time_series_golden_missing_streak() -> None:
    path = write_csv(
        "ts_005_missing_streak",
        [
            ("2026-01-01", "A", "NaN"),
            ("2026-01-02", "A", ""),
            ("2026-01-03", "A", "NaN"),
        ],
    )

    assert "TIME_SERIES_MISSING_STREAK" in time_series_rule_ids_for(
        path, "ts_005_missing_streak_cfg", stale=2
    )


def test_time_series_golden_security_stale_gap() -> None:
    path = write_csv(
        "ts_006_security_stale",
        [("2026-01-01", "A", "1.0"), ("2026-01-05", "A", "2.0")],
    )

    assert "TIME_SERIES_SECURITY_STALE" in time_series_rule_ids_for(
        path, "ts_006_security_stale_cfg", window=2
    )


def test_time_series_golden_date_order_regression() -> None:
    path = write_csv(
        "ts_007_date_order",
        [("2026-01-03", "A", "1.0"), ("2026-01-01", "A", "2.0")],
    )

    assert "TIME_SERIES_DATE_ORDER" in time_series_rule_ids_for(
        path, "ts_007_date_order_cfg", window=10
    )


def test_time_series_golden_frequency_unstable() -> None:
    path = write_csv(
        "ts_008_frequency",
        [
            ("2026-01-01", "A", "1.0"),
            ("2026-01-02", "A", "2.0"),
            ("2026-01-04", "A", "3.0"),
        ],
    )

    assert "TIME_SERIES_FREQUENCY_UNSTABLE" in time_series_rule_ids_for(
        path, "ts_008_frequency_cfg", window=10
    )


def test_time_series_golden_daily_mean_shift() -> None:
    path = write_csv(
        "ts_009_mean_shift",
        [
            ("2026-01-01", "A", "1.0"),
            ("2026-01-01", "B", "1.0"),
            ("2026-01-02", "A", "1.0"),
            ("2026-01-02", "B", "1.0"),
            ("2026-01-03", "A", "10.0"),
            ("2026-01-03", "B", "10.0"),
        ],
    )

    rules = time_series_rule_ids_for(path, "ts_009_mean_shift_cfg", window=2, shift_threshold=5.0)
    assert "TIME_SERIES_MEAN_SHIFT" in rules
    assert "TIME_SERIES_DISTRIBUTION_SHIFT" in rules


def test_time_series_golden_daily_std_shift() -> None:
    path = write_csv(
        "ts_010_std_shift",
        [
            ("2026-01-01", "A", "1.0"),
            ("2026-01-01", "B", "1.0"),
            ("2026-01-02", "A", "1.0"),
            ("2026-01-02", "B", "1.0"),
            ("2026-01-03", "A", "-10.0"),
            ("2026-01-03", "B", "10.0"),
        ],
    )

    rules = time_series_rule_ids_for(path, "ts_010_std_shift_cfg", window=2, shift_threshold=5.0)
    assert "TIME_SERIES_STD_SHIFT" in rules
    assert "TIME_SERIES_DISTRIBUTION_SHIFT" in rules


def test_time_series_golden_date_span_abnormal() -> None:
    path = write_csv(
        "ts_011_date_span",
        [("2026-01-01", "A", "1.0"), ("2026-01-10", "B", "2.0")],
    )

    assert "TIME_SERIES_DATE_SPAN" in time_series_rule_ids_for(
        path, "ts_011_date_span_cfg", window=3
    )


def test_time_series_golden_no_stale_when_equal_threshold() -> None:
    path = write_csv(
        "ts_012_equal_threshold",
        [("2026-01-01", "A", "1.0"), ("2026-01-02", "A", "1.0")],
    )

    assert "TIME_SERIES_STALE_FACTOR" not in time_series_rule_ids_for(
        path, "ts_012_equal_threshold_cfg", stale=2
    )


def test_time_series_golden_cli_integration_outputs_warning() -> None:
    base = case_dir("ts_013_cli")
    data_path = base / "input.csv"
    config_path = base / "config.yaml"
    data_path.write_text(
        "date,security_id,factor_value,universe_member\n"
        "2026-01-01,A,1.0,true\n"
        "2026-01-01,B,2.0,true\n"
        "2026-01-02,A,1.0,true\n"
        "2026-01-02,B,3.0,true\n"
        "2026-01-03,A,1.0,true\n"
        "2026-01-03,B,4.0,true\n",
        encoding="utf-8",
    )
    config_path.write_text(config_text(stale=2, window=10), encoding="utf-8")

    result = runner.invoke(
        app, ["validate", "--input", str(data_path), "--config", str(config_path)]
    )
    payload = json.loads(result.stdout)

    assert result.exit_code == 0
    assert "TIME_SERIES_STALE_FACTOR" in {finding["rule_id"] for finding in payload["findings"]}
