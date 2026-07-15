from __future__ import annotations

import json
import shutil
from pathlib import Path

from typer.testing import CliRunner

from factor_preflight.cli import app
from factor_preflight.config import load_config
from factor_preflight.cross_section_audit import audit_cross_section_dataframe
from factor_preflight.io import read_input_file

ROOT = Path(__file__).resolve().parents[1]
TEST_WORK = ROOT / "work" / "stage6-golden-cases"
runner = CliRunner()


def case_dir(case_id: str) -> Path:
    path = TEST_WORK / case_id
    if path.exists():
        shutil.rmtree(path)
    path.mkdir(parents=True)
    return path


def write_csv(case_id: str, values: list[str]) -> Path:
    path = case_dir(case_id) / "input.csv"
    rows = ["date,security_id,factor_value,universe_member"]
    rows.extend(f"2026-01-01,S{i:03d},{value},true" for i, value in enumerate(values, start=1))
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")
    return path


def write_config(case_id: str, text: str) -> Path:
    base = TEST_WORK / case_id
    base.mkdir(parents=True, exist_ok=True)
    path = base / "config.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def config_text(
    *,
    method: str = "mad",
    outlier_threshold: float = 5.0,
    max_outlier_rate: float = 1.0,
    min_unique: int = 2,
    max_identical: float = 1.0,
    groups: int = 2,
) -> str:
    return (
        "thresholds:\n"
        "  minimum_daily_observations: 1\n"
        "  minimum_coverage_rate: 0.0\n"
        f"  minimum_unique_values: {min_unique}\n"
        f"  maximum_outlier_rate: {max_outlier_rate}\n"
        f"  maximum_identical_value_ratio: {max_identical}\n"
        f"  quantile_groups: {groups}\n"
        "outlier:\n"
        f"  method: {method}\n"
        f"  threshold: {outlier_threshold}\n"
    )


def config_for(case_id: str, **kwargs):
    return load_config(write_config(case_id, config_text(**kwargs)))


def cross_rule_ids_for(path: Path, case_id: str, **kwargs) -> list[str]:
    frame = read_input_file(path)
    findings = audit_cross_section_dataframe(frame, config_for(case_id, **kwargs))
    return [finding.rule_id for finding in findings]


def test_cross_section_golden_clean_cross_section_passes() -> None:
    path = write_csv("cross_001_clean", ["1", "2", "3", "4", "5"])

    assert cross_rule_ids_for(path, "cross_001_clean_cfg", min_unique=5, groups=5) == []


def test_cross_section_golden_constant_all_same() -> None:
    path = write_csv("cross_002_constant", ["1", "1", "1"])

    assert "CROSS_SECTION_CONSTANT" in cross_rule_ids_for(path, "cross_002_constant_cfg")


def test_cross_section_golden_near_constant_low_unique_values() -> None:
    path = write_csv("cross_003_near_low_unique", ["1", "1", "2", "2"])

    assert "CROSS_SECTION_NEAR_CONSTANT" in cross_rule_ids_for(
        path, "cross_003_near_low_unique_cfg", min_unique=3
    )


def test_cross_section_golden_near_constant_identical_ratio() -> None:
    path = write_csv("cross_004_near_ratio", ["1", "1", "1", "2"])

    assert "CROSS_SECTION_NEAR_CONSTANT" in cross_rule_ids_for(
        path, "cross_004_near_ratio_cfg", max_identical=0.7
    )


def test_cross_section_golden_insufficient_groups() -> None:
    path = write_csv("cross_005_insufficient_groups", ["1", "2", "2"])

    assert "CROSS_SECTION_INSUFFICIENT_GROUPS" in cross_rule_ids_for(
        path, "cross_005_insufficient_groups_cfg", groups=3
    )


def test_cross_section_golden_mad_outlier() -> None:
    path = write_csv("cross_006_mad_outlier", ["1", "2", "3", "100"])

    assert "CROSS_SECTION_OUTLIER_RATE" in cross_rule_ids_for(
        path,
        "cross_006_mad_outlier_cfg",
        method="mad",
        outlier_threshold=2.0,
        max_outlier_rate=0.2,
    )


def test_cross_section_golden_mad_zero_no_outlier() -> None:
    path = write_csv("cross_007_mad_zero", ["1", "1", "1"])

    rules = cross_rule_ids_for(
        path, "cross_007_mad_zero_cfg", method="mad", outlier_threshold=2.0, max_outlier_rate=0.0
    )
    assert "CROSS_SECTION_CONSTANT" in rules
    assert "CROSS_SECTION_OUTLIER_RATE" not in rules


def test_cross_section_golden_iqr_outlier() -> None:
    path = write_csv("cross_008_iqr_outlier", ["1", "2", "3", "100"])

    assert "CROSS_SECTION_OUTLIER_RATE" in cross_rule_ids_for(
        path,
        "cross_008_iqr_outlier_cfg",
        method="iqr",
        outlier_threshold=1.0,
        max_outlier_rate=0.2,
    )


def test_cross_section_golden_iqr_zero_no_outlier() -> None:
    path = write_csv("cross_009_iqr_zero", ["1", "1", "1"])

    rules = cross_rule_ids_for(
        path, "cross_009_iqr_zero_cfg", method="iqr", outlier_threshold=1.0, max_outlier_rate=0.0
    )
    assert "CROSS_SECTION_CONSTANT" in rules
    assert "CROSS_SECTION_OUTLIER_RATE" not in rules


def test_cross_section_golden_zscore_outlier() -> None:
    path = write_csv("cross_010_zscore_outlier", ["0", "0", "0", "10"])

    assert "CROSS_SECTION_OUTLIER_RATE" in cross_rule_ids_for(
        path,
        "cross_010_zscore_outlier_cfg",
        method="zscore",
        outlier_threshold=1.5,
        max_outlier_rate=0.2,
    )


def test_cross_section_golden_std_zero_no_outlier() -> None:
    path = write_csv("cross_011_std_zero", ["2", "2", "2"])

    rules = cross_rule_ids_for(
        path,
        "cross_011_std_zero_cfg",
        method="zscore",
        outlier_threshold=1.0,
        max_outlier_rate=0.0,
    )
    assert "CROSS_SECTION_CONSTANT" in rules
    assert "CROSS_SECTION_OUTLIER_RATE" not in rules


def test_cross_section_golden_sample_size_one() -> None:
    path = write_csv("cross_012_sample_one", ["1"])

    rules = cross_rule_ids_for(path, "cross_012_sample_one_cfg", groups=2)
    assert "CROSS_SECTION_CONSTANT" in rules
    assert "CROSS_SECTION_INSUFFICIENT_GROUPS" in rules


def test_cross_section_golden_only_one_non_empty_value() -> None:
    path = write_csv("cross_013_one_non_empty", ["1", "NaN", ""])

    rules = cross_rule_ids_for(path, "cross_013_one_non_empty_cfg", groups=2)
    assert "CROSS_SECTION_CONSTANT" in rules


def test_cross_section_golden_outlier_rate_equal_threshold_passes() -> None:
    path = write_csv("cross_014_outlier_equal", ["1", "2", "3", "100"])

    assert "CROSS_SECTION_OUTLIER_RATE" not in cross_rule_ids_for(
        path,
        "cross_014_outlier_equal_cfg",
        method="mad",
        outlier_threshold=2.0,
        max_outlier_rate=0.25,
    )


def test_cross_section_golden_outlier_rate_just_over_threshold_fails() -> None:
    path = write_csv("cross_015_outlier_over", ["1", "2", "3", "100"])

    assert "CROSS_SECTION_OUTLIER_RATE" in cross_rule_ids_for(
        path,
        "cross_015_outlier_over_cfg",
        method="mad",
        outlier_threshold=2.0,
        max_outlier_rate=0.24,
    )


def test_cross_section_golden_cli_strict_constant_exit_one() -> None:
    base = case_dir("cross_016_cli_strict")
    data_path = base / "input.csv"
    config_path = base / "config.yaml"
    data_path.write_text(
        "date,security_id,factor_value,universe_member\n"
        "2026-01-01,A,1.0,true\n"
        "2026-01-01,B,1.0,true\n",
        encoding="utf-8",
    )
    config_path.write_text(config_text(groups=2) + "runtime:\n  strict: true\n", encoding="utf-8")

    result = runner.invoke(
        app, ["validate", "--input", str(data_path), "--config", str(config_path)]
    )
    payload = json.loads(result.stdout)

    assert result.exit_code == 1
    assert "CROSS_SECTION_CONSTANT" in {finding["rule_id"] for finding in payload["findings"]}
