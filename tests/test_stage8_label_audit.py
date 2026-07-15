from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import pandas as pd
from typer.testing import CliRunner

from factor_preflight.cli import app
from factor_preflight.config import load_config
from factor_preflight.io import read_input_file
from factor_preflight.label_audit import audit_label_dataframe

ROOT = Path(__file__).resolve().parents[1]
TEST_WORK = ROOT / "work" / "stage8-golden-cases"
runner = CliRunner()


def case_dir(case_id: str) -> Path:
    path = TEST_WORK / case_id
    if path.exists():
        shutil.rmtree(path)
    path.mkdir(parents=True)
    return path


def write_csv(
    case_id: str,
    rows: list[tuple[str, str, str, str, str | None]],
    *,
    include_return: bool = True,
    include_horizon: bool = False,
) -> Path:
    path = case_dir(case_id) / "input.csv"
    columns = ["date", "security_id", "factor_value"]
    if include_return:
        columns.append("forward_return")
    columns.append("universe_member")
    if include_horizon:
        columns.append("horizon")

    lines = [",".join(columns)]
    for date, security, factor, forward_return, horizon in rows:
        values = [date, security, factor]
        if include_return:
            values.append(forward_return)
        values.append("true")
        if include_horizon:
            values.append(horizon or "")
        lines.append(",".join(values))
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
    min_ic: int = 2,
    quantile_groups: int = 2,
    max_outlier_rate: float = 1.0,
    outlier_method: str = "mad",
    outlier_threshold: float = 5.0,
    label_enabled: bool = True,
) -> str:
    return (
        "thresholds:\n"
        "  minimum_daily_observations: 1\n"
        "  minimum_coverage_rate: 0.0\n"
        "  minimum_unique_values: 1\n"
        "  maximum_identical_value_ratio: 1.0\n"
        f"  maximum_outlier_rate: {max_outlier_rate}\n"
        f"  minimum_ic_observations: {min_ic}\n"
        f"  quantile_groups: {quantile_groups}\n"
        "outlier:\n"
        f"  method: {outlier_method}\n"
        f"  threshold: {outlier_threshold}\n"
        "time_series:\n"
        "  maximum_stale_observations: 20\n"
        "  distribution_shift_window: 20\n"
        "  distribution_shift_threshold: 999.0\n"
        "label_analysis:\n"
        f"  enabled: {str(label_enabled).lower()}\n"
    )


def config_for(case_id: str, **kwargs: Any):
    return load_config(write_config(case_id, config_text(**kwargs)))


def label_findings_for(path: Path, case_id: str, **kwargs: Any):
    frame = read_input_file(path)
    return audit_label_dataframe(frame, config_for(case_id, **kwargs))


def rule_ids(findings) -> set[str]:
    return {finding.rule_id for finding in findings}


def clean_rows() -> list[tuple[str, str, str, str, str | None]]:
    return [
        ("2026-01-01", "A", "1.0", "0.01", None),
        ("2026-01-01", "B", "2.0", "0.02", None),
        ("2026-01-01", "C", "3.0", "0.03", None),
        ("2026-01-02", "A", "1.0", "0.03", None),
        ("2026-01-02", "B", "2.0", "0.02", None),
        ("2026-01-02", "C", "3.0", "0.01", None),
    ]


def test_label_golden_no_forward_return_column_skips_module() -> None:
    path = write_csv("label_001_no_return", clean_rows(), include_return=False)

    assert label_findings_for(path, "label_001_no_return_cfg") == []


def test_label_golden_clean_data_computes_ic_summary() -> None:
    path = write_csv("label_002_clean", clean_rows())

    findings = label_findings_for(path, "label_002_clean_cfg")
    summary = next(finding for finding in findings if finding.rule_id == "LABEL_IC_SUMMARY")

    assert summary.status == "passed"
    assert summary.evidence["pearson"]["effective_date_count"] == 2
    assert summary.evidence["spearman_rank"]["effective_date_count"] == 2


def test_label_golden_forward_return_nonnumeric() -> None:
    path = write_csv(
        "label_003_nonnumeric",
        [("2026-01-01", "A", "1.0", "bad", None), ("2026-01-01", "B", "2.0", "0.02", None)],
    )

    assert "LABEL_RETURN_NUMERIC" in rule_ids(label_findings_for(path, "label_003_nonnumeric_cfg"))


def test_label_golden_forward_return_nan() -> None:
    path = write_csv(
        "label_004_nan",
        [("2026-01-01", "A", "1.0", "NaN", None), ("2026-01-01", "B", "2.0", "0.02", None)],
    )

    assert "LABEL_RETURN_NONFINITE" in rule_ids(label_findings_for(path, "label_004_nan_cfg"))


def test_label_golden_forward_return_infinity() -> None:
    path = write_csv(
        "label_005_inf",
        [("2026-01-01", "A", "1.0", "inf", None), ("2026-01-01", "B", "2.0", "0.02", None)],
    )

    assert "LABEL_RETURN_NONFINITE" in rule_ids(label_findings_for(path, "label_005_inf_cfg"))


def test_label_golden_insufficient_pairs_below_threshold() -> None:
    path = write_csv(
        "label_006_insufficient",
        [("2026-01-01", "A", "1.0", "0.01", None), ("2026-01-01", "B", "2.0", "0.02", None)],
    )

    assert "LABEL_INSUFFICIENT_IC_PAIRS" in rule_ids(
        label_findings_for(path, "label_006_insufficient_cfg", min_ic=3)
    )


def test_label_golden_factor_constant_ic_not_computable() -> None:
    path = write_csv(
        "label_007_factor_constant",
        [
            ("2026-01-01", "A", "1.0", "0.01", None),
            ("2026-01-01", "B", "1.0", "0.02", None),
        ],
    )

    assert "LABEL_IC_NOT_COMPUTABLE" in rule_ids(
        label_findings_for(path, "label_007_factor_constant_cfg")
    )


def test_label_golden_return_constant_ic_not_computable() -> None:
    path = write_csv(
        "label_008_return_constant",
        [
            ("2026-01-01", "A", "1.0", "0.01", None),
            ("2026-01-01", "B", "2.0", "0.01", None),
        ],
    )

    assert "LABEL_IC_NOT_COMPUTABLE" in rule_ids(
        label_findings_for(path, "label_008_return_constant_cfg")
    )


def test_label_golden_mixed_horizon() -> None:
    path = write_csv(
        "label_009_mixed_horizon",
        [
            ("2026-01-01", "A", "1.0", "0.01", "1D"),
            ("2026-01-01", "B", "2.0", "0.02", "5D"),
        ],
        include_horizon=True,
    )

    assert "LABEL_MIXED_HORIZON" in rule_ids(
        label_findings_for(path, "label_009_mixed_horizon_cfg")
    )


def test_label_golden_duplicate_key_alignment() -> None:
    path = write_csv(
        "label_010_duplicate_key",
        [
            ("2026-01-01", "A", "1.0", "0.01", None),
            ("2026-01-01", "A", "1.0", "0.02", None),
        ],
    )

    assert "LABEL_KEY_ALIGNMENT" in rule_ids(
        label_findings_for(path, "label_010_duplicate_key_cfg")
    )


def test_label_golden_return_distribution_outlier_rate() -> None:
    path = write_csv(
        "label_011_distribution",
        [
            ("2026-01-01", "A", "1.0", "-1.0", None),
            ("2026-01-01", "B", "2.0", "0.0", None),
            ("2026-01-01", "C", "3.0", "1.0", None),
            ("2026-01-01", "D", "4.0", "10.0", None),
        ],
    )

    assert "LABEL_RETURN_DISTRIBUTION" in rule_ids(
        label_findings_for(
            path,
            "label_011_distribution_cfg",
            max_outlier_rate=0.0,
            outlier_method="zscore",
            outlier_threshold=1.0,
        )
    )


def test_label_golden_positive_ic_values_are_recorded() -> None:
    path = write_csv(
        "label_012_positive_ic",
        [
            ("2026-01-01", "A", "1.0", "0.01", None),
            ("2026-01-01", "B", "2.0", "0.02", None),
            ("2026-01-01", "C", "3.0", "0.03", None),
        ],
    )

    findings = label_findings_for(path, "label_012_positive_ic_cfg")
    summary = next(finding for finding in findings if finding.rule_id == "LABEL_IC_SUMMARY")

    assert summary.evidence["pearson"]["ic_mean"] > 0.999999
    assert summary.evidence["spearman_rank"]["positive_ratio"] == 1.0


def test_label_golden_quantile_returns_monotonicity() -> None:
    path = write_csv(
        "label_013_quantile",
        [
            ("2026-01-01", "A", "1.0", "0.01", None),
            ("2026-01-01", "B", "2.0", "0.02", None),
            ("2026-01-01", "C", "3.0", "0.03", None),
            ("2026-01-01", "D", "4.0", "0.04", None),
        ],
    )

    findings = label_findings_for(path, "label_013_quantile_cfg", quantile_groups=4)
    quantile = next(finding for finding in findings if finding.rule_id == "LABEL_QUANTILE_RETURNS")

    assert quantile.evidence["monotonicity_score"] == 1.0
    assert len(quantile.evidence["group_returns"]) == 4


def test_label_golden_disabled_label_analysis_skips_module() -> None:
    path = write_csv("label_014_disabled", clean_rows())

    assert label_findings_for(path, "label_014_disabled_cfg", label_enabled=False) == []


def test_label_golden_cli_integration_outputs_label_findings() -> None:
    base = case_dir("label_015_cli")
    data_path = base / "input.csv"
    config_path = base / "config.yaml"
    data_path.write_text(
        "date,security_id,factor_value,forward_return,universe_member\n"
        "2026-01-01,A,1.0,0.01,true\n"
        "2026-01-01,B,2.0,0.02,true\n"
        "2026-01-02,A,1.0,0.02,true\n"
        "2026-01-02,B,2.0,0.01,true\n",
        encoding="utf-8",
    )
    config_path.write_text(config_text(min_ic=2, quantile_groups=2), encoding="utf-8")

    result = runner.invoke(
        app, ["validate", "--input", str(data_path), "--config", str(config_path)]
    )
    payload = json.loads(result.stdout)

    assert result.exit_code == 0
    assert payload["metrics"]["extra"]["label_module"] == "completed"
    assert "LABEL_IC_SUMMARY" in {finding["rule_id"] for finding in payload["findings"]}


def test_label_golden_same_input_order_has_stable_rule_order() -> None:
    first = pd.DataFrame(
        [
            {
                "date": "2026-01-01",
                "security_id": "B",
                "factor_value": "2.0",
                "forward_return": "0.02",
            },
            {
                "date": "2026-01-01",
                "security_id": "A",
                "factor_value": "1.0",
                "forward_return": "bad",
            },
        ]
    )
    second = first.iloc[::-1].reset_index(drop=True)
    config = config_for("label_016_stable_cfg")

    first_rules = [finding.rule_id for finding in audit_label_dataframe(first, config)]
    second_rules = [finding.rule_id for finding in audit_label_dataframe(second, config)]

    assert first_rules == second_rules


def test_label_tied_quantile_evidence_is_identical_across_ten_permutations() -> None:
    rows = [
        {
            "date": "2026-01-01",
            "security_id": "A",
            "factor_value": 1.0,
            "forward_return": 0.0,
        },
        {
            "date": "2026-01-01",
            "security_id": "B",
            "factor_value": 2.0,
            "forward_return": 100.0,
        },
        {
            "date": "2026-01-01",
            "security_id": "C",
            "factor_value": 2.0,
            "forward_return": -100.0,
        },
        {
            "date": "2026-01-01",
            "security_id": "D",
            "factor_value": 2.0,
            "forward_return": 0.0,
        },
        {
            "date": "2026-01-01",
            "security_id": "E",
            "factor_value": 3.0,
            "forward_return": 10.0,
        },
        {
            "date": "2026-01-01",
            "security_id": "F",
            "factor_value": 4.0,
            "forward_return": 20.0,
        },
        {
            "date": "2026-01-01",
            "security_id": "G",
            "factor_value": 5.0,
            "forward_return": 30.0,
        },
        {
            "date": "2026-01-01",
            "security_id": "H",
            "factor_value": 6.0,
            "forward_return": 40.0,
        },
    ]
    config = config_for("label_017_tied_permutations_cfg", quantile_groups=3)
    observed: list[dict[str, Any]] = []

    for seed in range(10):
        frame = pd.DataFrame(rows).sample(frac=1.0, random_state=seed).reset_index(drop=True)
        finding = next(
            item
            for item in audit_label_dataframe(frame, config)
            if item.rule_id == "LABEL_QUANTILE_RETURNS"
        )
        observed.append(finding.model_dump(mode="json"))

    assert all(item == observed[0] for item in observed[1:])
    assert observed[0]["evidence"]["tie_policy"] == "average_rank_keep_ties"
    assert observed[0]["evidence"]["group_returns"] == [
        {"group": 1, "average_forward_return": 0.0},
        {"group": 2, "average_forward_return": 10.0},
        {"group": 3, "average_forward_return": 30.0},
    ]


def test_label_all_quantile_dates_ineligible_emit_warning_with_distinct_reasons() -> None:
    frame = pd.DataFrame(
        [
            {"date": "2026-01-01", "security_id": "A", "factor_value": 1, "forward_return": 1},
            {"date": "2026-01-01", "security_id": "B", "factor_value": 1, "forward_return": 2},
            {"date": "2026-01-01", "security_id": "C", "factor_value": 2, "forward_return": 3},
            {"date": "2026-01-02", "security_id": "A", "factor_value": 1, "forward_return": 1},
            {"date": "2026-01-02", "security_id": "B", "factor_value": 2, "forward_return": 2},
        ]
    )
    config = config_for("label_018_all_quantile_skipped_cfg", quantile_groups=3)

    finding = next(
        item
        for item in audit_label_dataframe(frame, config)
        if item.rule_id == "LABEL_QUANTILE_RETURNS"
    )

    assert finding.status == "warning"
    assert finding.severity == "warning"
    assert finding.evidence["assigned_observation_count"] == 0
    assert finding.evidence["used_date_count"] == 0
    assert finding.evidence["group_returns"] == []
    assert [item["reason"] for item in finding.evidence["skipped_examples"]] == [
        "insufficient_unique_factor_values",
        "insufficient_valid_pairs",
    ]


def test_label_tie_preservation_reports_insufficient_effective_groups() -> None:
    frame = pd.DataFrame(
        [
            {
                "date": "2026-01-01",
                "security_id": f"S{index:02d}",
                "factor_value": factor,
                "forward_return": float(index),
            }
            for index, factor in enumerate([1, 1, 1, 1, 1, 1, 1, 1, 2, 3, 4], start=1)
        ]
    )
    config = config_for("label_019_effective_groups_cfg", quantile_groups=3)

    finding = next(
        item
        for item in audit_label_dataframe(frame, config)
        if item.rule_id == "LABEL_QUANTILE_RETURNS"
    )

    skipped = finding.evidence["skipped_examples"][0]
    assert finding.status == "warning"
    assert skipped["unique_factor_count"] == 4
    assert skipped["effective_group_count"] < skipped["requested_group_count"]
    assert skipped["reason"] == "insufficient_effective_quantile_groups"
