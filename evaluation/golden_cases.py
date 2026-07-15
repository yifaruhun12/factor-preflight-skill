"""Stage 10 golden-case catalog for FactorPreflight evaluation."""

from __future__ import annotations

import json
from typing import Any


def expected_findings(
    *,
    critical: tuple[str, ...] = (),
    errors: tuple[str, ...] = (),
    warnings: tuple[str, ...] = (),
    infos: tuple[str, ...] = (),
) -> list[dict[str, Any]]:
    """Build an explicit full finding oracle from canonical status/severity pairs."""
    return [
        *(
            {"rule_id": rule_id, "status": "failed", "severity": "critical", "evidence": {}}
            for rule_id in critical
        ),
        *(
            {"rule_id": rule_id, "status": "failed", "severity": "error", "evidence": {}}
            for rule_id in errors
        ),
        *(
            {"rule_id": rule_id, "status": "warning", "severity": "warning", "evidence": {}}
            for rule_id in warnings
        ),
        *(
            {"rule_id": rule_id, "status": "passed", "severity": "info", "evidence": {}}
            for rule_id in infos
        ),
    ]


def base_config(
    *,
    strict: bool = False,
    min_obs: int = 1,
    min_coverage: float = 0.0,
    min_unique: int = 1,
    max_outlier: float = 1.0,
    max_identical: float = 1.0,
    max_universe_change: float = 1.0,
    min_ic: int = 2,
    groups: int = 2,
    outlier_method: str = "mad",
    outlier_threshold: float = 5.0,
    stale: int = 20,
    window: int = 20,
    shift: float = 999.0,
    label_enabled: bool = True,
) -> str:
    return (
        "thresholds:\n"
        f"  minimum_daily_observations: {min_obs}\n"
        f"  minimum_coverage_rate: {min_coverage}\n"
        f"  minimum_unique_values: {min_unique}\n"
        f"  maximum_missing_rate: 1.0\n"
        f"  maximum_outlier_rate: {max_outlier}\n"
        f"  maximum_identical_value_ratio: {max_identical}\n"
        f"  maximum_universe_change_rate: {max_universe_change}\n"
        f"  minimum_ic_observations: {min_ic}\n"
        f"  quantile_groups: {groups}\n"
        "outlier:\n"
        f"  method: {outlier_method}\n"
        f"  threshold: {outlier_threshold}\n"
        "time_series:\n"
        f"  maximum_stale_observations: {stale}\n"
        "  equality_tolerance: 1.0e-12\n"
        "  missing_breaks_streak: true\n"
        f"  distribution_shift_window: {window}\n"
        f"  distribution_shift_threshold: {shift}\n"
        "label_analysis:\n"
        f"  enabled: {str(label_enabled).lower()}\n"
        "  calculate_pearson_ic: true\n"
        "  calculate_rank_ic: true\n"
        "  calculate_quantile_returns: true\n"
        "runtime:\n"
        f"  strict: {str(strict).lower()}\n"
        "  max_examples_per_finding: 20\n"
    )


def csv_text(rows: list[tuple[str, ...]], header: str | None = None) -> str:
    columns = header or "date,security_id,factor_value,forward_return,universe_member,horizon"
    return columns + "\n" + "\n".join(",".join(row) for row in rows) + "\n"


def jsonl_text(rows: list[dict[str, Any]]) -> str:
    return "\n".join(json.dumps(row, sort_keys=True) for row in rows) + "\n"


def clean_rows() -> list[tuple[str, ...]]:
    return [
        ("2026-01-01", "AAA", "1.0", "0.01", "true", "1D"),
        ("2026-01-01", "BBB", "2.0", "0.02", "true", "1D"),
        ("2026-01-01", "CCC", "3.0", "0.03", "true", "1D"),
        ("2026-01-02", "AAA", "1.1", "0.011", "true", "1D"),
        ("2026-01-02", "BBB", "2.1", "0.021", "true", "1D"),
        ("2026-01-02", "CCC", "3.1", "0.031", "true", "1D"),
    ]


def case(
    case_id: str,
    category: str,
    description: str,
    input_data: str | None,
    expected_rule_id: str,
    expected_status: str,
    expected_severity: str,
    expected_exit_code: int = 0,
    *,
    config: str | None = None,
    expected_evidence: dict[str, Any] | None = None,
    input_format: str = "csv",
    command: str = "validate",
    file_suffix: str | None = None,
    missing_input: bool = False,
    output_error: bool = False,
) -> dict[str, Any]:
    return {
        "case_id": case_id,
        "category": category,
        "description": description,
        "input_data": input_data,
        "input_format": input_format,
        "file_suffix": file_suffix or (".jsonl" if input_format == "jsonl" else ".csv"),
        "config_overrides": config or base_config(),
        "expected_rule_id": expected_rule_id,
        "expected_status": expected_status,
        "expected_severity": expected_severity,
        "expected_evidence": expected_evidence or {},
        "expected_exit_code": expected_exit_code,
        "command": command,
        "missing_input": missing_input,
        "output_error": output_error,
    }


def _build_cases() -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    clean = csv_text(clean_rows())

    cases.extend(
        [
            case(
                "schema_001_missing_date",
                "schema",
                "Required date column missing.",
                csv_text([("AAA", "1.0", "0.01")], "security_id,factor_value,forward_return"),
                "SCHEMA_REQUIRED_COLUMNS",
                "failed",
                "error",
                expected_evidence={"missing_columns": ["date"]},
            ),
            case(
                "schema_002_missing_security",
                "schema",
                "Required security column missing.",
                csv_text([("2026-01-01", "1.0", "0.01")], "date,factor_value,forward_return"),
                "SCHEMA_REQUIRED_COLUMNS",
                "failed",
                "error",
                expected_evidence={"missing_columns": ["security_id"]},
            ),
            case(
                "schema_003_missing_factor",
                "schema",
                "Required factor column missing.",
                csv_text([("2026-01-01", "AAA", "0.01")], "date,security_id,forward_return"),
                "SCHEMA_REQUIRED_COLUMNS",
                "failed",
                "error",
                expected_evidence={"missing_columns": ["factor_value"]},
            ),
            case(
                "schema_004_duplicate_columns",
                "schema",
                "Duplicate physical column names.",
                "date,security_id,factor_value,factor_value\n2026-01-01,AAA,1.0,1.0\n",
                "SCHEMA_DUPLICATE_COLUMNS",
                "failed",
                "error",
                3,
                expected_evidence={"duplicate_column_count": 1},
            ),
            case(
                "schema_005_bad_date",
                "schema",
                "Date parsing failure.",
                csv_text([("bad-date", "AAA", "1.0", "0.01", "true", "1D")]),
                "SCHEMA_DATE_PARSE",
                "failed",
                "error",
                expected_evidence={"invalid_count": 1},
            ),
            case(
                "schema_006_empty_security",
                "schema",
                "Blank security identifier.",
                csv_text([("2026-01-01", " ", "1.0", "0.01", "true", "1D")]),
                "SCHEMA_SECURITY_EMPTY",
                "failed",
                "error",
                expected_evidence={"invalid_count": 1},
            ),
            case(
                "schema_007_factor_not_numeric",
                "schema",
                "Factor value cannot parse.",
                csv_text([("2026-01-01", "AAA", "bad", "0.01", "true", "1D")]),
                "SCHEMA_FACTOR_NUMERIC",
                "failed",
                "error",
                expected_evidence={"invalid_count": 1},
            ),
            case(
                "schema_008_factor_nan",
                "schema",
                "Factor value is NaN.",
                csv_text([("2026-01-01", "AAA", "NaN", "0.01", "true", "1D")]),
                "SCHEMA_FACTOR_MISSING",
                "warning",
                "warning",
                expected_evidence={"missing_count": 1},
            ),
            case(
                "schema_009_factor_pos_inf",
                "schema",
                "Factor value is positive infinity.",
                csv_text([("2026-01-01", "AAA", "inf", "0.01", "true", "1D")]),
                "SCHEMA_FACTOR_INFINITE",
                "failed",
                "error",
                expected_evidence={"positive_infinity_count": 1},
            ),
            case(
                "schema_010_factor_neg_inf",
                "schema",
                "Factor value is negative infinity.",
                csv_text([("2026-01-01", "AAA", "-inf", "0.01", "true", "1D")]),
                "SCHEMA_FACTOR_INFINITE",
                "failed",
                "error",
                expected_evidence={"negative_infinity_count": 1},
            ),
            case(
                "schema_011_empty_input",
                "schema",
                "Header-only input has zero records.",
                "date,security_id,factor_value\n",
                "SCHEMA_EMPTY_INPUT",
                "failed",
                "critical",
                expected_exit_code=3,
                expected_evidence={},
            ),
            case(
                "schema_012_unsupported_format",
                "schema",
                "Unsupported extension returns input error.",
                "not parquet\n",
                "SCHEMA_UNSUPPORTED_FORMAT",
                "failed",
                "critical",
                expected_exit_code=3,
                file_suffix=".txt",
            ),
            case(
                "schema_013_invalid_config",
                "schema",
                "Invalid threshold config returns config error.",
                clean,
                "SCHEMA_INVALID_CONFIG",
                "failed",
                "critical",
                expected_exit_code=2,
                config="thresholds:\n  minimum_coverage_rate: 1.5\n",
            ),
            case(
                "schema_014_jsonl_clean",
                "schema",
                "JSONL input is supported.",
                jsonl_text(
                    [
                        {
                            "date": "2026-01-01",
                            "security_id": "AAA",
                            "factor_value": 1.0,
                            "forward_return": 0.01,
                        },
                        {
                            "date": "2026-01-01",
                            "security_id": "BBB",
                            "factor_value": 2.0,
                            "forward_return": 0.02,
                        },
                    ]
                ),
                "LABEL_IC_SUMMARY",
                "passed",
                "info",
                input_format="jsonl",
            ),
            case(
                "schema_015_jsonl_factor_bad",
                "schema",
                "JSONL factor parse failure.",
                jsonl_text(
                    [
                        {
                            "date": "2026-01-01",
                            "security_id": "AAA",
                            "factor_value": "bad",
                            "forward_return": 0.01,
                        }
                    ]
                ),
                "SCHEMA_FACTOR_NUMERIC",
                "failed",
                "error",
                input_format="jsonl",
                expected_evidence={"invalid_count": 1},
            ),
        ]
    )

    cases.extend(
        [
            case(
                "key_016_full_duplicate",
                "key",
                "Completely duplicated rows.",
                csv_text([clean_rows()[0], clean_rows()[0]]),
                "KEY_FULL_DUPLICATE_ROWS",
                "warning",
                "warning",
            ),
            case(
                "key_017_duplicate_same_value",
                "key",
                "Duplicate key with same factor value.",
                csv_text(
                    [
                        ("2026-01-01", "AAA", "1.0", "0.01", "true", "1D"),
                        ("2026-01-01", "AAA", "1.0", "0.02", "true", "1D"),
                    ]
                ),
                "KEY_DUPLICATE_SAME_VALUE",
                "warning",
                "warning",
            ),
            case(
                "key_018_duplicate_conflict",
                "key",
                "Duplicate key with conflicting factor value.",
                csv_text(
                    [
                        ("2026-01-01", "AAA", "1.0", "0.01", "true", "1D"),
                        ("2026-01-01", "AAA", "2.0", "0.01", "true", "1D"),
                    ]
                ),
                "KEY_DUPLICATE_CONFLICT",
                "failed",
                "error",
            ),
            case(
                "key_019_multi_conflict",
                "key",
                "Multiple conflicting duplicate rows.",
                csv_text(
                    [
                        ("2026-01-01", "AAA", "1.0", "0.01", "true", "1D"),
                        ("2026-01-01", "AAA", "2.0", "0.02", "true", "1D"),
                        ("2026-01-01", "AAA", "3.0", "0.03", "true", "1D"),
                    ]
                ),
                "KEY_DUPLICATE_CONFLICT",
                "failed",
                "error",
            ),
            case(
                "key_020_security_whitespace",
                "key",
                "Security identifier has leading whitespace.",
                csv_text(
                    [
                        ("2026-01-01", " AAA", "1.0", "0.01", "true", "1D"),
                        ("2026-01-01", "BBB", "2.0", "0.02", "true", "1D"),
                    ]
                ),
                "KEY_SECURITY_WHITESPACE",
                "warning",
                "warning",
                expected_evidence={"affected_count": 1},
            ),
            case(
                "key_021_format_inconsistent",
                "key",
                "Security identifier casing is inconsistent.",
                csv_text(
                    [
                        ("2026-01-01", "aaa", "1.0", "0.01", "true", "1D"),
                        ("2026-01-02", "AAA", "2.0", "0.02", "true", "1D"),
                    ]
                ),
                "KEY_SECURITY_FORMAT_INCONSISTENT",
                "warning",
                "warning",
            ),
            case(
                "key_022_empty_security",
                "key",
                "Key audit reports empty security.",
                csv_text([("2026-01-01", "", "1.0", "0.01", "true", "1D")]),
                "KEY_SECURITY_EMPTY",
                "failed",
                "error",
            ),
            case(
                "key_023_strict_conflict_exit",
                "key",
                "Strict duplicate conflict exits one.",
                csv_text(
                    [
                        ("2026-01-01", "AAA", "1.0", "0.01", "true", "1D"),
                        ("2026-01-01", "AAA", "2.0", "0.02", "true", "1D"),
                    ]
                ),
                "KEY_DUPLICATE_CONFLICT",
                "failed",
                "error",
                expected_exit_code=1,
                config=base_config(strict=True),
            ),
            case(
                "key_024_order_stable_conflict",
                "key",
                "Conflict detection independent of row order.",
                csv_text(
                    [
                        ("2026-01-01", "AAA", "2.0", "0.02", "true", "1D"),
                        ("2026-01-01", "AAA", "1.0", "0.01", "true", "1D"),
                    ]
                ),
                "KEY_DUPLICATE_CONFLICT",
                "failed",
                "error",
            ),
        ]
    )

    cases.extend(
        [
            case(
                "coverage_025_low_daily",
                "coverage",
                "Coverage below configured threshold.",
                csv_text(
                    [
                        ("2026-01-01", "AAA", "1.0", "0.01", "true", "1D"),
                        ("2026-01-01", "BBB", "NaN", "0.02", "true", "1D"),
                    ]
                ),
                "COVERAGE_LOW_DAILY_COVERAGE",
                "failed",
                "error",
                config=base_config(min_coverage=0.75),
            ),
            case(
                "coverage_026_low_sample",
                "coverage",
                "Daily sample count below threshold.",
                csv_text([("2026-01-01", "AAA", "1.0", "0.01", "true", "1D")]),
                "COVERAGE_LOW_SAMPLE_COUNT",
                "failed",
                "error",
                config=base_config(min_obs=2),
            ),
            case(
                "coverage_027_equal_coverage_pass",
                "coverage",
                "Coverage equal to threshold passes.",
                csv_text(
                    [
                        ("2026-01-01", "AAA", "1.0", "0.01", "true", "1D"),
                        ("2026-01-01", "BBB", "NaN", "0.02", "true", "1D"),
                    ]
                ),
                "SCHEMA_FACTOR_MISSING",
                "warning",
                "warning",
                config=base_config(min_coverage=0.5),
            ),
            case(
                "coverage_028_just_below",
                "coverage",
                "Coverage just below threshold fails.",
                csv_text(
                    [
                        ("2026-01-01", "AAA", "1.0", "0.01", "true", "1D"),
                        ("2026-01-01", "BBB", "NaN", "0.02", "true", "1D"),
                    ]
                ),
                "COVERAGE_LOW_DAILY_COVERAGE",
                "failed",
                "error",
                config=base_config(min_coverage=0.51),
            ),
            case(
                "coverage_029_universe_increase",
                "coverage",
                "Universe count jumps upward.",
                csv_text(
                    [
                        ("2026-01-01", "AAA", "1.0", "0.01", "true", "1D"),
                        ("2026-01-02", "AAA", "1.0", "0.01", "true", "1D"),
                        ("2026-01-02", "BBB", "2.0", "0.02", "true", "1D"),
                        ("2026-01-02", "CCC", "3.0", "0.03", "true", "1D"),
                    ]
                ),
                "COVERAGE_UNIVERSE_CHANGE",
                "warning",
                "warning",
                config=base_config(max_universe_change=0.3),
            ),
            case(
                "coverage_030_universe_decrease",
                "coverage",
                "Universe count drops sharply.",
                csv_text(
                    [
                        ("2026-01-01", "AAA", "1.0", "0.01", "true", "1D"),
                        ("2026-01-01", "BBB", "2.0", "0.02", "true", "1D"),
                        ("2026-01-01", "CCC", "3.0", "0.03", "true", "1D"),
                        ("2026-01-02", "AAA", "1.0", "0.01", "true", "1D"),
                    ]
                ),
                "COVERAGE_UNIVERSE_CHANGE",
                "warning",
                "warning",
                config=base_config(max_universe_change=0.3),
            ),
            case(
                "coverage_031_implied_denominator",
                "coverage",
                "No universe column emits denominator basis.",
                "date,security_id,factor_value,forward_return\n2026-01-01,AAA,1.0,0.01\n2026-01-01,BBB,2.0,0.02\n",
                "COVERAGE_IMPLIED_DENOMINATOR",
                "passed",
                "info",
            ),
            case(
                "coverage_032_date_gap",
                "coverage",
                "Calendar date gap is reported.",
                csv_text(
                    [
                        ("2026-01-01", "AAA", "1.0", "0.01", "true", "1D"),
                        ("2026-01-05", "AAA", "2.0", "0.02", "true", "1D"),
                    ]
                ),
                "COVERAGE_DATE_GAP",
                "warning",
                "warning",
            ),
            case(
                "coverage_033_single_day",
                "coverage",
                "Single-day data still computes label IC.",
                csv_text(
                    [
                        ("2026-01-01", "AAA", "1.0", "0.01", "true", "1D"),
                        ("2026-01-01", "BBB", "2.0", "0.02", "true", "1D"),
                    ]
                ),
                "LABEL_IC_SUMMARY",
                "passed",
                "info",
            ),
            case(
                "coverage_034_sample_equal_threshold",
                "coverage",
                "Sample count equal threshold passes.",
                csv_text(
                    [
                        ("2026-01-01", "AAA", "1.0", "0.01", "true", "1D"),
                        ("2026-01-01", "BBB", "2.0", "0.02", "true", "1D"),
                    ]
                ),
                "LABEL_IC_SUMMARY",
                "passed",
                "info",
                config=base_config(min_obs=2),
            ),
            case(
                "coverage_035_no_universe_clean",
                "coverage",
                "Implied denominator on clean data.",
                "date,security_id,factor_value,forward_return\n2026-01-01,AAA,1.0,0.01\n2026-01-01,BBB,2.0,0.02\n",
                "COVERAGE_IMPLIED_DENOMINATOR",
                "passed",
                "info",
            ),
        ]
    )

    cases.extend(
        [
            case(
                "cross_036_constant",
                "cross_section",
                "Constant factor cross-section.",
                csv_text(
                    [
                        ("2026-01-01", "AAA", "1.0", "0.01", "true", "1D"),
                        ("2026-01-01", "BBB", "1.0", "0.02", "true", "1D"),
                    ]
                ),
                "CROSS_SECTION_CONSTANT",
                "failed",
                "error",
            ),
            case(
                "cross_037_near_low_unique",
                "cross_section",
                "Unique count below threshold.",
                csv_text(
                    [
                        ("2026-01-01", "AAA", "1.0", "0.01", "true", "1D"),
                        ("2026-01-01", "BBB", "1.0", "0.02", "true", "1D"),
                        ("2026-01-01", "CCC", "2.0", "0.03", "true", "1D"),
                    ]
                ),
                "CROSS_SECTION_NEAR_CONSTANT",
                "warning",
                "warning",
                config=base_config(min_unique=3),
            ),
            case(
                "cross_038_identical_ratio",
                "cross_section",
                "Maximum identical value ratio too high.",
                csv_text(
                    [
                        ("2026-01-01", "AAA", "1.0", "0.01", "true", "1D"),
                        ("2026-01-01", "BBB", "1.0", "0.02", "true", "1D"),
                        ("2026-01-01", "CCC", "2.0", "0.03", "true", "1D"),
                    ]
                ),
                "CROSS_SECTION_NEAR_CONSTANT",
                "warning",
                "warning",
                config=base_config(max_identical=0.5),
            ),
            case(
                "cross_039_insufficient_groups",
                "cross_section",
                "Cannot form configured quantile groups.",
                csv_text(
                    [
                        ("2026-01-01", "AAA", "1.0", "0.01", "true", "1D"),
                        ("2026-01-01", "BBB", "2.0", "0.02", "true", "1D"),
                    ]
                ),
                "CROSS_SECTION_INSUFFICIENT_GROUPS",
                "failed",
                "error",
                config=base_config(groups=3),
            ),
            case(
                "cross_040_mad_outlier",
                "cross_section",
                "MAD outlier rate above threshold.",
                csv_text(
                    [
                        ("2026-01-01", "AAA", "1.0", "0.01", "true", "1D"),
                        ("2026-01-01", "BBB", "2.0", "0.02", "true", "1D"),
                        ("2026-01-01", "CCC", "3.0", "0.03", "true", "1D"),
                        ("2026-01-01", "DDD", "100.0", "0.04", "true", "1D"),
                    ]
                ),
                "CROSS_SECTION_OUTLIER_RATE",
                "warning",
                "warning",
                config=base_config(max_outlier=0.0, outlier_method="mad", outlier_threshold=2.0),
            ),
            case(
                "cross_041_iqr_outlier",
                "cross_section",
                "IQR outlier rate above threshold.",
                csv_text(
                    [
                        ("2026-01-01", "AAA", "1.0", "0.01", "true", "1D"),
                        ("2026-01-01", "BBB", "2.0", "0.02", "true", "1D"),
                        ("2026-01-01", "CCC", "3.0", "0.03", "true", "1D"),
                        ("2026-01-01", "DDD", "100.0", "0.04", "true", "1D"),
                    ]
                ),
                "CROSS_SECTION_OUTLIER_RATE",
                "warning",
                "warning",
                config=base_config(max_outlier=0.0, outlier_method="iqr", outlier_threshold=1.0),
            ),
            case(
                "cross_042_zscore_outlier",
                "cross_section",
                "Z-score outlier rate above threshold.",
                csv_text(
                    [
                        ("2026-01-01", "AAA", "0.0", "0.01", "true", "1D"),
                        ("2026-01-01", "BBB", "0.0", "0.02", "true", "1D"),
                        ("2026-01-01", "CCC", "0.0", "0.03", "true", "1D"),
                        ("2026-01-01", "DDD", "10.0", "0.04", "true", "1D"),
                    ]
                ),
                "CROSS_SECTION_OUTLIER_RATE",
                "warning",
                "warning",
                config=base_config(max_outlier=0.0, outlier_method="zscore", outlier_threshold=1.0),
            ),
            case(
                "cross_043_sample_one",
                "cross_section",
                "Single sample is constant.",
                csv_text([("2026-01-01", "AAA", "1.0", "0.01", "true", "1D")]),
                "CROSS_SECTION_CONSTANT",
                "failed",
                "error",
            ),
            case(
                "cross_044_one_non_empty",
                "cross_section",
                "Only one finite factor remains.",
                csv_text(
                    [
                        ("2026-01-01", "AAA", "1.0", "0.01", "true", "1D"),
                        ("2026-01-01", "BBB", "NaN", "0.02", "true", "1D"),
                    ]
                ),
                "CROSS_SECTION_CONSTANT",
                "failed",
                "error",
            ),
            case(
                "cross_045_outlier_equal_pass",
                "cross_section",
                "Outlier rate equal threshold passes.",
                csv_text(
                    [
                        ("2026-01-01", "AAA", "1.0", "0.01", "true", "1D"),
                        ("2026-01-01", "BBB", "2.0", "0.02", "true", "1D"),
                        ("2026-01-01", "CCC", "3.0", "0.03", "true", "1D"),
                        ("2026-01-01", "DDD", "100.0", "0.04", "true", "1D"),
                    ]
                ),
                "LABEL_IC_SUMMARY",
                "passed",
                "info",
                config=base_config(max_outlier=0.25, outlier_method="mad", outlier_threshold=2.0),
            ),
        ]
    )

    cases.extend(
        [
            case(
                "time_046_stale_factor",
                "time_series",
                "Factor remains unchanged too long.",
                csv_text(
                    [
                        ("2026-01-01", "AAA", "1.0", "0.01", "true", "1D"),
                        ("2026-01-02", "AAA", "1.0", "0.02", "true", "1D"),
                        ("2026-01-03", "AAA", "1.0", "0.03", "true", "1D"),
                    ]
                ),
                "TIME_SERIES_STALE_FACTOR",
                "warning",
                "warning",
                config=base_config(stale=2),
            ),
            case(
                "time_047_stale_tolerance",
                "time_series",
                "Tolerance treats near-equal values as stale.",
                csv_text(
                    [
                        ("2026-01-01", "AAA", "1.0000000", "0.01", "true", "1D"),
                        ("2026-01-02", "AAA", "1.0000004", "0.02", "true", "1D"),
                        ("2026-01-03", "AAA", "1.0000008", "0.03", "true", "1D"),
                    ]
                ),
                "TIME_SERIES_STALE_FACTOR",
                "warning",
                "warning",
                config=base_config(stale=2).replace(
                    "equality_tolerance: 1.0e-12", "equality_tolerance: 1.0e-6"
                ),
            ),
            case(
                "time_048_missing_streak",
                "time_series",
                "Long missing factor streak.",
                csv_text(
                    [
                        ("2026-01-01", "AAA", "NaN", "0.01", "true", "1D"),
                        ("2026-01-02", "AAA", "", "0.02", "true", "1D"),
                        ("2026-01-03", "AAA", "NaN", "0.03", "true", "1D"),
                    ]
                ),
                "TIME_SERIES_MISSING_STREAK",
                "warning",
                "warning",
                config=base_config(stale=2),
            ),
            case(
                "time_049_security_stale",
                "time_series",
                "Security has long record gap.",
                csv_text(
                    [
                        ("2026-01-01", "AAA", "1.0", "0.01", "true", "1D"),
                        ("2026-01-05", "AAA", "2.0", "0.02", "true", "1D"),
                    ]
                ),
                "TIME_SERIES_SECURITY_STALE",
                "warning",
                "warning",
                config=base_config(window=2),
            ),
            case(
                "time_050_date_order",
                "time_series",
                "Security dates regress in input order.",
                csv_text(
                    [
                        ("2026-01-03", "AAA", "1.0", "0.01", "true", "1D"),
                        ("2026-01-01", "AAA", "2.0", "0.02", "true", "1D"),
                    ]
                ),
                "TIME_SERIES_DATE_ORDER",
                "warning",
                "warning",
            ),
            case(
                "time_051_frequency_unstable",
                "time_series",
                "Security interval frequency changes.",
                csv_text(
                    [
                        ("2026-01-01", "AAA", "1.0", "0.01", "true", "1D"),
                        ("2026-01-02", "AAA", "2.0", "0.02", "true", "1D"),
                        ("2026-01-04", "AAA", "3.0", "0.03", "true", "1D"),
                    ]
                ),
                "TIME_SERIES_FREQUENCY_UNSTABLE",
                "warning",
                "warning",
            ),
            case(
                "time_052_mean_shift",
                "time_series",
                "Daily factor mean shifts sharply.",
                csv_text(
                    [
                        ("2026-01-01", "AAA", "1.0", "0.01", "true", "1D"),
                        ("2026-01-01", "BBB", "1.0", "0.02", "true", "1D"),
                        ("2026-01-02", "AAA", "1.0", "0.01", "true", "1D"),
                        ("2026-01-02", "BBB", "1.0", "0.02", "true", "1D"),
                        ("2026-01-03", "AAA", "10.0", "0.01", "true", "1D"),
                        ("2026-01-03", "BBB", "10.0", "0.02", "true", "1D"),
                    ]
                ),
                "TIME_SERIES_MEAN_SHIFT",
                "warning",
                "warning",
                config=base_config(window=2, shift=5.0),
            ),
            case(
                "time_053_std_shift",
                "time_series",
                "Daily factor standard deviation shifts sharply.",
                csv_text(
                    [
                        ("2026-01-01", "AAA", "1.0", "0.01", "true", "1D"),
                        ("2026-01-01", "BBB", "1.0", "0.02", "true", "1D"),
                        ("2026-01-02", "AAA", "1.0", "0.01", "true", "1D"),
                        ("2026-01-02", "BBB", "1.0", "0.02", "true", "1D"),
                        ("2026-01-03", "AAA", "-10.0", "0.01", "true", "1D"),
                        ("2026-01-03", "BBB", "10.0", "0.02", "true", "1D"),
                    ]
                ),
                "TIME_SERIES_STD_SHIFT",
                "warning",
                "warning",
                config=base_config(window=2, shift=5.0),
            ),
            case(
                "time_054_distribution_shift",
                "time_series",
                "Distribution shift is reported with market jump.",
                csv_text(
                    [
                        ("2026-01-01", "AAA", "1.0", "0.01", "true", "1D"),
                        ("2026-01-01", "BBB", "1.0", "0.02", "true", "1D"),
                        ("2026-01-02", "AAA", "1.0", "0.01", "true", "1D"),
                        ("2026-01-02", "BBB", "1.0", "0.02", "true", "1D"),
                        ("2026-01-03", "AAA", "10.0", "0.01", "true", "1D"),
                        ("2026-01-03", "BBB", "10.0", "0.02", "true", "1D"),
                    ]
                ),
                "TIME_SERIES_DISTRIBUTION_SHIFT",
                "warning",
                "warning",
                config=base_config(window=2, shift=5.0),
            ),
            case(
                "time_055_date_span",
                "time_series",
                "Market-level date span gap.",
                csv_text(
                    [
                        ("2026-01-01", "AAA", "1.0", "0.01", "true", "1D"),
                        ("2026-01-10", "BBB", "2.0", "0.02", "true", "1D"),
                    ]
                ),
                "TIME_SERIES_DATE_SPAN",
                "warning",
                "warning",
                config=base_config(window=3),
            ),
            case(
                "time_056_equal_stale_threshold",
                "time_series",
                "Stale streak equal threshold passes.",
                csv_text(
                    [
                        ("2026-01-01", "AAA", "1.0", "0.01", "true", "1D"),
                        ("2026-01-02", "AAA", "1.0", "0.02", "true", "1D"),
                    ]
                ),
                "LABEL_IC_NOT_COMPUTABLE",
                "warning",
                "warning",
                config=base_config(stale=2),
            ),
        ]
    )

    cases.extend(
        [
            case(
                "label_057_return_nonnumeric",
                "label",
                "Forward return parse failure.",
                csv_text(
                    [
                        ("2026-01-01", "AAA", "1.0", "bad", "true", "1D"),
                        ("2026-01-01", "BBB", "2.0", "0.02", "true", "1D"),
                    ]
                ),
                "LABEL_RETURN_NUMERIC",
                "failed",
                "error",
            ),
            case(
                "label_058_return_nan",
                "label",
                "Forward return NaN.",
                csv_text(
                    [
                        ("2026-01-01", "AAA", "1.0", "NaN", "true", "1D"),
                        ("2026-01-01", "BBB", "2.0", "0.02", "true", "1D"),
                    ]
                ),
                "LABEL_RETURN_NONFINITE",
                "failed",
                "error",
            ),
            case(
                "label_059_return_inf",
                "label",
                "Forward return infinity.",
                csv_text(
                    [
                        ("2026-01-01", "AAA", "1.0", "inf", "true", "1D"),
                        ("2026-01-01", "BBB", "2.0", "0.02", "true", "1D"),
                    ]
                ),
                "LABEL_RETURN_NONFINITE",
                "failed",
                "error",
            ),
            case(
                "label_060_insufficient_pairs",
                "label",
                "IC pair count below threshold.",
                csv_text(
                    [
                        ("2026-01-01", "AAA", "1.0", "0.01", "true", "1D"),
                        ("2026-01-01", "BBB", "2.0", "0.02", "true", "1D"),
                    ]
                ),
                "LABEL_INSUFFICIENT_IC_PAIRS",
                "warning",
                "warning",
                config=base_config(min_ic=3),
            ),
            case(
                "label_061_factor_constant_ic",
                "label",
                "Constant factor blocks IC.",
                csv_text(
                    [
                        ("2026-01-01", "AAA", "1.0", "0.01", "true", "1D"),
                        ("2026-01-01", "BBB", "1.0", "0.02", "true", "1D"),
                    ]
                ),
                "LABEL_IC_NOT_COMPUTABLE",
                "warning",
                "warning",
            ),
            case(
                "label_062_return_constant_ic",
                "label",
                "Constant returns block IC.",
                csv_text(
                    [
                        ("2026-01-01", "AAA", "1.0", "0.01", "true", "1D"),
                        ("2026-01-01", "BBB", "2.0", "0.01", "true", "1D"),
                    ]
                ),
                "LABEL_IC_NOT_COMPUTABLE",
                "warning",
                "warning",
            ),
            case(
                "label_063_mixed_horizon",
                "label",
                "Mixed horizon values.",
                csv_text(
                    [
                        ("2026-01-01", "AAA", "1.0", "0.01", "true", "1D"),
                        ("2026-01-01", "BBB", "2.0", "0.02", "true", "5D"),
                    ]
                ),
                "LABEL_MIXED_HORIZON",
                "warning",
                "warning",
            ),
            case(
                "label_064_key_alignment",
                "label",
                "Duplicate primary key breaks label alignment.",
                csv_text(
                    [
                        ("2026-01-01", "AAA", "1.0", "0.01", "true", "1D"),
                        ("2026-01-01", "AAA", "1.0", "0.02", "true", "1D"),
                    ]
                ),
                "LABEL_KEY_ALIGNMENT",
                "failed",
                "error",
            ),
            case(
                "label_065_return_distribution",
                "label",
                "Return outlier rate too high.",
                csv_text(
                    [
                        ("2026-01-01", "AAA", "1.0", "-1.0", "true", "1D"),
                        ("2026-01-01", "BBB", "2.0", "0.0", "true", "1D"),
                        ("2026-01-01", "CCC", "3.0", "1.0", "true", "1D"),
                        ("2026-01-01", "DDD", "4.0", "10.0", "true", "1D"),
                    ]
                ),
                "LABEL_RETURN_DISTRIBUTION",
                "warning",
                "warning",
                config=base_config(max_outlier=0.0, outlier_method="zscore", outlier_threshold=1.0),
            ),
            case(
                "label_066_positive_ic",
                "label",
                "Positive IC summary is emitted.",
                csv_text(
                    [
                        ("2026-01-01", "AAA", "1.0", "0.01", "true", "1D"),
                        ("2026-01-01", "BBB", "2.0", "0.02", "true", "1D"),
                        ("2026-01-01", "CCC", "3.0", "0.03", "true", "1D"),
                    ]
                ),
                "LABEL_IC_SUMMARY",
                "passed",
                "info",
                expected_evidence={"minimum_ic_observations": 2},
            ),
            case(
                "label_067_quantile_returns",
                "label",
                "Quantile returns are emitted.",
                csv_text(
                    [
                        ("2026-01-01", "AAA", "1.0", "0.01", "true", "1D"),
                        ("2026-01-01", "BBB", "2.0", "0.02", "true", "1D"),
                        ("2026-01-01", "CCC", "3.0", "0.03", "true", "1D"),
                        ("2026-01-01", "DDD", "4.0", "0.04", "true", "1D"),
                    ]
                ),
                "LABEL_QUANTILE_RETURNS",
                "passed",
                "info",
                config=base_config(groups=4),
                expected_evidence={"quantile_groups": 4},
            ),
            case(
                "label_068_disabled_label",
                "label",
                "Disabled label module still audits implied coverage basis.",
                "date,security_id,factor_value,forward_return\n2026-01-01,AAA,1.0,0.01\n2026-01-01,BBB,2.0,0.02\n",
                "COVERAGE_IMPLIED_DENOMINATOR",
                "passed",
                "info",
                config=base_config(label_enabled=False),
            ),
            case(
                "label_069_no_forward_return",
                "label",
                "Missing optional forward_return skips label module.",
                "date,security_id,factor_value\n2026-01-01,AAA,1.0\n2026-01-01,BBB,2.0\n",
                "COVERAGE_IMPLIED_DENOMINATOR",
                "passed",
                "info",
            ),
            case(
                "label_070_quantile_skip_some_dates",
                "label",
                "Quantile summary reports skipped dates.",
                csv_text(
                    [
                        ("2026-01-01", "AAA", "1.0", "0.01", "true", "1D"),
                        ("2026-01-01", "BBB", "2.0", "0.02", "true", "1D"),
                        ("2026-01-01", "CCC", "3.0", "0.03", "true", "1D"),
                        ("2026-01-02", "AAA", "1.0", "0.02", "true", "1D"),
                        ("2026-01-02", "BBB", "1.0", "0.01", "true", "1D"),
                    ]
                ),
                "LABEL_QUANTILE_RETURNS",
                "passed",
                "info",
                config=base_config(groups=3),
            ),
            case(
                "cli_071_missing_input",
                "cli",
                "Missing input file returns structured input error.",
                None,
                "SCHEMA_INPUT_NOT_FOUND",
                "failed",
                "critical",
                expected_exit_code=3,
                missing_input=True,
            ),
            case(
                "cli_072_clean_artifact_audit",
                "cli",
                "Audit command supports clean data.",
                clean,
                "LABEL_IC_SUMMARY",
                "passed",
                "info",
                command="audit",
            ),
        ]
    )
    return cases


# This is a static, reviewable oracle. Do not regenerate it from CLI output at test time.
EXPECTED_FINDINGS_BY_CASE: dict[str, list[dict[str, Any]]] = {
    "schema_001_missing_date": expected_findings(errors=("SCHEMA_REQUIRED_COLUMNS",)),
    "schema_002_missing_security": expected_findings(
        errors=(
            "CROSS_SECTION_CONSTANT",
            "CROSS_SECTION_INSUFFICIENT_GROUPS",
            "SCHEMA_REQUIRED_COLUMNS",
        )
    ),
    "schema_003_missing_factor": expected_findings(errors=("SCHEMA_REQUIRED_COLUMNS",)),
    "schema_004_duplicate_columns": expected_findings(errors=("SCHEMA_DUPLICATE_COLUMNS",)),
    "schema_005_bad_date": expected_findings(
        errors=("SCHEMA_DATE_PARSE",), warnings=("LABEL_IC_NOT_COMPUTABLE",)
    ),
    "schema_006_empty_security": expected_findings(
        errors=(
            "CROSS_SECTION_CONSTANT",
            "CROSS_SECTION_INSUFFICIENT_GROUPS",
            "KEY_SECURITY_EMPTY",
            "SCHEMA_SECURITY_EMPTY",
        ),
        warnings=("LABEL_IC_NOT_COMPUTABLE",),
    ),
    "schema_007_factor_not_numeric": expected_findings(
        errors=("COVERAGE_LOW_SAMPLE_COUNT", "SCHEMA_FACTOR_NUMERIC"),
        warnings=("LABEL_IC_NOT_COMPUTABLE",),
    ),
    "schema_008_factor_nan": expected_findings(
        errors=("COVERAGE_LOW_SAMPLE_COUNT",),
        warnings=("LABEL_IC_NOT_COMPUTABLE", "SCHEMA_FACTOR_MISSING"),
    ),
    "schema_009_factor_pos_inf": expected_findings(
        errors=("COVERAGE_LOW_SAMPLE_COUNT", "SCHEMA_FACTOR_INFINITE"),
        warnings=("LABEL_IC_NOT_COMPUTABLE",),
    ),
    "schema_010_factor_neg_inf": expected_findings(
        errors=("COVERAGE_LOW_SAMPLE_COUNT", "SCHEMA_FACTOR_INFINITE"),
        warnings=("LABEL_IC_NOT_COMPUTABLE",),
    ),
    "schema_011_empty_input": expected_findings(critical=("SCHEMA_EMPTY_INPUT",)),
    "schema_012_unsupported_format": expected_findings(critical=("SCHEMA_UNSUPPORTED_FORMAT",)),
    "schema_013_invalid_config": expected_findings(critical=("SCHEMA_INVALID_CONFIG",)),
    "schema_014_jsonl_clean": expected_findings(
        infos=("COVERAGE_IMPLIED_DENOMINATOR", "LABEL_IC_SUMMARY", "LABEL_QUANTILE_RETURNS")
    ),
    "schema_015_jsonl_factor_bad": expected_findings(
        errors=("COVERAGE_LOW_SAMPLE_COUNT", "SCHEMA_FACTOR_NUMERIC"),
        warnings=("LABEL_IC_NOT_COMPUTABLE",),
        infos=("COVERAGE_IMPLIED_DENOMINATOR",),
    ),
    "key_016_full_duplicate": expected_findings(
        errors=(
            "CROSS_SECTION_CONSTANT",
            "CROSS_SECTION_INSUFFICIENT_GROUPS",
            "LABEL_KEY_ALIGNMENT",
        ),
        warnings=(
            "KEY_FULL_DUPLICATE_ROWS",
            "LABEL_IC_NOT_COMPUTABLE",
            "LABEL_QUANTILE_RETURNS",
        ),
    ),
    "key_017_duplicate_same_value": expected_findings(
        errors=(
            "CROSS_SECTION_CONSTANT",
            "CROSS_SECTION_INSUFFICIENT_GROUPS",
            "LABEL_KEY_ALIGNMENT",
        ),
        warnings=(
            "KEY_DUPLICATE_SAME_VALUE",
            "LABEL_IC_NOT_COMPUTABLE",
            "LABEL_QUANTILE_RETURNS",
        ),
    ),
    "key_018_duplicate_conflict": expected_findings(
        errors=("KEY_DUPLICATE_CONFLICT", "LABEL_KEY_ALIGNMENT"),
        warnings=("LABEL_IC_NOT_COMPUTABLE",),
        infos=("LABEL_QUANTILE_RETURNS",),
    ),
    "key_019_multi_conflict": expected_findings(
        errors=("KEY_DUPLICATE_CONFLICT", "LABEL_KEY_ALIGNMENT"),
        infos=("LABEL_IC_SUMMARY", "LABEL_QUANTILE_RETURNS"),
    ),
    "key_020_security_whitespace": expected_findings(
        warnings=("KEY_SECURITY_WHITESPACE",),
        infos=("LABEL_IC_SUMMARY", "LABEL_QUANTILE_RETURNS"),
    ),
    "key_021_format_inconsistent": expected_findings(
        errors=("CROSS_SECTION_CONSTANT", "CROSS_SECTION_INSUFFICIENT_GROUPS"),
        warnings=(
            "KEY_SECURITY_FORMAT_INCONSISTENT",
            "LABEL_IC_NOT_COMPUTABLE",
            "LABEL_INSUFFICIENT_IC_PAIRS",
            "LABEL_QUANTILE_RETURNS",
        ),
    ),
    "key_022_empty_security": expected_findings(
        errors=(
            "COVERAGE_LOW_SAMPLE_COUNT",
            "CROSS_SECTION_CONSTANT",
            "CROSS_SECTION_INSUFFICIENT_GROUPS",
            "KEY_SECURITY_EMPTY",
            "SCHEMA_SECURITY_EMPTY",
        ),
        warnings=("LABEL_IC_NOT_COMPUTABLE",),
    ),
    "key_023_strict_conflict_exit": expected_findings(
        errors=("KEY_DUPLICATE_CONFLICT", "LABEL_KEY_ALIGNMENT"),
        infos=("LABEL_IC_SUMMARY", "LABEL_QUANTILE_RETURNS"),
    ),
    "key_024_order_stable_conflict": expected_findings(
        errors=("KEY_DUPLICATE_CONFLICT", "LABEL_KEY_ALIGNMENT"),
        infos=("LABEL_IC_SUMMARY", "LABEL_QUANTILE_RETURNS"),
    ),
    "coverage_025_low_daily": expected_findings(
        errors=(
            "COVERAGE_LOW_DAILY_COVERAGE",
            "CROSS_SECTION_CONSTANT",
            "CROSS_SECTION_INSUFFICIENT_GROUPS",
        ),
        warnings=(
            "LABEL_IC_NOT_COMPUTABLE",
            "LABEL_INSUFFICIENT_IC_PAIRS",
            "LABEL_QUANTILE_RETURNS",
            "SCHEMA_FACTOR_MISSING",
        ),
    ),
    "coverage_026_low_sample": expected_findings(
        errors=(
            "COVERAGE_LOW_SAMPLE_COUNT",
            "CROSS_SECTION_CONSTANT",
            "CROSS_SECTION_INSUFFICIENT_GROUPS",
        ),
        warnings=(
            "LABEL_IC_NOT_COMPUTABLE",
            "LABEL_INSUFFICIENT_IC_PAIRS",
            "LABEL_QUANTILE_RETURNS",
        ),
    ),
    "coverage_027_equal_coverage_pass": expected_findings(
        errors=("CROSS_SECTION_CONSTANT", "CROSS_SECTION_INSUFFICIENT_GROUPS"),
        warnings=(
            "LABEL_IC_NOT_COMPUTABLE",
            "LABEL_INSUFFICIENT_IC_PAIRS",
            "LABEL_QUANTILE_RETURNS",
            "SCHEMA_FACTOR_MISSING",
        ),
    ),
    "coverage_028_just_below": expected_findings(
        errors=(
            "COVERAGE_LOW_DAILY_COVERAGE",
            "CROSS_SECTION_CONSTANT",
            "CROSS_SECTION_INSUFFICIENT_GROUPS",
        ),
        warnings=(
            "LABEL_IC_NOT_COMPUTABLE",
            "LABEL_INSUFFICIENT_IC_PAIRS",
            "LABEL_QUANTILE_RETURNS",
            "SCHEMA_FACTOR_MISSING",
        ),
    ),
    "coverage_029_universe_increase": expected_findings(
        errors=("CROSS_SECTION_CONSTANT", "CROSS_SECTION_INSUFFICIENT_GROUPS"),
        warnings=(
            "COVERAGE_UNIVERSE_CHANGE",
            "LABEL_IC_NOT_COMPUTABLE",
            "LABEL_INSUFFICIENT_IC_PAIRS",
        ),
        infos=("LABEL_IC_SUMMARY", "LABEL_QUANTILE_RETURNS"),
    ),
    "coverage_030_universe_decrease": expected_findings(
        errors=("CROSS_SECTION_CONSTANT", "CROSS_SECTION_INSUFFICIENT_GROUPS"),
        warnings=(
            "COVERAGE_UNIVERSE_CHANGE",
            "LABEL_IC_NOT_COMPUTABLE",
            "LABEL_INSUFFICIENT_IC_PAIRS",
        ),
        infos=("LABEL_IC_SUMMARY", "LABEL_QUANTILE_RETURNS"),
    ),
    "coverage_031_implied_denominator": expected_findings(
        infos=("COVERAGE_IMPLIED_DENOMINATOR", "LABEL_IC_SUMMARY", "LABEL_QUANTILE_RETURNS")
    ),
    "coverage_032_date_gap": expected_findings(
        errors=("CROSS_SECTION_CONSTANT", "CROSS_SECTION_INSUFFICIENT_GROUPS"),
        warnings=(
            "COVERAGE_DATE_GAP",
            "LABEL_IC_NOT_COMPUTABLE",
            "LABEL_INSUFFICIENT_IC_PAIRS",
            "LABEL_QUANTILE_RETURNS",
        ),
    ),
    "coverage_033_single_day": expected_findings(
        infos=("LABEL_IC_SUMMARY", "LABEL_QUANTILE_RETURNS")
    ),
    "coverage_034_sample_equal_threshold": expected_findings(
        infos=("LABEL_IC_SUMMARY", "LABEL_QUANTILE_RETURNS")
    ),
    "coverage_035_no_universe_clean": expected_findings(
        infos=("COVERAGE_IMPLIED_DENOMINATOR", "LABEL_IC_SUMMARY", "LABEL_QUANTILE_RETURNS")
    ),
    "cross_036_constant": expected_findings(
        errors=("CROSS_SECTION_CONSTANT", "CROSS_SECTION_INSUFFICIENT_GROUPS"),
        warnings=("LABEL_IC_NOT_COMPUTABLE", "LABEL_QUANTILE_RETURNS"),
    ),
    "cross_037_near_low_unique": expected_findings(
        warnings=("CROSS_SECTION_NEAR_CONSTANT", "LABEL_QUANTILE_RETURNS"),
        infos=("LABEL_IC_SUMMARY",),
    ),
    "cross_038_identical_ratio": expected_findings(
        warnings=("CROSS_SECTION_NEAR_CONSTANT", "LABEL_QUANTILE_RETURNS"),
        infos=("LABEL_IC_SUMMARY",),
    ),
    "cross_039_insufficient_groups": expected_findings(
        errors=("CROSS_SECTION_INSUFFICIENT_GROUPS",),
        warnings=("LABEL_QUANTILE_RETURNS",),
        infos=("LABEL_IC_SUMMARY",),
    ),
    "cross_040_mad_outlier": expected_findings(
        warnings=("CROSS_SECTION_OUTLIER_RATE",),
        infos=("LABEL_IC_SUMMARY", "LABEL_QUANTILE_RETURNS"),
    ),
    "cross_041_iqr_outlier": expected_findings(
        warnings=("CROSS_SECTION_OUTLIER_RATE",),
        infos=("LABEL_IC_SUMMARY", "LABEL_QUANTILE_RETURNS"),
    ),
    "cross_042_zscore_outlier": expected_findings(
        warnings=(
            "CROSS_SECTION_OUTLIER_RATE",
            "LABEL_QUANTILE_RETURNS",
            "LABEL_RETURN_DISTRIBUTION",
        ),
        infos=("LABEL_IC_SUMMARY",),
    ),
    "cross_043_sample_one": expected_findings(
        errors=("CROSS_SECTION_CONSTANT", "CROSS_SECTION_INSUFFICIENT_GROUPS"),
        warnings=(
            "LABEL_IC_NOT_COMPUTABLE",
            "LABEL_INSUFFICIENT_IC_PAIRS",
            "LABEL_QUANTILE_RETURNS",
        ),
    ),
    "cross_044_one_non_empty": expected_findings(
        errors=("CROSS_SECTION_CONSTANT", "CROSS_SECTION_INSUFFICIENT_GROUPS"),
        warnings=(
            "LABEL_IC_NOT_COMPUTABLE",
            "LABEL_INSUFFICIENT_IC_PAIRS",
            "LABEL_QUANTILE_RETURNS",
            "SCHEMA_FACTOR_MISSING",
        ),
    ),
    "cross_045_outlier_equal_pass": expected_findings(
        infos=("LABEL_IC_SUMMARY", "LABEL_QUANTILE_RETURNS")
    ),
    "time_046_stale_factor": expected_findings(
        errors=("CROSS_SECTION_CONSTANT", "CROSS_SECTION_INSUFFICIENT_GROUPS"),
        warnings=(
            "LABEL_IC_NOT_COMPUTABLE",
            "LABEL_INSUFFICIENT_IC_PAIRS",
            "LABEL_QUANTILE_RETURNS",
            "TIME_SERIES_STALE_FACTOR",
        ),
    ),
    "time_047_stale_tolerance": expected_findings(
        errors=("CROSS_SECTION_CONSTANT", "CROSS_SECTION_INSUFFICIENT_GROUPS"),
        warnings=(
            "LABEL_IC_NOT_COMPUTABLE",
            "LABEL_INSUFFICIENT_IC_PAIRS",
            "LABEL_QUANTILE_RETURNS",
            "TIME_SERIES_STALE_FACTOR",
        ),
    ),
    "time_048_missing_streak": expected_findings(
        errors=("COVERAGE_LOW_SAMPLE_COUNT",),
        warnings=(
            "LABEL_IC_NOT_COMPUTABLE",
            "SCHEMA_FACTOR_MISSING",
            "TIME_SERIES_MISSING_STREAK",
        ),
    ),
    "time_049_security_stale": expected_findings(
        errors=("CROSS_SECTION_CONSTANT", "CROSS_SECTION_INSUFFICIENT_GROUPS"),
        warnings=(
            "COVERAGE_DATE_GAP",
            "LABEL_IC_NOT_COMPUTABLE",
            "LABEL_INSUFFICIENT_IC_PAIRS",
            "LABEL_QUANTILE_RETURNS",
            "TIME_SERIES_DATE_SPAN",
            "TIME_SERIES_SECURITY_STALE",
        ),
    ),
    "time_050_date_order": expected_findings(
        errors=("CROSS_SECTION_CONSTANT", "CROSS_SECTION_INSUFFICIENT_GROUPS"),
        warnings=(
            "COVERAGE_DATE_GAP",
            "LABEL_IC_NOT_COMPUTABLE",
            "LABEL_INSUFFICIENT_IC_PAIRS",
            "LABEL_QUANTILE_RETURNS",
            "TIME_SERIES_DATE_ORDER",
        ),
    ),
    "time_051_frequency_unstable": expected_findings(
        errors=("CROSS_SECTION_CONSTANT", "CROSS_SECTION_INSUFFICIENT_GROUPS"),
        warnings=(
            "COVERAGE_DATE_GAP",
            "LABEL_IC_NOT_COMPUTABLE",
            "LABEL_INSUFFICIENT_IC_PAIRS",
            "LABEL_QUANTILE_RETURNS",
            "TIME_SERIES_FREQUENCY_UNSTABLE",
        ),
    ),
    "time_052_mean_shift": expected_findings(
        errors=("CROSS_SECTION_CONSTANT", "CROSS_SECTION_INSUFFICIENT_GROUPS"),
        warnings=(
            "LABEL_IC_NOT_COMPUTABLE",
            "LABEL_QUANTILE_RETURNS",
            "TIME_SERIES_DISTRIBUTION_SHIFT",
            "TIME_SERIES_MEAN_SHIFT",
        ),
    ),
    "time_053_std_shift": expected_findings(
        errors=("CROSS_SECTION_CONSTANT", "CROSS_SECTION_INSUFFICIENT_GROUPS"),
        warnings=(
            "LABEL_IC_NOT_COMPUTABLE",
            "TIME_SERIES_DISTRIBUTION_SHIFT",
            "TIME_SERIES_STD_SHIFT",
        ),
        infos=("LABEL_IC_SUMMARY", "LABEL_QUANTILE_RETURNS"),
    ),
    "time_054_distribution_shift": expected_findings(
        errors=("CROSS_SECTION_CONSTANT", "CROSS_SECTION_INSUFFICIENT_GROUPS"),
        warnings=(
            "LABEL_IC_NOT_COMPUTABLE",
            "LABEL_QUANTILE_RETURNS",
            "TIME_SERIES_DISTRIBUTION_SHIFT",
            "TIME_SERIES_MEAN_SHIFT",
        ),
    ),
    "time_055_date_span": expected_findings(
        errors=("CROSS_SECTION_CONSTANT", "CROSS_SECTION_INSUFFICIENT_GROUPS"),
        warnings=(
            "COVERAGE_DATE_GAP",
            "LABEL_IC_NOT_COMPUTABLE",
            "LABEL_INSUFFICIENT_IC_PAIRS",
            "LABEL_QUANTILE_RETURNS",
            "TIME_SERIES_DATE_SPAN",
        ),
    ),
    "time_056_equal_stale_threshold": expected_findings(
        errors=("CROSS_SECTION_CONSTANT", "CROSS_SECTION_INSUFFICIENT_GROUPS"),
        warnings=(
            "LABEL_IC_NOT_COMPUTABLE",
            "LABEL_INSUFFICIENT_IC_PAIRS",
            "LABEL_QUANTILE_RETURNS",
        ),
    ),
    "label_057_return_nonnumeric": expected_findings(
        errors=("LABEL_RETURN_NUMERIC",),
        warnings=(
            "LABEL_IC_NOT_COMPUTABLE",
            "LABEL_INSUFFICIENT_IC_PAIRS",
            "LABEL_QUANTILE_RETURNS",
        ),
    ),
    "label_058_return_nan": expected_findings(
        errors=("LABEL_RETURN_NONFINITE",),
        warnings=(
            "LABEL_IC_NOT_COMPUTABLE",
            "LABEL_INSUFFICIENT_IC_PAIRS",
            "LABEL_QUANTILE_RETURNS",
        ),
    ),
    "label_059_return_inf": expected_findings(
        errors=("LABEL_RETURN_NONFINITE",),
        warnings=(
            "LABEL_IC_NOT_COMPUTABLE",
            "LABEL_INSUFFICIENT_IC_PAIRS",
            "LABEL_QUANTILE_RETURNS",
        ),
    ),
    "label_060_insufficient_pairs": expected_findings(
        warnings=("LABEL_INSUFFICIENT_IC_PAIRS",),
        infos=("LABEL_IC_SUMMARY", "LABEL_QUANTILE_RETURNS"),
    ),
    "label_061_factor_constant_ic": expected_findings(
        errors=("CROSS_SECTION_CONSTANT", "CROSS_SECTION_INSUFFICIENT_GROUPS"),
        warnings=("LABEL_IC_NOT_COMPUTABLE", "LABEL_QUANTILE_RETURNS"),
    ),
    "label_062_return_constant_ic": expected_findings(
        warnings=("LABEL_IC_NOT_COMPUTABLE",), infos=("LABEL_QUANTILE_RETURNS",)
    ),
    "label_063_mixed_horizon": expected_findings(
        warnings=("LABEL_MIXED_HORIZON",),
        infos=("LABEL_IC_SUMMARY", "LABEL_QUANTILE_RETURNS"),
    ),
    "label_064_key_alignment": expected_findings(
        errors=(
            "CROSS_SECTION_CONSTANT",
            "CROSS_SECTION_INSUFFICIENT_GROUPS",
            "LABEL_KEY_ALIGNMENT",
        ),
        warnings=(
            "KEY_DUPLICATE_SAME_VALUE",
            "LABEL_IC_NOT_COMPUTABLE",
            "LABEL_QUANTILE_RETURNS",
        ),
    ),
    "label_065_return_distribution": expected_findings(
        warnings=("CROSS_SECTION_OUTLIER_RATE", "LABEL_RETURN_DISTRIBUTION"),
        infos=("LABEL_IC_SUMMARY", "LABEL_QUANTILE_RETURNS"),
    ),
    "label_066_positive_ic": expected_findings(
        infos=("LABEL_IC_SUMMARY", "LABEL_QUANTILE_RETURNS")
    ),
    "label_067_quantile_returns": expected_findings(
        infos=("LABEL_IC_SUMMARY", "LABEL_QUANTILE_RETURNS")
    ),
    "label_068_disabled_label": expected_findings(infos=("COVERAGE_IMPLIED_DENOMINATOR",)),
    "label_069_no_forward_return": expected_findings(infos=("COVERAGE_IMPLIED_DENOMINATOR",)),
    "label_070_quantile_skip_some_dates": expected_findings(
        errors=("CROSS_SECTION_CONSTANT", "CROSS_SECTION_INSUFFICIENT_GROUPS"),
        warnings=("LABEL_IC_NOT_COMPUTABLE",),
        infos=("LABEL_IC_SUMMARY", "LABEL_QUANTILE_RETURNS"),
    ),
    "cli_071_missing_input": expected_findings(critical=("SCHEMA_INPUT_NOT_FOUND",)),
    "cli_072_clean_artifact_audit": expected_findings(
        infos=("LABEL_IC_SUMMARY", "LABEL_QUANTILE_RETURNS")
    ),
}

EXPECTED_ERROR_CODES_BY_CASE: dict[str, list[str]] = {
    "schema_004_duplicate_columns": ["INPUT_DUPLICATE_COLUMNS"],
    "schema_011_empty_input": ["INPUT_EMPTY"],
    "schema_012_unsupported_format": ["INPUT_UNSUPPORTED_FORMAT"],
    "schema_013_invalid_config": ["CONFIG_VALIDATION_ERROR"],
    "cli_071_missing_input": ["INPUT_NOT_FOUND"],
}


def attach_complete_oracles(cases: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Replace legacy focus assertions with complete static output contracts."""
    case_ids = {item["case_id"] for item in cases}
    if case_ids != set(EXPECTED_FINDINGS_BY_CASE):
        missing = sorted(case_ids - set(EXPECTED_FINDINGS_BY_CASE))
        extra = sorted(set(EXPECTED_FINDINGS_BY_CASE) - case_ids)
        raise ValueError(f"Golden oracle mismatch: missing={missing}, extra={extra}")

    for item in cases:
        focus_rule_id = item.pop("expected_rule_id")
        focus_evidence = item.pop("expected_evidence")
        item.pop("expected_status")
        item.pop("expected_severity")
        findings = [dict(expected) for expected in EXPECTED_FINDINGS_BY_CASE[item["case_id"]]]
        focus_matches = [expected for expected in findings if expected["rule_id"] == focus_rule_id]
        if len(focus_matches) != 1:
            raise ValueError(
                f"Focus rule {focus_rule_id} is not unique in complete oracle for {item['case_id']}"
            )
        focus_matches[0]["evidence"] = focus_evidence
        item["expected_findings"] = findings
        item["expected_error_codes"] = EXPECTED_ERROR_CODES_BY_CASE.get(item["case_id"], [])
    return cases


GOLDEN_CASES = attach_complete_oracles(_build_cases())
