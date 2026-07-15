from __future__ import annotations

import json
import shutil
from pathlib import Path

from typer.testing import CliRunner

from factor_preflight.cli import app
from factor_preflight.config import load_config
from factor_preflight.coverage_audit import audit_coverage_dataframe
from factor_preflight.io import read_input_file

ROOT = Path(__file__).resolve().parents[1]
TEST_WORK = ROOT / "work" / "stage5-golden-cases"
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


def write_config(case_id: str, text: str) -> Path:
    base = TEST_WORK / case_id
    base.mkdir(parents=True, exist_ok=True)
    path = base / "config.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def config_with_thresholds(min_obs: int = 1, min_coverage: float = 0.9, max_change: float = 0.3):
    return load_config(
        write_config(
            (
                f"config_{min_obs}_{str(min_coverage).replace('.', '_')}_"
                f"{str(max_change).replace('.', '_')}"
            ),
            "thresholds:\n"
            f"  minimum_daily_observations: {min_obs}\n"
            f"  minimum_coverage_rate: {min_coverage}\n"
            f"  maximum_universe_change_rate: {max_change}\n",
        )
    )


def coverage_rule_ids_for(path: Path, min_obs: int = 1, min_coverage: float = 0.9) -> list[str]:
    frame = read_input_file(path)
    findings = audit_coverage_dataframe(frame, config_with_thresholds(min_obs, min_coverage))
    return [finding.rule_id for finding in findings]


def cli_payload(path: Path, config_path: Path | None = None) -> tuple[int, dict]:
    args = ["validate", "--input", str(path)]
    if config_path is not None:
        args.extend(["--config", str(config_path)])
    result = runner.invoke(app, args)
    return result.exit_code, json.loads(result.stdout)


def test_coverage_golden_high_above_threshold() -> None:
    path = write_csv(
        "coverage_001_high",
        "date,security_id,factor_value,universe_member\n"
        "2026-01-01,A,1.0,true\n"
        "2026-01-01,B,2.0,true\n",
    )

    assert coverage_rule_ids_for(path, min_obs=1, min_coverage=0.9) == []


def test_coverage_golden_exactly_equal_threshold_passes() -> None:
    path = write_csv(
        "coverage_002_equal_threshold",
        "date,security_id,factor_value,universe_member\n"
        "2026-01-01,A,1.0,true\n"
        "2026-01-01,B,NaN,true\n",
    )

    assert "COVERAGE_LOW_DAILY_COVERAGE" not in coverage_rule_ids_for(
        path, min_obs=1, min_coverage=0.5
    )


def test_coverage_golden_just_below_threshold_fails() -> None:
    path = write_csv(
        "coverage_003_below_threshold",
        "date,security_id,factor_value,universe_member\n"
        "2026-01-01,A,1.0,true\n"
        "2026-01-01,B,NaN,true\n",
    )

    assert "COVERAGE_LOW_DAILY_COVERAGE" in coverage_rule_ids_for(
        path, min_obs=1, min_coverage=0.51
    )


def test_coverage_golden_sample_count_equal_threshold_passes() -> None:
    path = write_csv(
        "coverage_004_sample_equal",
        "date,security_id,factor_value,universe_member\n"
        "2026-01-01,A,1.0,true\n"
        "2026-01-01,B,2.0,true\n",
    )

    assert "COVERAGE_LOW_SAMPLE_COUNT" not in coverage_rule_ids_for(path, min_obs=2)


def test_coverage_golden_sample_count_below_threshold_fails() -> None:
    path = write_csv(
        "coverage_005_sample_low",
        "date,security_id,factor_value,universe_member\n"
        "2026-01-01,A,1.0,true\n"
        "2026-01-01,B,NaN,true\n",
    )

    assert "COVERAGE_LOW_SAMPLE_COUNT" in coverage_rule_ids_for(path, min_obs=2)


def test_coverage_golden_universe_increase() -> None:
    path = write_csv(
        "coverage_006_universe_increase",
        "date,security_id,factor_value,universe_member\n"
        "2026-01-01,A,1.0,true\n"
        "2026-01-02,A,1.0,true\n"
        "2026-01-02,B,2.0,true\n",
    )
    frame = read_input_file(path)
    findings = audit_coverage_dataframe(frame, config_with_thresholds(min_obs=1, max_change=0.3))

    change = next(finding for finding in findings if finding.rule_id == "COVERAGE_UNIVERSE_CHANGE")
    assert change.evidence["examples"][0]["direction"] == "increase"


def test_coverage_golden_universe_decrease() -> None:
    path = write_csv(
        "coverage_007_universe_decrease",
        "date,security_id,factor_value,universe_member\n"
        "2026-01-01,A,1.0,true\n"
        "2026-01-01,B,2.0,true\n"
        "2026-01-02,A,1.0,true\n",
    )
    frame = read_input_file(path)
    findings = audit_coverage_dataframe(frame, config_with_thresholds(min_obs=1, max_change=0.3))

    change = next(finding for finding in findings if finding.rule_id == "COVERAGE_UNIVERSE_CHANGE")
    assert change.evidence["examples"][0]["direction"] == "decrease"


def test_coverage_golden_universe_member_uses_explicit_denominator() -> None:
    path = write_csv(
        "coverage_008_universe_member",
        "date,security_id,factor_value,universe_member\n"
        "2026-01-01,A,1.0,true\n"
        "2026-01-01,B,NaN,false\n",
    )

    assert "COVERAGE_IMPLIED_DENOMINATOR" not in coverage_rule_ids_for(path, min_obs=1)


def test_coverage_golden_missing_universe_member_emits_basis_hint() -> None:
    path = write_csv(
        "coverage_009_implied_denominator",
        "date,security_id,factor_value\n2026-01-01,A,1.0\n",
    )

    assert "COVERAGE_IMPLIED_DENOMINATOR" in coverage_rule_ids_for(path, min_obs=1)


def test_coverage_golden_single_day_has_no_date_gap() -> None:
    path = write_csv(
        "coverage_010_single_day",
        "date,security_id,factor_value,universe_member\n2026-01-01,A,1.0,true\n",
    )

    assert "COVERAGE_DATE_GAP" not in coverage_rule_ids_for(path, min_obs=1)


def test_coverage_golden_date_gap() -> None:
    path = write_csv(
        "coverage_011_date_gap",
        "date,security_id,factor_value,universe_member\n"
        "2026-01-01,A,1.0,true\n"
        "2026-01-03,A,1.0,true\n",
    )

    assert "COVERAGE_DATE_GAP" in coverage_rule_ids_for(path, min_obs=1)


def test_coverage_golden_cli_non_strict_low_coverage_exit_zero() -> None:
    path = write_csv(
        "coverage_012_cli_non_strict",
        "date,security_id,factor_value,universe_member\n"
        "2026-01-01,A,1.0,true\n"
        "2026-01-01,B,NaN,true\n",
    )
    config_path = write_config(
        "coverage_012_cli_non_strict",
        "thresholds:\n  minimum_daily_observations: 1\n  minimum_coverage_rate: 0.9\n",
    )

    exit_code, payload = cli_payload(path, config_path)

    assert exit_code == 0
    assert "COVERAGE_LOW_DAILY_COVERAGE" in {finding["rule_id"] for finding in payload["findings"]}


def test_coverage_golden_cli_strict_low_coverage_exit_one() -> None:
    path = write_csv(
        "coverage_013_cli_strict",
        "date,security_id,factor_value,universe_member\n"
        "2026-01-01,A,1.0,true\n"
        "2026-01-01,B,NaN,true\n",
    )
    config_path = write_config(
        "coverage_013_cli_strict",
        "thresholds:\n  minimum_daily_observations: 1\n  minimum_coverage_rate: 0.9\n"
        "runtime:\n  strict: true\n",
    )

    exit_code, payload = cli_payload(path, config_path)

    assert exit_code == 1
    assert "COVERAGE_LOW_DAILY_COVERAGE" in {finding["rule_id"] for finding in payload["findings"]}
