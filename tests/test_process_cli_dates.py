"""Real-process regression coverage for ISO-8601 date normalization."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / "work" / "process-cli-dates"
CONSOLE = shutil.which("factor-preflight")

CONFIG = """\
thresholds:
  minimum_daily_observations: 1
  minimum_coverage_rate: 0.0
  minimum_unique_values: 1
  maximum_missing_rate: 1.0
  maximum_outlier_rate: 1.0
  maximum_identical_value_ratio: 1.0
  maximum_universe_change_rate: 1.0
  minimum_ic_observations: 2
  quantile_groups: 2
label_analysis:
  enabled: false
runtime:
  strict: true
"""


def write_case(name: str, date_values: list[str]) -> tuple[Path, Path]:
    path = WORK / name
    if path.exists():
        shutil.rmtree(path)
    path.mkdir(parents=True)
    input_path = path / "input.csv"
    rows = "\n".join(
        f"{date_value},S{index},{index + 1}" for index, date_value in enumerate(date_values)
    )
    input_path.write_text("date,security_id,factor_value\n" + rows + "\n", encoding="utf-8")
    config_path = path / "config.yaml"
    config_path.write_text(CONFIG, encoding="utf-8")
    return input_path, config_path


def run_console(input_path: Path, config_path: Path) -> subprocess.CompletedProcess[str]:
    assert CONSOLE is not None, "factor-preflight must be installed before process tests"
    environment = os.environ.copy()
    environment["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run(
        [CONSOLE, "validate", "--input", str(input_path), "--config", str(config_path)],
        cwd=ROOT,
        env=environment,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )


@pytest.mark.parametrize(
    ("name", "date_values", "expected_exit", "requires_date_finding"),
    [
        ("utc", ["2026-01-01T02:00:00Z", "2026-01-01T03:00:00Z"], 0, False),
        ("plus08", ["2026-01-01T10:00:00+08:00", "2026-01-01T11:00:00+08:00"], 0, False),
        ("mixed-utc-plus08", ["2026-01-01T10:00:00+08:00", "2026-01-01T02:00:00Z"], 0, False),
        (
            "mixed-offsets",
            ["2026-01-01T10:00:00+08:00", "2026-01-01T04:00:00+02:00", "2026-01-01T02:00:00Z"],
            0,
            False,
        ),
        ("naive", ["2026-01-01", "2026-01-01T10:00:00"], 0, False),
        ("empty-date", ["", "2026-01-01"], 1, True),
        ("blank-date", ["   ", "2026-01-01"], 1, True),
        ("invalid-date", ["not-a-date", "2026-01-01"], 1, True),
        (
            "partly-invalid",
            ["2026-01-01T02:00:00Z", "bad-date", "2026-01-01T10:00:00+08:00"],
            1,
            True,
        ),
    ],
)
def test_iso_dates_are_real_cli_process_results(
    name: str, date_values: list[str], expected_exit: int, requires_date_finding: bool
) -> None:
    input_path, config_path = write_case(name, date_values)
    completed = run_console(input_path, config_path)

    payload = json.loads(completed.stdout)
    assert completed.returncode == expected_exit
    assert completed.returncode != 5
    assert completed.stderr == ""
    assert payload.get("errors", []) == []
    rule_ids = {finding["rule_id"] for finding in payload["findings"]}
    assert ("SCHEMA_DATE_PARSE" in rule_ids) is requires_date_finding


def test_mixed_timezone_cli_result_is_deterministic_across_ten_processes() -> None:
    input_path, config_path = write_case(
        "mixed-determinism",
        ["2026-01-01T10:00:00+08:00", "2026-01-01T02:00:00Z"],
    )
    payloads: list[str] = []
    for _ in range(10):
        completed = run_console(input_path, config_path)
        payload = json.loads(completed.stdout)
        assert completed.returncode == 0
        assert completed.returncode != 5
        assert completed.stderr == ""
        payloads.append(json.dumps(payload, sort_keys=True, separators=(",", ":")))

    assert len(set(payloads)) == 1
