"""Regression coverage for deterministic IC calculation and serialization."""

from __future__ import annotations

import csv
import hashlib
import json
import math
import random
import shutil
import subprocess
from pathlib import Path

import pandas as pd

from factor_preflight.cli import _run_full_audit
from factor_preflight.config import load_config
from factor_preflight.label_audit import (
    _canonical_ic_value,
    audit_label_dataframe,
    deterministic_pearson,
)
from factor_preflight.writers import to_json_text

ROOT = Path(__file__).resolve().parents[1]
CONSOLE = shutil.which("factor-preflight")

CONFIG_TEXT = """\
thresholds:
  minimum_daily_observations: 1
  minimum_coverage_rate: 0.0
  minimum_unique_values: 1
  maximum_missing_rate: 1.0
  maximum_outlier_rate: 1.0
  maximum_identical_value_ratio: 1.0
  maximum_universe_change_rate: 1.0
  minimum_ic_observations: 2
  quantile_groups: 3
outlier:
  method: mad
  threshold: 5.0
time_series:
  maximum_stale_observations: 100
  distribution_shift_window: 2
  distribution_shift_threshold: 999.0
runtime:
  strict: false
  max_examples_per_finding: 20
"""


def _rows() -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    for date_index, date in enumerate(["2026-01-01", "2026-01-02"]):
        for horizon_index, horizon in enumerate(["1D", "5D"]):
            for security_index, (factor, forward_return) in enumerate(
                [
                    (1.0, -0.045),
                    (2.0, -0.005),
                    (2.0, 0.015),
                    (3.0, 0.035),
                    (4.0, 0.055),
                    (5.0, 0.075),
                ]
            ):
                rows.append(
                    {
                        "date": date,
                        "security_id": f"S{date_index}{horizon_index}{security_index:02d}",
                        "factor_value": factor,
                        "forward_return": forward_return,
                        "universe_member": "true",
                        "horizon": horizon,
                    }
                )
    return rows


def _permutations(rows: list[dict[str, object]]) -> list[list[dict[str, object]]]:
    return [
        rows,
        list(reversed(rows)),
        sorted(rows, key=lambda row: str(row["security_id"])),
        sorted(rows, key=lambda row: str(row["security_id"]), reverse=True),
        *(random.Random(seed).sample(rows, len(rows)) for seed in range(100)),
    ]


def _write_csv(path: Path, rows: list[dict[str, object]]) -> None:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def _summary_evidence(payload: dict[str, object]) -> dict[str, object]:
    findings = payload["findings"]
    assert isinstance(findings, list)
    finding = next(item for item in findings if item["rule_id"] == "LABEL_IC_SUMMARY")
    return finding["evidence"]


def test_full_audit_is_identical_across_100_random_row_permutations(tmp_path: Path) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text(CONFIG_TEXT, encoding="utf-8")
    config = load_config(config_path)
    payloads: list[str] = []
    ic_evidence: list[dict[str, object]] = []

    for iteration, rows in enumerate(_permutations(_rows())):
        input_path = tmp_path / f"permutation-{iteration}.csv"
        _write_csv(input_path, rows)
        payload = json.loads(to_json_text(_run_full_audit(input_path, config, None)))
        payloads.append(json.dumps(payload, sort_keys=True, separators=(",", ":")))
        ic_evidence.append(_summary_evidence(payload))

    hashes = {hashlib.sha256(payload.encode("utf-8")).hexdigest() for payload in payloads}
    assert len(payloads) == 104
    assert len(hashes) == 1
    assert all(evidence == ic_evidence[0] for evidence in ic_evidence[1:])


def test_real_console_ic_output_is_identical_across_twenty_permutations(tmp_path: Path) -> None:
    assert CONSOLE is not None, "factor-preflight must be installed for real process coverage"
    config_path = tmp_path / "config.yaml"
    config_path.write_text(CONFIG_TEXT, encoding="utf-8")
    hashes: set[str] = set()

    for iteration, rows in enumerate(_permutations(_rows())[:20]):
        input_path = tmp_path / f"cli-permutation-{iteration}.csv"
        _write_csv(input_path, rows)
        completed = subprocess.run(
            [CONSOLE, "audit", "--input", str(input_path), "--config", str(config_path)],
            cwd=ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        payload = json.loads(completed.stdout)
        assert completed.returncode == 0
        assert completed.stderr == ""
        assert not any(error["error_code"] == "INTERNAL_ERROR" for error in payload["errors"])
        hashes.add(
            hashlib.sha256(
                json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
        )

    assert len(hashes) == 1


def test_deterministic_pearson_reference_and_numeric_boundaries() -> None:
    assert deterministic_pearson([1.0, 2.0, 3.0], [2.0, 4.0, 6.0]) == 1.0
    assert deterministic_pearson([1.0, 2.0, 3.0], [6.0, 4.0, 2.0]) == -1.0
    assert deterministic_pearson([1.0, 1.0, 1.0], [1.0, 2.0, 3.0]) is None
    assert deterministic_pearson([1.0, 2.0, 3.0], [1.0, 1.0, 1.0]) is None
    assert deterministic_pearson([1.0], [1.0]) is None
    assert deterministic_pearson([1.0, math.nan], [1.0, 2.0]) is None
    assert deterministic_pearson([1.0, math.inf], [1.0, 2.0]) is None
    ordinary = deterministic_pearson([1.0, 2.0, 4.0], [1.0, 3.0, 2.0])
    assert ordinary is not None
    assert math.isclose(ordinary, math.sqrt(3.0 / 28.0), abs_tol=1.0e-15)

    near_zero_variance = deterministic_pearson(
        [1.0, 1.0 + 1.0e-15, 1.0 + 2.0e-15],
        [-1.0, 0.0, 1.0],
    )
    assert near_zero_variance is None or math.isfinite(near_zero_variance)

    extreme = deterministic_pearson(
        [-1.0e300, 1.0e-300, 1.0e300],
        [-3.0e200, 0.0, 3.0e200],
    )
    assert extreme is not None
    assert math.isfinite(extreme)
    assert -1.0 <= extreme <= 1.0
    assert _canonical_ic_value(-0.0) == 0.0


def test_pearson_and_spearman_have_exact_reference_values(tmp_path: Path) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text(CONFIG_TEXT, encoding="utf-8")
    config = load_config(config_path)
    base = {
        "date": ["2026-01-01"] * 3,
        "security_id": ["A", "B", "C"],
        "factor_value": [1.0, 2.0, 3.0],
    }
    for forward_returns, expected in [([1.0, 2.0, 3.0], 1.0), ([3.0, 2.0, 1.0], -1.0)]:
        frame = pd.DataFrame({**base, "forward_return": forward_returns})
        summary = next(
            finding
            for finding in audit_label_dataframe(frame, config)
            if finding.rule_id == "LABEL_IC_SUMMARY"
        )
        daily = summary.evidence["daily"]
        assert daily == [
            {
                "date": "2026-01-01",
                "valid_pair_count": 3,
                "factor_unique_count": 3,
                "return_unique_count": 3,
                "pearson_ic": expected,
                "spearman_rank_ic": expected,
                "not_computable_reasons": [],
            }
        ]


def test_spearman_ties_and_non_contiguous_index_are_order_invariant(tmp_path: Path) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text(CONFIG_TEXT, encoding="utf-8")
    config = load_config(config_path)
    observed: list[dict[str, object]] = []

    for seed in range(20):
        frame = pd.DataFrame(random.Random(seed).sample(_rows(), len(_rows())))
        frame.index = pd.Index(range(1000 + seed, 1000 + seed + len(frame) * 3, 3))
        summary = next(
            finding
            for finding in audit_label_dataframe(frame, config)
            if finding.rule_id == "LABEL_IC_SUMMARY"
        )
        observed.append(summary.evidence)

    assert all(evidence == observed[0] for evidence in observed[1:])
    rank_summary = observed[0]["spearman_rank"]
    assert rank_summary["ic_mean"] is not None
    assert rank_summary["effective_date_count"] == 2
