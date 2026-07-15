from __future__ import annotations

import json
import shutil
from pathlib import Path

from typer.testing import CliRunner

from factor_preflight.cli import app
from factor_preflight.config import load_config
from factor_preflight.io import read_input_file
from factor_preflight.key_audit import audit_key_dataframe

ROOT = Path(__file__).resolve().parents[1]
TEST_WORK = ROOT / "work" / "stage4-golden-cases"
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
    path = case_dir(case_id) / "config.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def key_rule_ids_for(path: Path) -> list[str]:
    frame = read_input_file(path)
    findings = audit_key_dataframe(frame, load_config())
    return [finding.rule_id for finding in findings]


def cli_payload(path: Path, config_path: Path | None = None) -> tuple[int, dict]:
    args = ["validate", "--input", str(path)]
    if config_path is not None:
        args.extend(["--config", str(config_path)])
    result = runner.invoke(app, args)
    return result.exit_code, json.loads(result.stdout)


def test_key_golden_unique_primary_key_passes() -> None:
    path = write_csv(
        "key_001_unique",
        "date,security_id,factor_value\n2026-01-01,AAA,1.0\n2026-01-01,BBB,2.0\n",
    )

    assert key_rule_ids_for(path) == []


def test_key_golden_full_duplicate_rows() -> None:
    path = write_csv(
        "key_002_full_duplicate",
        "date,security_id,factor_value\n2026-01-01,AAA,1.0\n2026-01-01,AAA,1.0\n",
    )

    assert "KEY_FULL_DUPLICATE_ROWS" in key_rule_ids_for(path)


def test_key_golden_same_key_same_factor_different_metadata() -> None:
    path = write_csv(
        "key_003_same_value",
        "date,security_id,factor_value,industry\n"
        "2026-01-01,AAA,1.0,Bank\n"
        "2026-01-01,AAA,1.0,Tech\n",
    )

    assert "KEY_DUPLICATE_SAME_VALUE" in key_rule_ids_for(path)


def test_key_golden_conflicting_duplicate_key() -> None:
    path = write_csv(
        "key_004_conflict",
        "date,security_id,factor_value\n2026-01-01,AAA,1.0\n2026-01-01,AAA,2.0\n",
    )

    assert "KEY_DUPLICATE_CONFLICT" in key_rule_ids_for(path)


def test_key_golden_multi_conflict_records() -> None:
    path = write_csv(
        "key_005_multi_conflict",
        "date,security_id,factor_value\n"
        "2026-01-01,AAA,1.0\n"
        "2026-01-01,AAA,2.0\n"
        "2026-01-01,AAA,3.0\n",
    )

    frame = read_input_file(path)
    finding = next(
        item
        for item in audit_key_dataframe(frame, load_config())
        if item.rule_id == "KEY_DUPLICATE_CONFLICT"
    )

    assert finding.evidence["examples"][0]["record_count"] == 3


def test_key_golden_security_whitespace() -> None:
    path = write_csv(
        "key_006_whitespace",
        "date,security_id,factor_value\n2026-01-01, AAA ,1.0\n",
    )

    assert "KEY_SECURITY_WHITESPACE" in key_rule_ids_for(path)


def test_key_golden_security_format_inconsistent_case() -> None:
    path = write_csv(
        "key_007_case_inconsistent",
        "date,security_id,factor_value\n2026-01-01,abc,1.0\n2026-01-02,ABC,2.0\n",
    )

    assert "KEY_SECURITY_FORMAT_INCONSISTENT" in key_rule_ids_for(path)


def test_key_golden_security_format_inconsistent_punctuation() -> None:
    path = write_csv(
        "key_008_format_inconsistent",
        "date,security_id,factor_value\n2026-01-01,000001.SZ,1.0\n2026-01-02,000001SZ,2.0\n",
    )

    assert "KEY_SECURITY_FORMAT_INCONSISTENT" in key_rule_ids_for(path)


def test_key_golden_empty_security() -> None:
    path = write_csv(
        "key_009_empty_security",
        "date,security_id,factor_value\n2026-01-01, ,1.0\n",
    )

    assert "KEY_SECURITY_EMPTY" in key_rule_ids_for(path)


def test_key_golden_order_stable_for_conflict() -> None:
    first = write_csv(
        "key_010_order_a",
        "date,security_id,factor_value\n2026-01-01,BBB,2.0\n2026-01-01,BBB,1.0\n",
    )
    second = write_csv(
        "key_010_order_b",
        "date,security_id,factor_value\n2026-01-01,BBB,1.0\n2026-01-01,BBB,2.0\n",
    )

    assert key_rule_ids_for(first) == key_rule_ids_for(second)


def test_key_golden_non_strict_conflict_exit_zero() -> None:
    path = write_csv(
        "key_011_non_strict",
        "date,security_id,factor_value\n2026-01-01,AAA,1.0\n2026-01-01,AAA,2.0\n",
    )

    exit_code, payload = cli_payload(path)

    assert exit_code == 0
    assert "KEY_DUPLICATE_CONFLICT" in {finding["rule_id"] for finding in payload["findings"]}


def test_key_golden_strict_conflict_exit_one() -> None:
    base = case_dir("key_012_strict")
    data_path = base / "input.csv"
    config_path = base / "config.yaml"
    data_path.write_text(
        "date,security_id,factor_value\n2026-01-01,AAA,1.0\n2026-01-01,AAA,2.0\n",
        encoding="utf-8",
    )
    config_path.write_text("runtime:\n  strict: true\n", encoding="utf-8")

    exit_code, payload = cli_payload(data_path, config_path)

    assert exit_code == 1
    assert "KEY_DUPLICATE_CONFLICT" in {finding["rule_id"] for finding in payload["findings"]}
