from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from factor_preflight.config import load_config
from factor_preflight.errors import FactorPreflightError
from factor_preflight.io import infer_input_format, read_input_file
from factor_preflight.models import AuditConfig
from factor_preflight.writers import (
    to_json_text,
    write_json_file,
    write_jsonl_file,
    write_markdown_report,
)

ROOT = Path(__file__).resolve().parents[1]
TEST_WORK = ROOT / "work" / "stage2-test-files" / "config-io"


def case_dir(name: str) -> Path:
    path = TEST_WORK / name
    if path.exists():
        shutil.rmtree(path)
    path.mkdir(parents=True)
    return path


def test_load_default_config() -> None:
    config = load_config()

    assert isinstance(config, AuditConfig)
    assert config.columns.factor == "factor_value"


def test_load_valid_yaml_config() -> None:
    path = case_dir("valid-yaml") / "config.yaml"
    path.write_text("thresholds:\n  minimum_daily_observations: 12\n", encoding="utf-8")

    config = load_config(path)

    assert config.thresholds.minimum_daily_observations == 12


def test_load_invalid_yaml_config() -> None:
    path = case_dir("invalid-yaml") / "config.yaml"
    path.write_text("thresholds:\n  minimum_coverage_rate: 1.2\n", encoding="utf-8")

    with pytest.raises(FactorPreflightError) as exc_info:
        load_config(path)

    assert exc_info.value.structured_error.error_code == "CONFIG_VALIDATION_ERROR"
    assert exc_info.value.structured_error.exit_code == 2


def test_config_json_schema_generation() -> None:
    schema = AuditConfig.model_json_schema()

    assert schema["type"] == "object"
    assert "columns" in schema["properties"]


def test_read_csv() -> None:
    path = case_dir("read-csv") / "factor.csv"
    path.write_text("date,security_id,factor_value\n2026-01-01,AAA,1.2\n", encoding="utf-8")

    frame = read_input_file(path)

    assert list(frame.columns) == ["date", "security_id", "factor_value"]
    assert len(frame) == 1


def test_read_jsonl() -> None:
    path = case_dir("read-jsonl") / "factor.jsonl"
    path.write_text(
        '{"date":"2026-01-01","security_id":"AAA","factor_value":1.2}\n'
        '{"date":"2026-01-02","security_id":"BBB","factor_value":2.3}\n',
        encoding="utf-8",
    )

    frame = read_input_file(path)

    assert len(frame) == 2
    assert set(frame.columns) == {"date", "security_id", "factor_value"}


def test_file_not_found_error() -> None:
    path = case_dir("not-found") / "missing.csv"
    with pytest.raises(FactorPreflightError) as exc_info:
        read_input_file(path)

    assert exc_info.value.structured_error.error_code == "INPUT_NOT_FOUND"
    assert exc_info.value.structured_error.exit_code == 3


def test_empty_file_error() -> None:
    path = case_dir("empty-file") / "empty.csv"
    path.write_text("", encoding="utf-8")

    with pytest.raises(FactorPreflightError) as exc_info:
        read_input_file(path)

    assert exc_info.value.structured_error.error_code == "INPUT_EMPTY"


def test_unsupported_format_error() -> None:
    path = case_dir("unsupported-format") / "factor.parquet"
    path.write_text("not used", encoding="utf-8")

    with pytest.raises(FactorPreflightError) as exc_info:
        infer_input_format(path)

    assert exc_info.value.structured_error.error_code == "INPUT_UNSUPPORTED_FORMAT"


def test_json_writer_rejects_nan_and_infinity_text() -> None:
    text = to_json_text({"bad": float("nan"), "also_bad": float("inf"), "ok": 1.0})

    parsed = json.loads(text)
    assert parsed == {"also_bad": None, "bad": None, "ok": 1.0}
    assert "NaN" not in text
    assert "Infinity" not in text


def test_file_writers() -> None:
    base = case_dir("file-writers")
    json_path = base / "out" / "result.json"
    jsonl_path = base / "out" / "findings.jsonl"
    md_path = base / "out" / "report.md"

    write_json_file(json_path, {"b": 2, "a": 1})
    write_jsonl_file(jsonl_path, [{"rule_id": "A"}, {"rule_id": "B"}])
    write_markdown_report(md_path, "Title", {"Section": "Body"})

    assert json.loads(json_path.read_text(encoding="utf-8")) == {"a": 1, "b": 2}
    assert len(jsonl_path.read_text(encoding="utf-8").splitlines()) == 2
    assert "# Title" in md_path.read_text(encoding="utf-8")
