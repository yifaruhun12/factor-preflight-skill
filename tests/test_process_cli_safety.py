from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
TEST_WORK = ROOT / "work" / "process-cli-safety"
CONSOLE = shutil.which("factor-preflight")


def case_dir(name: str) -> Path:
    path = TEST_WORK / name
    if path.exists():
        shutil.rmtree(path)
    path.mkdir(parents=True)
    return path


def run_console(*args: str, cwd: Path = ROOT) -> subprocess.CompletedProcess[str]:
    """Run the installed console script as a real child process."""
    assert CONSOLE is not None, "factor-preflight must be installed before process tests"
    return _run_process([CONSOLE, *args], cwd)


def run_module(*args: str, cwd: Path = ROOT) -> subprocess.CompletedProcess[str]:
    """Run the package module entry point as a real child process."""
    return _run_process([sys.executable, "-m", "factor_preflight", *args], cwd)


def _run_process(command: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    environment = os.environ.copy()
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    environment["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run(
        command,
        cwd=cwd,
        env=environment,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )


def assert_json_process(
    completed: subprocess.CompletedProcess[str], expected_exit: int
) -> dict[str, Any]:
    """Assert the machine-facing stdout, stderr, and real process exit contract."""
    payload = json.loads(completed.stdout)
    assert completed.returncode == expected_exit
    assert completed.stderr == ""
    return payload


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def copy_clean_case(name: str) -> tuple[Path, Path, Path]:
    base = case_dir(name)
    input_path = base / "input.csv"
    config_path = base / "config.yaml"
    shutil.copy2(ROOT / "examples" / "factor_data_clean.csv", input_path)
    shutil.copy2(ROOT / "examples" / "audit_config.yaml", config_path)
    return base, input_path, config_path


def test_console_clean_data_real_exit_zero() -> None:
    completed = run_console(
        "validate",
        "--input",
        "examples/factor_data_clean.csv",
        "--config",
        "examples/audit_config.yaml",
    )
    payload = assert_json_process(completed, 0)

    assert payload["summary"]["status"] == "passed"


def test_console_strict_issue_data_real_exit_one() -> None:
    completed = run_console(
        "validate",
        "--input",
        "examples/factor_data_with_issues.csv",
        "--config",
        "examples/strict_audit_config.yaml",
    )
    payload = assert_json_process(completed, 1)

    assert payload["summary"]["status"] == "failed"


def test_console_missing_input_real_exit_three() -> None:
    completed = run_console(
        "validate", "--input", str(TEST_WORK / "missing" / "does-not-exist.csv")
    )
    payload = assert_json_process(completed, 3)

    assert payload["errors"][0]["error_code"] == "INPUT_NOT_FOUND"
    assert payload["findings"][0]["rule_id"] == "SCHEMA_INPUT_NOT_FOUND"


@pytest.mark.parametrize(
    ("filename", "content"),
    [
        ("duplicate.csv", "date,security_id,factor_value,factor_value\n2026-01-01,A,1,2\n"),
        (
            "duplicate.jsonl",
            '{"date":"2026-01-01","date":"2026-01-02","security_id":"A","factor_value":1}\n',
        ),
    ],
)
def test_duplicate_columns_are_real_input_errors(filename: str, content: str) -> None:
    base = case_dir(f"duplicate-columns-{Path(filename).suffix[1:]}")
    input_path = base / filename
    input_path.write_text(content, encoding="utf-8")

    completed = run_console("validate", "--input", str(input_path))
    payload = assert_json_process(completed, 3)

    assert payload["errors"][0]["error_code"] == "INPUT_DUPLICATE_COLUMNS"
    assert payload["findings"][0]["rule_id"] == "SCHEMA_DUPLICATE_COLUMNS"
    assert payload["errors"][0]["error_code"] != "INPUT_EMPTY"


def test_console_output_write_failure_real_exit_four() -> None:
    output_directory = case_dir("output-write-failure")
    completed = run_console(
        "audit",
        "--input",
        "examples/factor_data_clean.csv",
        "--config",
        "examples/audit_config.yaml",
        "--output",
        str(output_directory),
    )
    payload = assert_json_process(completed, 4)

    assert payload["errors"][0]["error_code"] == "OUTPUT_WRITE_ERROR"


@pytest.mark.parametrize(
    ("name", "args", "expected_exit"),
    [
        (
            "clean",
            [
                "validate",
                "--input",
                "examples/factor_data_clean.csv",
                "--config",
                "examples/audit_config.yaml",
            ],
            0,
        ),
        (
            "strict",
            [
                "validate",
                "--input",
                "examples/factor_data_with_issues.csv",
                "--config",
                "examples/strict_audit_config.yaml",
            ],
            1,
        ),
        ("missing", ["validate", "--input", "work/process-cli-safety/absent.csv"], 3),
    ],
)
def test_module_and_console_entry_points_are_consistent(
    name: str, args: list[str], expected_exit: int
) -> None:
    del name
    console = run_console(*args)
    module = run_module(*args)
    console_payload = assert_json_process(console, expected_exit)
    module_payload = assert_json_process(module, expected_exit)

    assert module_payload == console_payload


@pytest.mark.parametrize("output_flag", ["--output", "--details-output", "--report"])
def test_each_output_role_rejects_input_collision_and_preserves_hash(output_flag: str) -> None:
    _, input_path, config_path = copy_clean_case(f"input-collision-{output_flag[2:]}")
    before = sha256(input_path)

    completed = run_console(
        "audit",
        "--input",
        str(input_path),
        "--config",
        str(config_path),
        output_flag,
        str(input_path),
    )
    payload = assert_json_process(completed, 2)

    assert payload["errors"][0]["error_code"] == "OUTPUT_PATH_CONFLICT"
    assert sha256(input_path) == before


@pytest.mark.parametrize("output_flag", ["--output", "--details-output", "--report"])
def test_each_output_role_rejects_config_collision_and_preserves_hash(output_flag: str) -> None:
    _, input_path, config_path = copy_clean_case(f"config-collision-{output_flag[2:]}")
    before = sha256(config_path)

    completed = run_console(
        "audit",
        "--input",
        str(input_path),
        "--config",
        str(config_path),
        output_flag,
        str(config_path),
    )
    payload = assert_json_process(completed, 2)

    assert payload["errors"][0]["error_code"] == "OUTPUT_PATH_CONFLICT"
    assert sha256(config_path) == before


def test_relative_alias_of_input_is_rejected() -> None:
    base, input_path, _ = copy_clean_case("relative-input-alias")
    (base / "nested").mkdir()
    before = sha256(input_path)

    completed = run_console(
        "audit",
        "--input",
        "input.csv",
        "--config",
        "config.yaml",
        "--output",
        "nested/../input.csv",
        cwd=base,
    )
    payload = assert_json_process(completed, 2)

    assert payload["errors"][0]["error_code"] == "OUTPUT_PATH_CONFLICT"
    assert sha256(input_path) == before


def test_multiple_output_roles_cannot_share_one_path() -> None:
    base, input_path, config_path = copy_clean_case("output-output-collision")
    shared_path = base / "shared-artifact.out"

    completed = run_console(
        "audit",
        "--input",
        str(input_path),
        "--config",
        str(config_path),
        "--output",
        str(shared_path),
        "--details-output",
        str(shared_path),
    )
    payload = assert_json_process(completed, 2)

    assert payload["errors"][0]["error_code"] == "OUTPUT_PATH_CONFLICT"
    assert not shared_path.exists()


def test_conflict_is_rejected_before_any_other_output_is_written() -> None:
    base, input_path, config_path = copy_clean_case("preflight-before-write")
    safe_details = base / "must-not-exist.jsonl"
    before = sha256(input_path)

    completed = run_console(
        "audit",
        "--input",
        str(input_path),
        "--config",
        str(config_path),
        "--output",
        str(input_path),
        "--details-output",
        str(safe_details),
    )
    assert_json_process(completed, 2)

    assert sha256(input_path) == before
    assert not safe_details.exists()


def test_module_and_console_reject_path_conflict_identically() -> None:
    _, input_path, config_path = copy_clean_case("module-console-conflict")
    args = [
        "audit",
        "--input",
        str(input_path),
        "--config",
        str(config_path),
        "--output",
        str(input_path),
    ]

    console = run_console(*args)
    module = run_module(*args)
    console_payload = assert_json_process(console, 2)
    module_payload = assert_json_process(module, 2)

    assert module_payload == console_payload


def test_module_and_console_output_write_failures_are_consistent() -> None:
    output_directory = case_dir("module-console-output-write-failure")
    args = [
        "audit",
        "--input",
        str(ROOT / "examples" / "factor_data_clean.csv"),
        "--config",
        str(ROOT / "examples" / "audit_config.yaml"),
        "--output",
        str(output_directory),
    ]

    console = run_console(*args)
    module = run_module(*args)
    console_payload = assert_json_process(console, 4)
    module_payload = assert_json_process(module, 4)

    assert module_payload == console_payload


def test_existing_symlink_to_input_is_rejected_when_supported() -> None:
    base, input_path, config_path = copy_clean_case("symlink-input-alias")
    link_path = base / "input-link.csv"
    try:
        link_path.symlink_to(input_path)
    except OSError as exc:
        pytest.skip(f"symbolic links are unavailable: {exc}")
    before = sha256(input_path)

    completed = run_console(
        "audit",
        "--input",
        str(input_path),
        "--config",
        str(config_path),
        "--output",
        str(link_path),
    )
    assert_json_process(completed, 2)

    assert sha256(input_path) == before


@pytest.mark.skipif(os.name != "nt", reason="Windows path case behavior")
def test_windows_case_variant_of_input_is_rejected() -> None:
    _, input_path, config_path = copy_clean_case("windows-case-input-alias")
    before = sha256(input_path)

    completed = run_console(
        "audit",
        "--input",
        str(input_path),
        "--config",
        str(config_path),
        "--output",
        str(input_path).upper(),
    )
    assert_json_process(completed, 2)

    assert sha256(input_path) == before
