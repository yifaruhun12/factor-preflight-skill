from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path

from factor_preflight.rules import get_rule_definitions

ROOT = Path(__file__).resolve().parents[1]
CLI = shutil.which("factor-preflight")
TEST_WORK = ROOT / "work" / "stage11-delivery-tests"


def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    """Run the installed console entry point from the repository root."""
    assert CLI is not None, "factor-preflight must be installed before delivery tests"
    return subprocess.run(
        [CLI, *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )


def test_stage11_machine_commands_emit_json_without_stderr() -> None:
    commands = [
        ("version",),
        ("schema", "--model", "result"),
        ("rules",),
        (
            "validate",
            "--input",
            "examples/factor_data_clean.csv",
            "--config",
            "examples/audit_config.yaml",
        ),
    ]

    for command in commands:
        completed = run_cli(*command)
        json.loads(completed.stdout)
        assert completed.returncode == 0
        assert completed.stderr == ""


def test_stage11_cli_usage_error_is_structured_json() -> None:
    completed = run_cli("validate")
    payload = json.loads(completed.stdout)

    assert completed.returncode == 2
    assert completed.stderr == ""
    assert payload["errors"][0]["error_code"] == "CLI_USAGE_ERROR"
    assert payload["errors"][0]["exit_code"] == 2


def test_stage11_demo_audit_preserves_inputs_and_writes_valid_artifacts() -> None:
    if TEST_WORK.exists():
        shutil.rmtree(TEST_WORK)
    TEST_WORK.mkdir(parents=True)
    input_path = ROOT / "examples" / "factor_data_with_issues.csv"
    before_hash = hashlib.sha256(input_path.read_bytes()).hexdigest()
    result_path = TEST_WORK / "result.json"
    details_path = TEST_WORK / "findings.jsonl"
    report_path = TEST_WORK / "report.md"

    completed = run_cli(
        "audit",
        "--input",
        str(input_path),
        "--config",
        "examples/audit_config.yaml",
        "--output",
        str(result_path),
        "--details-output",
        str(details_path),
        "--report",
        str(report_path),
    )

    stdout_payload = json.loads(completed.stdout)
    result_payload = json.loads(result_path.read_text(encoding="utf-8"))
    detail_payloads = [
        json.loads(line) for line in details_path.read_text(encoding="utf-8").splitlines()
    ]
    after_hash = hashlib.sha256(input_path.read_bytes()).hexdigest()

    assert completed.returncode == 0
    assert completed.stderr == ""
    assert result_payload == stdout_payload
    assert len(detail_payloads) == stdout_payload["summary"]["total_findings"]
    assert report_path.read_text(encoding="utf-8").startswith("# FactorPreflight Audit")
    assert after_hash == before_hash


def test_stage11_documented_rule_catalogs_match_code() -> None:
    expected = {definition.rule_id for definition in get_rule_definitions()}
    pattern = re.compile(r"`((?:SCHEMA|KEY|COVERAGE|CROSS_SECTION|TIME_SERIES|LABEL)_[A-Z0-9_]+)`")
    documents = [
        ROOT / "RULES.md",
        ROOT / ".agents" / "skills" / "factor-preflight" / "references" / "rule-catalog.md",
    ]

    for document in documents:
        documented = set(pattern.findall(document.read_text(encoding="utf-8")))
        assert documented == expected


def test_stage11_readme_commands_and_scope_are_current() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")

    for command in ["audit", "validate", "schema", "rules", "version"]:
        assert f"factor-preflight {command}" in readme
    assert "not a backtesting engine" in readme
    assert "Stage 10" not in readme
