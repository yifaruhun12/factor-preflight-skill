"""Run Stage 10 golden-case, determinism, and performance evaluation."""

from __future__ import annotations

import hashlib
import json
import platform
import shutil
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from typer.testing import CliRunner

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.golden_cases import GOLDEN_CASES  # noqa: E402
from evaluation.metrics import (  # noqa: E402
    counter_exact,
    evidence_contract_exact,
    precision_recall_f1,
    score_finding_sets,
)
from evaluation.performance import run_performance_benchmark  # noqa: E402
from factor_preflight.cli import app  # noqa: E402

WORK = ROOT / "work" / "stage10-evaluation-run"
REPORT = ROOT / "reports" / "evaluation_report.md"
runner = CliRunner()


def reset_dir(path: Path) -> Path:
    if path.exists():
        shutil.rmtree(path)
    path.mkdir(parents=True)
    return path


def write_case(case: dict[str, Any], base: Path) -> tuple[Path, Path]:
    case_path = base / case["case_id"]
    case_path.mkdir(parents=True)
    input_path = case_path / (
        "missing.csv" if case["missing_input"] else f"input{case['file_suffix']}"
    )
    config_path = case_path / "config.yaml"
    if not case["missing_input"]:
        input_path.write_text(case["input_data"], encoding="utf-8")
    config_path.write_text(case["config_overrides"], encoding="utf-8")
    return input_path, config_path


def run_case(case: dict[str, Any], base: Path) -> tuple[int, dict[str, Any]]:
    input_path, config_path = write_case(case, base)
    args = [case["command"], "--input", str(input_path), "--config", str(config_path)]
    result = runner.invoke(app, args)
    return result.exit_code, json.loads(result.stdout)


def golden_metrics() -> dict[str, Any]:
    base = reset_dir(WORK / "golden")
    rows: list[dict[str, Any]] = []
    for case in GOLDEN_CASES:
        exit_code, payload = run_case(case, base)
        expected_findings = case["expected_findings"]
        actual_findings = payload.get("findings", [])
        finding_score = score_finding_sets(expected_findings, actual_findings)
        actual_error_codes = [item["error_code"] for item in payload.get("errors", [])]
        expected_error_codes = case["expected_error_codes"]
        error_codes_exact = Counter(actual_error_codes) == Counter(expected_error_codes)
        schema_compliant = {"summary", "metrics", "findings", "errors", "artifacts"} <= set(payload)
        evidence_exact = evidence_contract_exact(expected_findings, actual_findings)
        exit_exact = exit_code == case["expected_exit_code"]
        rows.append(
            {
                "case_id": case["case_id"],
                "category": case["category"],
                "true_positive": finding_score["true_positive"],
                "false_positive": finding_score["false_positive"],
                "false_negative": finding_score["false_negative"],
                "false_positive_findings": finding_score["false_positive_findings"],
                "false_negative_findings": finding_score["false_negative_findings"],
                "finding_set_exact": finding_score["exact"],
                "rule_id_set_exact": counter_exact(
                    expected_findings, actual_findings, ("rule_id",)
                ),
                "severity_set_exact": counter_exact(
                    expected_findings, actual_findings, ("rule_id", "severity")
                ),
                "status_set_exact": counter_exact(
                    expected_findings, actual_findings, ("rule_id", "status")
                ),
                "evidence_exact": evidence_exact,
                "error_codes_exact": error_codes_exact,
                "exit_exact": exit_exact,
                "schema_compliant": schema_compliant,
                "unhandled_crash": exit_code == 5 and case["expected_exit_code"] != 5,
                "case_exact": (
                    finding_score["exact"]
                    and evidence_exact
                    and error_codes_exact
                    and exit_exact
                    and schema_compliant
                ),
            }
        )

    total = len(rows)
    true_positive = sum(row["true_positive"] for row in rows)
    false_positive = sum(row["false_positive"] for row in rows)
    false_negative = sum(row["false_negative"] for row in rows)
    classification = precision_recall_f1(true_positive, false_positive, false_negative)
    expected_error_rows = [
        row for row, case in zip(rows, GOLDEN_CASES, strict=True) if case["expected_error_codes"]
    ]
    case_exact_count = sum(row["case_exact"] for row in rows)
    return {
        "total": total,
        "expected_finding_count": true_positive + false_negative,
        "actual_finding_count": true_positive + false_positive,
        "true_positive": true_positive,
        "false_positive": false_positive,
        "false_negative": false_negative,
        "case_exact_count": case_exact_count,
        "overall_accuracy": case_exact_count / total,
        **classification,
        "finding_set_exact_match": sum(row["finding_set_exact"] for row in rows) / total,
        "rule_id_exact_match": sum(row["rule_id_set_exact"] for row in rows) / total,
        "severity_exact_match": sum(row["severity_set_exact"] for row in rows) / total,
        "status_exact_match": sum(row["status_set_exact"] for row in rows) / total,
        "evidence_contract_match": sum(row["evidence_exact"] for row in rows) / total,
        "error_code_exact_match": sum(row["error_codes_exact"] for row in rows) / total,
        "exit_code_exact_match": sum(row["exit_exact"] for row in rows) / total,
        "structured_error_capture_rate": (
            sum(row["error_codes_exact"] for row in expected_error_rows) / len(expected_error_rows)
            if expected_error_rows
            else 1.0
        ),
        "unhandled_crash_rate": sum(row["unhandled_crash"] for row in rows) / total,
        "schema_compliance_rate": sum(row["schema_compliant"] for row in rows) / total,
        "rows": rows,
    }


def normalize_payload(payload: dict[str, Any]) -> str:
    cleaned = json.loads(json.dumps(payload, sort_keys=True))
    cleaned.pop("artifacts", None)
    return json.dumps(cleaned, sort_keys=True, separators=(",", ":"))


def determinism_metrics() -> dict[str, Any]:
    hashes: list[str] = []
    for _ in range(10):
        result = runner.invoke(
            app,
            [
                "validate",
                "--input",
                str(ROOT / "examples" / "factor_data_with_issues.csv"),
                "--config",
                str(ROOT / "examples" / "audit_config.yaml"),
            ],
        )
        payload = json.loads(result.stdout)
        hashes.append(hashlib.sha256(normalize_payload(payload).encode("utf-8")).hexdigest())
    return {
        "runs": len(hashes),
        "unique_hash_count": len(set(hashes)),
        "hash_consistency_rate": 1.0 if len(set(hashes)) == 1 else 0.0,
        "sha256": hashes[0],
    }


def generate_perf_csv(path: Path, rows: int) -> None:
    securities = min(1000, max(10, rows // 20))
    days = max(1, rows // securities)
    written = 0
    with path.open("w", encoding="utf-8") as handle:
        handle.write("date,security_id,factor_value,forward_return,universe_member,horizon\n")
        for day in range(days):
            date = f"2026-01-{day % 28 + 1:02d}"
            for security_index in range(securities):
                if written >= rows:
                    break
                factor = security_index * 0.01 + day * 0.001
                forward_return = security_index * 0.0001 + day * 0.00001
                handle.write(
                    f"{date},S{security_index:05d},{factor:.8f},{forward_return:.8f},true,1D\n"
                )
                written += 1
            if written >= rows:
                break


def percentile(values: list[float], q: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, int(round((len(ordered) - 1) * q)))
    return ordered[index]


def performance_metrics() -> list[dict[str, Any]]:
    _, summaries = run_performance_benchmark(ROOT, reset_dir(WORK / "performance"))
    return summaries


def write_report(
    golden: dict[str, Any],
    determinism: dict[str, Any],
    performance: list[dict[str, Any]],
) -> None:
    mismatches = [row for row in golden["rows"] if not row["case_exact"]]
    lines = [
        "# FactorPreflight Stage 10 Evaluation Report",
        "",
        "## Environment",
        "",
        f"- Python: `{platform.python_version()}`",
        f"- Platform: `{platform.platform()}`",
        f"- Processor: `{platform.processor() or 'unknown'}`",
        f"- Golden cases: `{golden['total']}`",
        "",
        "## Golden-Case Metrics",
        "",
        "Classification unit: one finding instance keyed by "
        "`(case_id, rule_id, status, severity)`. Metrics compare complete finding multisets; "
        "unexpected findings are FP and missing expected findings are FN.",
        "",
        "Formulas: `Precision = TP / (TP + FP)`, `Recall = TP / (TP + FN)`, "
        "and `F1 = 2 * Precision * Recall / (Precision + Recall)`.",
        "",
        f"- Expected finding instances: `{golden['expected_finding_count']}`",
        f"- Actual finding instances: `{golden['actual_finding_count']}`",
        f"- TP: `{golden['true_positive']}`",
        f"- FP: `{golden['false_positive']}`",
        f"- FN: `{golden['false_negative']}`",
        f"- Exact case contracts: `{golden['case_exact_count']}/{golden['total']}`",
        f"- Overall case-contract accuracy: `{golden['overall_accuracy']:.4f}`",
        f"- Precision: `{golden['precision']:.4f}`",
        f"- Recall: `{golden['recall']:.4f}`",
        f"- F1: `{golden['f1']:.4f}`",
        f"- complete findings Exact Match: `{golden['finding_set_exact_match']:.4f}`",
        f"- rule_id Exact Match: `{golden['rule_id_exact_match']:.4f}`",
        f"- severity Exact Match: `{golden['severity_exact_match']:.4f}`",
        f"- status Exact Match: `{golden['status_exact_match']:.4f}`",
        f"- evidence contract Match: `{golden['evidence_contract_match']:.4f}`",
        f"- error code Exact Match: `{golden['error_code_exact_match']:.4f}`",
        f"- exit code Exact Match: `{golden['exit_code_exact_match']:.4f}`",
        f"- structured error capture rate: `{golden['structured_error_capture_rate']:.4f}`",
        f"- unhandled crash rate: `{golden['unhandled_crash_rate']:.4f}`",
        f"- Schema compliance rate: `{golden['schema_compliance_rate']:.4f}`",
        "",
        "## Golden-Case Mismatches",
        "",
    ]
    if mismatches:
        lines.extend(
            [
                "| Case | FP | FN | Exit exact | Error codes exact | Evidence exact |",
                "| --- | ---: | ---: | --- | --- | --- |",
            ]
        )
        for row in mismatches:
            lines.append(
                f"| `{row['case_id']}` | {row['false_positive']} | "
                f"{row['false_negative']} | {row['exit_exact']} | "
                f"{row['error_codes_exact']} | {row['evidence_exact']} |"
            )
    else:
        lines.append("No mismatches were observed in this run under the complete-set oracle.")
    lines.extend(
        [
            "",
            "## Determinism",
            "",
            f"- Runs: `{determinism['runs']}`",
            f"- Unique normalized hashes: `{determinism['unique_hash_count']}`",
            f"- Determinism hash consistency rate: `{determinism['hash_consistency_rate']:.4f}`",
            f"- SHA-256: `{determinism['sha256']}`",
            "",
            "## Performance",
            "",
            "Performance uses in-process CLI core execution including CSV read and all "
            "audit modules. Memory is Python `tracemalloc` peak, not whole-process RSS. "
            "Every aggregate is recomputed from `work/stage10-evaluation-run/performance/"
            "performance_records.jsonl`; earlier reports without that artifact are legacy "
            "context, not formal performance evidence.",
            "",
            "| Rows | Repeats | Avg seconds | P50 seconds | P95 seconds | Rows/sec | "
            "Peak memory MB |",
            "| ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for item in performance:
        lines.append(
            f"| {item['rows']} | {item['repeats']} | {item['average_seconds']:.4f} | "
            f"{item['p50_seconds']:.4f} | {item['p95_seconds']:.4f} | "
            f"{item['rows_per_second']:.2f} | {item['peak_memory_mb']:.2f} |"
        )
    lines.extend(
        [
            "",
            "The 1,000,000-row run was skipped in this environment to keep Stage 10 bounded; "
            "the required 1,000, 10,000, and 100,000 row scales were each repeated five times.",
            "",
            "## Notes",
            "",
            "- No performance values are estimated; all values above come from this run.",
            "- Golden expectations are static complete finding contracts and are not generated "
            "from runtime output.",
            "- The former single-target 100% result is not reused; all metrics in this report "
            "are recomputed from complete-set TP, FP, and FN counts.",
            "- True negatives are not defined for the open finding-label universe and are not "
            "used in Precision, Recall, or F1.",
            "- The evaluation does not add business rules beyond Stages 3-8.",
        ]
    )
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    WORK.mkdir(parents=True, exist_ok=True)
    golden = golden_metrics()
    determinism = determinism_metrics()
    performance = performance_metrics()
    write_report(golden, determinism, performance)
    print(json.dumps({"report": str(REPORT), "golden_cases": golden["total"]}, sort_keys=True))


if __name__ == "__main__":
    main()
