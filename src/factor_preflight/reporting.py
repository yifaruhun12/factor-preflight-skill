"""Human-readable report helpers for FactorPreflight audit results."""

from __future__ import annotations

from pathlib import Path

from factor_preflight.models import AuditFinding, AuditResult
from factor_preflight.writers import to_json_text


def build_markdown_sections(
    result: AuditResult,
    *,
    input_path: Path,
    config_path: Path | None,
) -> dict[str, str]:
    """Build deterministic Markdown report sections from an audit result."""
    return {
        "Summary": _summary_section(result),
        "Inputs": _input_section(input_path, config_path),
        "Module Status": _module_section(result),
        "Findings": _findings_section(result.findings),
        "Artifacts": _artifact_section(result),
        "Scope Notes": (
            "FactorPreflight is a pre-backtest quality audit. It does not modify source data, "
            "construct holdings, calculate transaction costs, produce investment advice, or prove "
            "that forward_return labels are free of future leakage."
        ),
    }


def _summary_section(result: AuditResult) -> str:
    summary = result.summary
    return "\n".join(
        [
            f"- Status: `{summary.status}`",
            f"- Rows: `{summary.row_count}`",
            f"- Columns: `{summary.column_count}`",
            f"- Findings: `{summary.total_findings}`",
            f"- Failed findings: `{summary.failed_findings}`",
            f"- Warning findings: `{summary.warning_findings}`",
            f"- Error findings: `{summary.error_findings}`",
            f"- Critical findings: `{summary.critical_findings}`",
        ]
    )


def _input_section(input_path: Path, config_path: Path | None) -> str:
    config_value = str(config_path) if config_path is not None else "default configuration"
    return "\n".join([f"- Input: `{input_path}`", f"- Config: `{config_value}`"])


def _module_section(result: AuditResult) -> str:
    extra = result.metrics.extra
    if not extra:
        return "No module status metrics were emitted."
    lines = ["| Module | Status |", "| --- | --- |"]
    for key, value in sorted(extra.items()):
        if key.endswith("_module"):
            module = key.removesuffix("_module").replace("_", " ")
            lines.append(f"| {module} | `{value}` |")
    return "\n".join(lines)


def _findings_section(findings: list[AuditFinding]) -> str:
    if not findings:
        return "No findings were emitted."
    lines = [
        "| Rule | Status | Severity | Module | Evidence |",
        "| --- | --- | --- | --- | --- |",
    ]
    for finding in findings:
        evidence = to_json_text(finding.evidence)
        if len(evidence) > 500:
            evidence = evidence[:497] + "..."
        lines.append(
            "| "
            f"`{finding.rule_id}` | `{finding.status}` | `{finding.severity}` | "
            f"`{finding.module or ''}` | `{evidence}` |"
        )
    return "\n".join(lines)


def _artifact_section(result: AuditResult) -> str:
    artifacts = result.artifacts
    values = [
        ("Result JSON", artifacts.result),
        ("Findings JSONL", artifacts.details),
        ("Markdown report", artifacts.report),
    ]
    lines = [f"- {name}: `{path}`" for name, path in values if path is not None]
    return "\n".join(lines) if lines else "No artifact paths were requested."
