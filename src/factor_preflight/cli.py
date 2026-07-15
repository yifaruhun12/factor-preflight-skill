"""Command-line interface for FactorPreflight."""

from __future__ import annotations

import os
import sys
from itertools import combinations
from pathlib import Path
from typing import Annotated, Any, Literal

import typer

from factor_preflight import __version__
from factor_preflight.coverage_audit import audit_coverage_dataframe
from factor_preflight.cross_section_audit import audit_cross_section_dataframe
from factor_preflight.errors import ExitCode, FactorPreflightError
from factor_preflight.io import InputFormat, read_input_file
from factor_preflight.key_audit import audit_key_dataframe
from factor_preflight.label_audit import audit_label_dataframe
from factor_preflight.models import (
    AuditConfig,
    AuditFinding,
    AuditResult,
    FactorPreflightModel,
    RuleDefinition,
    StructuredError,
)
from factor_preflight.reporting import build_markdown_sections
from factor_preflight.rules import get_rule_definitions
from factor_preflight.schema_audit import (
    audit_schema_file,
    has_blocking_findings,
    load_config_for_schema,
    result_from_error,
    result_from_findings,
)
from factor_preflight.time_series_audit import audit_time_series_dataframe
from factor_preflight.writers import (
    to_json_text,
    write_json_file,
    write_jsonl_file,
    write_markdown_report,
)

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    pretty_exceptions_enable=False,
    help="Deterministic pre-backtest quality audit CLI for factor panel data.",
)


def _echo_json(payload: Any) -> None:
    typer.echo(to_json_text(payload))


def _usage_error_message(exc: Exception) -> str | None:
    """Extract a Click/Typer usage message without depending on Click internals."""
    formatter = getattr(exc, "format_message", None)
    module_name = type(exc).__module__
    if (
        getattr(exc, "exit_code", None) == int(ExitCode.CLI_OR_CONFIG)
        and callable(formatter)
        and module_name.startswith(("click", "typer._click"))
    ):
        return str(formatter())
    return None


def _emit_error(exc: FactorPreflightError) -> None:
    _echo_json({"errors": [exc.structured_error], "summary": {"status": "failed"}})


def _handle_error(exc: FactorPreflightError) -> None:
    _emit_error(exc)
    raise typer.Exit(exc.structured_error.exit_code)


def _exit_for_result(result: AuditResult, strict: bool) -> None:
    if strict and has_blocking_findings(result):
        raise typer.Exit(int(ExitCode.AUDIT_FAILED))


def _canonical_path(path: Path) -> str:
    """Return a normalized absolute path suitable for conflict checks."""
    expanded = path.expanduser()
    try:
        resolved = expanded.resolve(strict=False)
    except (OSError, RuntimeError):
        resolved = Path(os.path.abspath(os.path.normpath(str(expanded))))
    return os.path.normcase(os.path.normpath(str(resolved)))


def _same_file_target(left: Path, right: Path) -> bool:
    """Compare lexical paths and existing filesystem aliases such as symlinks."""
    if _canonical_path(left) == _canonical_path(right):
        return True
    try:
        return left.exists() and right.exists() and left.samefile(right)
    except OSError:
        return False


def _validate_output_paths(
    *,
    input_path: Path,
    config_path: Path | None,
    output: Path | None,
    details_output: Path | None,
    report: Path | None,
) -> None:
    """Reject output paths that alias protected inputs or another output."""
    protected = [("input", input_path)]
    if config_path is not None:
        protected.append(("config", config_path))
    outputs = [
        (role, path)
        for role, path in (
            ("output", output),
            ("details_output", details_output),
            ("report", report),
        )
        if path is not None
    ]

    conflicts: list[dict[str, str]] = []
    for output_role, output_path in outputs:
        for protected_role, protected_path in protected:
            if _same_file_target(output_path, protected_path):
                conflicts.append(
                    {
                        "output_role": output_role,
                        "output_path": str(output_path),
                        "conflicting_role": protected_role,
                        "conflicting_path": str(protected_path),
                        "normalized_path": _canonical_path(output_path),
                    }
                )
    for (left_role, left_path), (right_role, right_path) in combinations(outputs, 2):
        if _same_file_target(left_path, right_path):
            conflicts.append(
                {
                    "output_role": left_role,
                    "output_path": str(left_path),
                    "conflicting_role": right_role,
                    "conflicting_path": str(right_path),
                    "normalized_path": _canonical_path(left_path),
                }
            )

    if conflicts:
        raise FactorPreflightError(
            "OUTPUT_PATH_CONFLICT",
            ExitCode.CLI_OR_CONFIG,
            "Output paths must not conflict with inputs or other output artifacts.",
            {"conflicts": conflicts},
        )


def _run_full_audit(
    input_path: Path,
    config: AuditConfig,
    input_format: InputFormat | None,
) -> AuditResult:
    schema_result = audit_schema_file(input_path, config, input_format)
    if schema_result.errors:
        return schema_result
    try:
        frame = read_input_file(input_path, input_format)
    except FactorPreflightError as exc:
        return result_from_error(exc)
    key_findings = audit_key_dataframe(frame, config)
    coverage_findings = audit_coverage_dataframe(frame, config)
    cross_section_findings = audit_cross_section_dataframe(frame, config)
    time_series_findings = audit_time_series_dataframe(frame, config)
    label_findings = audit_label_dataframe(frame, config)
    forward_return_column = config.columns.forward_return
    label_status = (
        "completed"
        if forward_return_column is not None
        and forward_return_column in frame.columns
        and config.label_analysis.enabled
        else "skipped"
    )
    return result_from_findings(
        [
            *schema_result.findings,
            *key_findings,
            *coverage_findings,
            *cross_section_findings,
            *time_series_findings,
            *label_findings,
        ],
        row_count=len(frame),
        column_count=len(frame.columns),
        extra_metrics={
            "schema_module": "completed",
            "key_module": "completed",
            "coverage_module": "completed",
            "cross_section_module": "completed",
            "time_series_module": "completed",
            "label_module": label_status,
        },
    )


def _attach_artifact_paths(
    result: AuditResult,
    *,
    output: Path | None = None,
    details_output: Path | None = None,
    report: Path | None = None,
) -> AuditResult:
    """Attach requested artifact paths before serializing the result."""
    result.artifacts.result = output
    result.artifacts.details = details_output
    result.artifacts.report = report
    return result


@app.command()
def version() -> None:
    """Print package version as JSON."""
    _echo_json({"name": "factor-preflight", "version": __version__})


@app.command()
def schema(
    model: Annotated[
        Literal["config", "result", "finding", "error", "rule"],
        typer.Option("--model", help="Schema model to print."),
    ] = "config",
) -> None:
    """Print a JSON Schema document."""
    model_map: dict[str, type[FactorPreflightModel]] = {
        "config": AuditConfig,
        "result": AuditResult,
        "finding": AuditFinding,
        "error": StructuredError,
        "rule": RuleDefinition,
    }
    _echo_json(model_map[model].model_json_schema())


@app.command()
def rules() -> None:
    """Print the stable rule catalog as JSON."""
    _echo_json({"rules": get_rule_definitions()})


@app.command()
def validate(
    input_path: Annotated[
        Path, typer.Option("--input", exists=False, help="CSV or JSONL input file.")
    ],
    config_path: Annotated[
        Path | None, typer.Option("--config", help="YAML configuration file.")
    ] = None,
    input_format: Annotated[
        InputFormat | None,
        typer.Option("--format", help="Explicit input format."),
    ] = None,
) -> None:
    """Run schema, key, coverage, cross-section, time-series, and label checks."""
    config, config_error_result = load_config_for_schema(config_path)
    if config_error_result is not None:
        _echo_json(config_error_result)
        raise typer.Exit(int(ExitCode.CLI_OR_CONFIG))
    assert config is not None
    result = _run_full_audit(input_path, config, input_format)
    _echo_json(result)
    if result.errors:
        raise typer.Exit(result.errors[0].exit_code)
    _exit_for_result(result, strict=config.runtime.strict)


@app.command()
def audit(
    input_path: Annotated[
        Path, typer.Option("--input", exists=False, help="CSV or JSONL input file.")
    ],
    config_path: Annotated[
        Path | None, typer.Option("--config", help="YAML configuration file.")
    ] = None,
    input_format: Annotated[
        InputFormat | None,
        typer.Option("--format", help="Explicit input format."),
    ] = None,
    output: Annotated[
        Path | None, typer.Option("--output", help="JSON result output path.")
    ] = None,
    details_output: Annotated[
        Path | None,
        typer.Option("--details-output", help="JSONL findings output path."),
    ] = None,
    report: Annotated[
        Path | None, typer.Option("--report", help="Markdown report output path.")
    ] = None,
) -> None:
    """Run schema, key, coverage, cross-section, time-series, and label checks."""
    config, config_error_result = load_config_for_schema(config_path)
    if config_error_result is not None:
        _echo_json(config_error_result)
        raise typer.Exit(int(ExitCode.CLI_OR_CONFIG))
    assert config is not None
    try:
        _validate_output_paths(
            input_path=input_path,
            config_path=config_path,
            output=output,
            details_output=details_output,
            report=report,
        )
        result = _attach_artifact_paths(
            _run_full_audit(input_path, config, input_format),
            output=output,
            details_output=details_output,
            report=report,
        )
        if details_output is not None:
            write_jsonl_file(details_output, result.findings)
        if report is not None:
            write_markdown_report(
                report,
                "FactorPreflight Audit",
                build_markdown_sections(result, input_path=input_path, config_path=config_path),
            )
        if output is not None:
            write_json_file(output, result)
    except FactorPreflightError as exc:
        _handle_error(exc)
    _echo_json(result)
    if result.errors:
        raise typer.Exit(result.errors[0].exit_code)
    _exit_for_result(result, strict=config.runtime.strict)


def main() -> None:
    """Console-script entry point."""
    try:
        exit_code = app(standalone_mode=False)
        if isinstance(exit_code, int) and exit_code != int(ExitCode.OK):
            raise SystemExit(exit_code)
    except typer.Exit as exc:
        raise SystemExit(exc.exit_code) from None
    except Exception as exc:  # pragma: no cover - defensive CLI boundary
        usage_message = _usage_error_message(exc)
        if usage_message is not None:
            structured = StructuredError(
                error_code="CLI_USAGE_ERROR",
                exit_code=int(ExitCode.CLI_OR_CONFIG),
                message="Invalid command-line arguments.",
                details={"reason": usage_message},
            )
            _echo_json({"errors": [structured], "summary": {"status": "failed"}})
            raise SystemExit(int(ExitCode.CLI_OR_CONFIG)) from None
        structured = StructuredError(
            error_code="INTERNAL_ERROR",
            exit_code=int(ExitCode.INTERNAL),
            message="Unexpected internal error.",
            details={"reason": str(exc)},
        )
        sys.stderr.write(f"{type(exc).__name__}: {exc}\n")
        _echo_json({"errors": [structured], "summary": {"status": "failed"}})
        raise SystemExit(int(ExitCode.INTERNAL)) from exc
