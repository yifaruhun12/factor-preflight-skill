# FactorPreflight

FactorPreflight is a deterministic Python CLI Skill for auditing factor panel data before IC analysis, grouping diagnostics, or backtesting. It produces machine-readable JSON, optional findings JSONL, and a human-readable Markdown report without modifying source data.

## Capabilities

- Schema and input-format validation for CSV and JSONL
- Primary-key, duplicate, and identifier consistency checks
- Daily coverage and sample-stability checks
- Cross-section validity and MAD, IQR, or z-score outlier checks
- Security and market-level time-series stability checks
- Forward-return validation, Pearson/Spearman IC, and quantile-return diagnostics
- Stable rule IDs, structured errors, deterministic ordering, and strict exit behavior

Schema validation treats blank dates as invalid, applies
`thresholds.maximum_missing_rate` with a strict `>` comparison, and validates
`universe_member` against booleans, binary numbers, or the case-insensitive text
forms `true/false`, `t/f`, `yes/no`, and `y/n`. Invalid membership values are
reported rather than coerced to non-membership. Missing paths and unsupported
extensions have distinct stable rule IDs.

FactorPreflight is not a backtesting engine. It does not construct holdings, model transaction costs, issue investment advice, or prove that return labels are free of future leakage.

## IC Determinism

Pearson and Spearman rank IC diagnostics use a stable business-key order
(`date`, `horizon` when present, and `security_id`) and deterministic numeric
reductions. Spearman uses average ranks for ties. IC values are serialized to 12
decimal places, with `-0.0` normalized to `0.0`; unavailable values are JSON
`null`, never `NaN` or infinity.

## Installation

Python 3.11 or newer is required.

```bash
python -m pip install -e .
```

## Agent Skills

This repository includes the Agent Skills package at
`.agents/skills/factor-preflight/`. Agents that support the open Agent Skills
format can discover it when started from the repository root. Other agents can
copy that folder into their own skills directory.

Install the CLI before invoking the skill:

```bash
python -m pip install -e .
```

The skill requires the `factor-preflight` command to be available on `PATH`.

## CLI

Inspect the CLI, version, schemas, and rule catalog:

```bash
factor-preflight --help
factor-preflight version
factor-preflight schema --model config
factor-preflight rules
```

`rules` returns JSON, including `order_sensitive`. The documented schema command is
`factor-preflight schema --model config` (or `result`, `finding`, `error`, or `rule`);
`--type all` and `rules --format json` are not supported CLI options.

`rules` returns JSON, including `order_sensitive`. The documented schema command is
`factor-preflight schema --model config` (or `result`, `finding`, `error`, or `rule`);
`--type all` and `rules --format json` are not supported CLI options.

The equivalent module entry point is also supported:

```bash
python -m factor_preflight version
```

Validate the clean demo and print one JSON document to stdout:

```bash
factor-preflight validate --input examples/factor_data_clean.csv --config examples/audit_config.yaml
```

Audit the issue demo and write all artifact formats:

```bash
factor-preflight audit \
  --input examples/factor_data_with_issues.csv \
  --config examples/audit_config.yaml \
  --output outputs/issues_result.json \
  --details-output outputs/issues_findings.jsonl \
  --report outputs/issues_report.md
```

Use `examples/strict_audit_config.yaml` to make failed error or critical findings return exit code `1`. Normal machine commands write JSON to stdout; diagnostics are reserved for stderr. `--help` writes human-readable help text.

Output paths are checked before any artifact is written. `--output`, `--details-output`, and
`--report` must not resolve to the data input, the configuration file, or one another. A conflict
returns structured error `OUTPUT_PATH_CONFLICT` and process exit code `2` without changing the
protected files.

## Exit Codes

| Code | Meaning |
| ---: | --- |
| 0 | Execution succeeded without a strict blocking result. |
| 1 | Audit completed and strict mode found failed error or critical findings. |
| 2 | CLI arguments, configuration, or output path selection are invalid. |
| 3 | Input file or data format is invalid. |
| 4 | An output artifact cannot be written. |
| 5 | An unexpected internal error occurred. |

## Development And Evaluation

```bash
python -m pytest
python -m ruff check .
python -m mypy
```

The process-level regression suite invokes both the installed `factor-preflight` command and
`python -m factor_preflight`; it does not mock process exit codes.

The final golden catalog contains 72 cases with complete expected findings sets.
Evaluation computes TP, FP, and FN over `(case_id, rule_id, status, severity)`
instances and separately checks evidence, structured errors, exit codes, and
schema compliance. The freshly generated determinism and performance results are
recorded in `reports/evaluation_report.md`. Agent integration guidance is under
`.agents/skills/factor-preflight/`.

`examples/issues_manifest.json` is the reviewed, machine-readable contract for every
intentionally planted issue in the issue demo. Integration tests compare the complete
findings multiset and report both missing expected and additional unexpected findings.
Performance aggregates are derived from persisted JSONL iteration records under
`work/stage10-evaluation-run/performance/`; historical tables without raw records are
context only, not acceptance evidence.
