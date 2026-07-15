---
name: factor-preflight
description: Deterministic CLI workflow for auditing quantitative factor panel data before IC analysis, grouping diagnostics, or backtesting. Use when Codex needs to validate CSV or JSONL factor data for schema, primary-key duplicates, coverage stability, cross-section quality, time-series stability, forward-return labels, IC diagnostics, artifact generation, strict exit-code handling, or agent-readable preflight results.
---

# FactorPreflight

Use FactorPreflight when a user wants a reproducible pre-backtest quality audit for factor panel data. Invoke the packaged CLI and parse its JSON stdout. Do not replace the CLI with ad hoc notebook logic, pandas snippets, or model reasoning.

## Use

- Audit factor panel CSV or JSONL before IC, grouping diagnostics, or backtesting.
- Produce machine-readable JSON stdout for an agent workflow.
- Produce optional result JSON, findings JSONL, and Markdown report artifacts.
- Explain warnings, errors, thresholds, affected rows or dates, and evidence.

## Do Not Use

- Do not use for portfolio construction, holdings generation, trade simulation, transaction-cost modeling, alpha recommendations, or investment advice.
- Do not use to prove that `forward_return` is free of future leakage; request upstream timing metadata when that question matters.
- Do not mutate, normalize, overwrite, or repair the original input file.
- Do not treat warnings as proof that data is unusable.

## Input Requirements

Read `references/input-schema.md` when column mappings or input validity are relevant.

Required default columns:

- `date`
- `security_id`
- `factor_value`

Optional default columns:

- `forward_return`
- `industry`
- `market_cap`
- `universe_member`
- `horizon`

## Workflow

1. Confirm the input file path and optional YAML config path.
2. Run `factor-preflight validate` first when the user only needs stdout JSON.
3. Run `factor-preflight audit` when the user needs artifact files.
4. Parse stdout as a single JSON document.
5. Inspect `summary.status`, `errors`, `findings`, `metrics.extra`, and `artifacts`.
6. Report the most important findings by `severity`, `rule_id`, and evidence.

## CLI Examples

Basic validation:

```bash
factor-preflight validate --input examples/factor_data_clean.csv --config examples/audit_config.yaml
```

Full audit with artifacts:

```bash
factor-preflight audit \
  --input examples/factor_data_with_issues.csv \
  --config examples/audit_config.yaml \
  --output outputs/issues_result.json \
  --details-output outputs/issues_findings.jsonl \
  --report outputs/issues_report.md
```

Read `references/examples.md` for clean and issue-demo interpretation.

## stdout Contract

stdout is JSON. Logs and trace diagnostics belong on stderr. A successful command prints an `AuditResult` with:

- `summary`
- `metrics`
- `findings`
- `errors`
- `artifacts`

Do not scrape the Markdown report when JSON stdout or JSON artifact is available.

## Exit Codes

- `0`: Command succeeded and no strict blocking issue was returned.
- `1`: Audit executed, and strict mode found failed error or critical findings.
- `2`: CLI parameter or configuration error.
- `3`: Input file or data-format error.
- `4`: Output artifact write error.
- `5`: Internal error.

## Error Handling

If stdout contains `errors`, use the stable `error_code`, `exit_code`, and `details`. Do not retry by modifying the source data. If the issue is configuration-related, suggest a config edit. If the issue is input-related, ask the user to provide corrected upstream data or a copy to transform outside the original file.

## Rules

Read `references/rule-catalog.md` when mapping `rule_id` values to business meaning. Findings are deterministic and sorted by severity, rule ID, date, security, and evidence.
Inspect the `order_sensitive` property in `factor-preflight rules` before comparing outputs
from physically reordered files: only rules explicitly marked true may vary with source order.
