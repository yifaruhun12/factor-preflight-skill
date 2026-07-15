# Examples

Validate clean demo data:

```bash
factor-preflight validate --input examples/factor_data_clean.csv --config examples/audit_config.yaml
```

Expected interpretation:

- stdout is valid JSON.
- `summary.status` should be `passed` for the clean demo.
- `metrics.extra.label_module` should be `completed` because `forward_return` exists.

Audit issue demo data:

```bash
factor-preflight audit \
  --input examples/factor_data_with_issues.csv \
  --config examples/audit_config.yaml \
  --output outputs/issues_result.json \
  --details-output outputs/issues_findings.jsonl \
  --report outputs/issues_report.md
```

Expected interpretation:

- stdout is valid JSON and includes artifact paths.
- JSON result and JSONL findings are machine-readable.
- Markdown report is for human review.
- Warnings and failed findings identify data-quality risks; they do not repair the source file.

Strict issue demo:

```bash
factor-preflight audit --input examples/factor_data_with_issues.csv --config examples/strict_audit_config.yaml
```

Expected interpretation:

- Exit code `1` when failed error or critical findings exist.
- stdout still contains structured JSON.
