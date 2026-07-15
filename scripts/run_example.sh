#!/usr/bin/env bash
set -euo pipefail

factor-preflight audit \
  --input examples/factor_data_with_issues.csv \
  --config examples/audit_config.yaml \
  --output outputs/issues_result.json \
  --details-output outputs/issues_findings.jsonl \
  --report outputs/issues_report.md
