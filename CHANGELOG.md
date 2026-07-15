# Changelog

## 0.1.0 - Unreleased

- Stage 1: Add project documentation, skeleton package, model skeletons, and minimal tests.
- Stage 2: Add configuration loading, input readers, output writers, rule catalog, structured errors, and CLI skeleton.
- Stage 3: Add schema and input format audit checks with golden cases.
- Stage 4: Add primary key, duplicate row, conflicting factor value, and security identifier format checks.
- Stage 5: Add daily coverage, sample count, universe change, denominator basis, and date gap checks.
- Stage 6: Add daily cross-section statistics, constant/near-constant checks, outlier methods, and group feasibility checks.
- Stage 7: Add security-level stale/missing/frequency checks and market-level time-series shift checks.
- Stage 8: Add forward-return validation, IC diagnostics, horizon checks, label key alignment, and quantile return summaries.
- Stage 9: Integrate full CLI artifact writing, Markdown reports, demo data, Skill documentation, and integration tests.
- Stage 10: Add 72 golden evaluation cases, determinism checks, measured performance evaluation, and evaluation report.
- Stage 11: Complete install, CLI, documentation, typing, lint, demo, and delivery verification.
- Independent audit remediation: propagate real process exit codes and reject normalized input,
  config, and artifact path collisions before writing.
- Independent audit remediation: enforce `maximum_missing_rate`, reject blank dates and invalid
  `universe_member` values, and distinguish missing inputs from unsupported formats.
- Independent audit remediation: make tie-preserving quantile returns invariant to input order
  and report dates that cannot form the requested effective groups.
- Independent audit remediation: replace single-target golden assertions with complete findings
  contracts and calculate TP, FP, FN, Precision, Recall, F1, and exact-match metrics correctly.
- Independent reacceptance remediation: normalize every supported ISO-8601 date to
  `datetime64[ns, UTC]`, including mixed `Z` and numeric-offset inputs; interpret naive
  dates as UTC and retain malformed dates as `SCHEMA_DATE_PARSE` findings rather than
  `INTERNAL_ERROR`/exit code `5`.
- Final acceptance remediation: make Pearson and Spearman IC calculations independent
  of physical row order with stable business-key ordering, deterministic `math.fsum`
  reductions, average tie ranks, 12-decimal IC serialization, and `-0.0` normalization.
- Final acceptance remediation: add the missing precise local type annotation in the
  key audit so the configured strict mypy check passes.
- Release-acceptance metadata: expose `RuleDefinition.order_sensitive`, mark only
  `TIME_SERIES_DATE_ORDER` as physical-order-sensitive, and document exact-input
  determinism versus permutation-invariant analytical results.
- Release-acceptance metadata: expose `RuleDefinition.order_sensitive`, mark only
  `TIME_SERIES_DATE_ORDER` as physical-order-sensitive, and document exact-input
  determinism versus permutation-invariant analytical results.
