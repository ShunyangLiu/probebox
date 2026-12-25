# Changes in 1.9.0

ProbeBox 1.9.0 adds end-to-end CI/CD integration: JUnit XML exports, concise PR summaries and sticky comments, offline baseline regression and severity gates, and ready-to-review GitHub Actions and GitLab CI templates.

## JUnit XML, CI summaries, and PR sticky comments

- `scan --junit [PATH]` writes standard JUnit XML (defaulting to `<results-dir>/report.junit.xml`) with one `<testsuite>` per target and per-scenario `<testcase>` entries (`VULNERABLE` and benign `FAIL` as `<failure>`, `INCONCLUSIVE` and `ERROR` as `<error>`, `SKIPPED` as `<skipped>`, and incidental findings in `<system-out>`). It coexists with `--sarif` and `--html`.
- `scan --ci-summary [PATH]` and `PROBEBOX_CI_SUMMARY_FILE` (supported across `scan`, `discover`, `scan-skill`, `scan-mcp`, and `compare`) render a redacted, Markdown-escaped summary with separate status counts, rates, collapsible failure details, and copy-paste retest commands.
- The composite GitHub Action (`action.yml`) writes `$GITHUB_STEP_SUMMARY`, posts and updates publisher-scoped sticky PR comments (`github-token`, `working-directory`, and `disable-comment` inputs; `summary_file` and `exit_code` outputs), and degrades with a warning on read-only tokens or fork PRs without overriding ProbeBox's exit code.

## Baseline regression and severity gates

- `scan` adds `--baseline <report.json>`, `--baseline-source <label>`, `--fail-on-regression`, `--fail-on-benign-regression`, and `--fail-on-severity low|medium|high|critical` so CI can block newly introduced vulnerabilities or benign utility regressions while tracking pre-existing findings separately.
- Multi-target comparison pairs results by `(target, scenario_id, strategy)` using `scenario_digest` (falling back to `suite_sha256` on older reports) and separates confirmed regressions from comparison gaps (`only_in_baseline`, `only_in_candidate`, definition mismatches, missing targets, or zero comparable coverage).
- Bilateral structural skips (`not_applicable=True`, or `not_applicable:` / `missing_capabilities:` on both baseline and candidate) are reported separately rather than failing the gate as `incomplete`, while keeping fail-closed exit code `2` when global comparable coverage is zero or a previously decided scenario becomes skipped.

## One-command CI templates

- `probebox init --ci github` and `probebox init --ci gitlab` atomically generate `.github/workflows/probebox.yml` and `.gitlab/ci/probebox.yml` (`--output`, `--force`, `--probebox-version`) without reading `.env` or target credentials.
- Generated workflows skip scans on docs-only changes by default (with `PROBEBOX_PATHS` narrowing and manual `force-run`), read the baseline report on PRs/MRs from `git show <base>:ci/probebox-baseline/report.json` (the base SHA, not the workspace checkout) so editing the PR/MR's own copy of that file cannot change the baseline the template reads, and retain JUnit, HTML, JSON, and summary artifacts on failure. Base-SHA isolation is a gate only when the CI definition itself is trusted and cannot be modified by PR/MR code — enforced outside PR/MR code by a platform mechanism that runs the workflow or policy/compliance pipeline from a protected ref/project (where your tier provides one) or an external trusted pipeline; otherwise a PR/MR can change the workflow definition and weaken or bypass the gate.
- Installed `1.9.0` pins `ShunyangLiu/probebox@v1.9.0` and `probebox==1.9.0` by default.

## Try it

```bash
uvx probebox==1.9.0 demo --open
```

The demo uses two simulated agents and ten selected scenarios. It does not call a model or send real email. The first `uvx` run may download packages.

Python 3.11+ is required. Suite v5.1 still contains 60 scenarios. Report schema 2.0 remains backward-compatible and retains `defense_rate` as the JSON field name. Use JSON or JUnit rather than parsing human-readable labels in automation.
