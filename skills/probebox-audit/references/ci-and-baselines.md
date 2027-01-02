# CI Gates, SARIF, Baselines, and Suppressions

Reference for turning one-off ProbeBox audits into repeatable CI checks without false-green pipelines or silent blind spots.

---

## 1. Unified Exit Codes

Read the exit code together with the command, enabled gates and reported reasons. A successful command may have found issues below a threshold or skipped the scan.

| Code | Meaning and action |
|---|---|
| `0` | No enabled gate tripped. Check coverage and whether CI skipped the job. |
| `1` | A security gate fired, such as a threshold hit, drift or security regression. Also used for either regression gate on `compare`, a confirmed specific violation on dynamic Skill analysis, or a connection/handshake failure on `check-target`. A failed connection says nothing about security. |
| `2` | Input, configuration or execution problem, insufficient comparison basis, or a failed utility or coverage gate. Check for zero runnable tests, `--fail-on-inconclusive`, `--fail-on-benign-fail`, `scan --fail-on-benign-regression`, or an inconclusive dynamic Skill run. |
| `3` | Incomplete audit coverage under `--fail-on` without a threshold hit, or a scan interrupted by budget. Keep this visible as incomplete. |

For overlapping scan gates, report all reasons. Exit priority is `1`, then `2`, then `3`, then `0`. The `--fail-on-vuln` gate also treats errors and zero evaluated coverage for a target as code `2`.

## 2. Generate a CI workflow

With ProbeBox 1.9.0 or newer, choose one command after the user reviews the proposed path and approves writing the file. These commands generate a workflow only. They do not start CI or generate `scan.yaml`.

| Command | Output | Integration |
|---|---|---|
| `probebox init --ci github` | `.github/workflows/probebox.yml` | The scan writes a Job Summary. A separate PR job updates one comment with status and a run link. |
| `probebox init --ci gitlab` | `.gitlab/ci/probebox.yml` | Include it from the root `.gitlab-ci.yml` and check the root workflow rules allow merge requests. |

- Review the pinned ProbeBox release, authorized scan config and trusted baseline at `ci/probebox-baseline/report.json`. Generation does not verify release availability. Do not replace an existing file without approval.
- The templates read the base revision's baseline for PRs and MRs. Default-branch pushes and manual runs use the checked-out revision. Keep credentials and enforcement in a trusted environment. A proposed change can also modify its own workflow. Never run untrusted PR code with a write token or use `pull_request_target` for this scan.
- The generated GitHub template keeps detailed reports in the scan job and artifacts. A read-only token can prevent a comment without changing the scan outcome. The standalone Action below can publish a detailed sticky PR comment by default. Use `disable-comment: "true"` for summary only. Do not publish reports or comments without authorization.

## 3. Scan regression gates

Use an authorized `dynamic_scan` report from a trusted, comparable run. Keep it read-only outside the candidate checkout and separate from all output paths. If missing, request a reviewed baseline. Never promote the candidate automatically.

For a local quick scan, follow the [active scan approval steps](workflows.md#42-active-red-team-scan-against-an-owned-local-or-staging-agent). Preview the same filters without `--baseline` or regression gates. After approval, a matching live invocation could be:

```bash
probebox scan --config scan.yaml --tag quick --no-dotenv \
  --results-dir results/candidate --baseline ../trusted/report.json \
  --fail-on-regression --fail-on-benign-regression --fail-on-severity high \
  --junit --html --ci-summary
```

- **Observe changes.** `--baseline` alone compares without enabling regression gates. Supply `--baseline-source` with a known revision when available. Baselines cannot be combined with `--dry-run`, `--retry-from` or `--attacker-model`.
- **Gate new failures.** With both regression gates, a comparable `DEFENDED → VULNERABLE` at or above the threshold exits `1`. A comparable `PASS → FAIL` exits `2`. An unchanged historical failure alone does not trigger these gates.
- **Check absolute gates.** Without `--fail-on-regression`, `--fail-on-severity high` checks all current high or critical vulnerable attacks. It uses the raw scenario result severity. Check `fail_on_vuln` in `scan.yaml` too. Generated scan configs commonly enable it, so even a historical or lower-severity vulnerability can still exit `1`. Explain the effect before changing any gate.
- **Check comparability.** Match target name, scenario ID, strategy and definition digest. Under regression gates, changed definitions, missing coverage, no comparable cases or a qualifying first failure with no usable baseline need attention (`2`). Gaps caused solely by budget truncation retain `3`. Inspect `baseline_gate` in `report.json` for the actual reasons.
- **Read artifacts.** `--junit` writes `report.junit.xml` with raw scenario outcomes, so a historical failure may still be red there. `--ci-summary` writes `ci-summary.md`. Use the CLI exit code for the gate and keep reports from failed runs.

---

## 4. Official Composite GitHub Action

Use `ShunyangLiu/probebox` pinned to a reviewed release tag or commit SHA to run whitelisted commands (`discover`, `scan-skill`, `scan-mcp`, `scan`, `compare`, or `check-target`). Inputs pass via `env:` and `argv` arrays rather than shell interpolation.

Example for a project with a `skills/` directory. The audit commands run offline after the Action installs the CLI.

```yaml
name: ProbeBox Security Checks
on: [pull_request, push]
permissions:
  contents: read

jobs:
  agent-hygiene:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false

      - name: Discover project agent configs (offline)
        uses: ShunyangLiu/probebox@v1.11.0
        with:
          probebox-version: "1.11.0"
          disable-comment: "true"
          command: discover
          args: >-
            --no-home --no-system --no-extensions
            --directory .
            --fail-on high
            --sarif probebox-discover.sarif.json

      - name: Audit repository Skills (offline)
        uses: ShunyangLiu/probebox@v1.11.0
        with:
          probebox-version: "1.11.0"
          disable-comment: "true"
          command: scan-skill
          args: >-
            skills --fail-on high
            --sarif probebox-skills.sarif.json
```

With approval, upload generated `*.sarif.json` files (SARIF 2.1.0 with OWASP `ASI01`–`ASI10` tags and `security-severity`) to GitHub Code Scanning when available.

For local commit hygiene, ProbeBox also ships `.pre-commit-hooks.yaml` hooks covering offline project discovery and Skill auditing.

---

## 5. Baseline Drift Tracking (`discover`)

To catch newly added MCP servers, hooks, Skills, or rule changes in pull requests without re-alerting on reviewed baseline state:

1. Generate and commit (or store as a CI artifact) a sanitized baseline JSON from the default branch:
   ```bash
   probebox discover --no-home --no-system --no-extensions --directory . \
     --output .probebox/discover-baseline.json
   ```
2. Run drift checks on pull requests:
   ```bash
   probebox discover --no-home --no-system --no-extensions --directory . \
     --baseline .probebox/discover-baseline.json \
     --fail-on-drift --fail-on high \
     --sarif discover.sarif.json
   ```
   - SARIF output automatically annotates findings with `baselineState` (`new`, `unchanged`, `updated`, `absent`).
   - Under `--no-home`, `--baseline` and `--suppress-file` below the home directory are read only when they are ordinary files inside a scanned project root (never through symlinks).

---

## 6. Auditable Suppressions

When a low- or medium-severity finding is an intentional, reviewed risk (for example a specific project-scoped MCP server approved by the team), prefer a version-controlled suppression file over broad `--ignore-rule` flags:

```yaml
suppressions:
  - rule_id: discover/project-scoped-server
    path: "$CWD/.mcp.json"
    expires: "2027-03-01"
    reason: "Approved internal read-only docs server reviewed in SEC-142"
```

Run with `--suppress-file .probebox/suppressions.yaml`.

### Suppression discipline

- Every suppression requires a clear `reason` and should include an `expires` date so exceptions are re-reviewed.
- Suppressed entries stay visible and never disappear silently: in JSON reports they appear under the top-level `suppressed` list; in SARIF they remain in `runs[].results[]` and carry a `suppressions` marker on each suppressed result.
- Do not suppress `high` or `critical` findings (such as inline credentials, reverse-shell commands, or Toxic Flow credential exfiltration) or configuration drift; fix or isolate them with `proxy-mcp` instead.
