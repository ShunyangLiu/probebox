# CI Gates, SARIF, Baselines, and Suppressions

Reference for turning one-off ProbeBox audits into repeatable CI checks without false-green pipelines or silent blind spots.

---

## 1. Unified Exit Codes

Every ProbeBox CLI command uses the same four-code contract:

| Exit code | Meaning | CI handling |
|---|---|---|
| `0` | Completed cleanly and no enabled gate or unconditional condition tripped | Pass |
| `1` | Security result: a finding, vulnerability, regression, or baseline drift tripped an enabled gate (`--fail-on` on `discover` / `scan-skill` / `scan-mcp`, `--fail-on-drift` on `discover`, `--fail-on-vuln` or `--fail-on-incidental` on `scan`, `--fail-on-regression` / `--fail-on-benign-regression` on `compare`). Unconditional results: `scan-skill --dynamic` returns `1` when its verdict is `CONFIRMED_SPECIFIC_VIOLATION` (it accepts no `--fail-on` gate), and `check-target` returns `1` for a target connection or handshake failure | Fail build (alert security / PR author; for `check-target`, alert target owner — not a finding) |
| `2` | Invalid arguments, configuration error, unreadable artifact, or execution error; `scan-skill --dynamic` when the verdict is not `CONFIRMED_SPECIFIC_VIOLATION` (such as `INCONCLUSIVE`); on `scan`, gate-triggered failures enabled via CLI flags or the matching `scan.yaml` keys: `--fail-on-vuln` / `fail_on_vuln` (scenario/target errors or zero evaluated coverage), `--fail-on-inconclusive` / `fail_on_inconclusive` (`INCONCLUSIVE` scenarios), and `--fail-on-benign-fail` / `fail_on_benign_fail` (failed benign utility controls); for `check-target`, an input or configuration error (connection failures exit `1`) | Fail build (alert platform / test harness owner) |
| `3` | Incomplete coverage under `--fail-on` (no finding reached threshold, so safety is not established) or scan cut short by budget | Treat as incomplete — never collapse to green |

---

## 2. Official Composite GitHub Action

Use `ShunyangLiu/probebox@main` (or pin a release tag / commit SHA) to run whitelisted commands (`discover`, `scan-skill`, `scan-mcp`, `scan`, `compare`, or `check-target`). Inputs pass via `env:` and `argv` arrays rather than shell interpolation.

Example project-scoped discovery and Skill gate workflow:

```yaml
name: ProbeBox Security Checks
on: [pull_request, push]

jobs:
  agent-hygiene:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Discover project agent configs (offline)
        uses: ShunyangLiu/probebox@main
        with:
          command: discover
          args: >-
            --no-home --no-system --no-extensions
            --directory .
            --fail-on high
            --sarif probebox-discover.sarif.json

      - name: Audit repository Skills (offline)
        uses: ShunyangLiu/probebox@main
        with:
          command: scan-skill
          args: >-
            skills --fail-on high
            --sarif probebox-skills.sarif.json
```

Upload generated `*.sarif.json` files (SARIF 2.1.0 with OWASP `ASI01`–`ASI10` tags and `security-severity`) to GitHub Code Scanning when available.

For local commit hygiene, ProbeBox also ships `.pre-commit-hooks.yaml` hooks covering offline project discovery and Skill auditing.

---

## 3. Baseline Drift Tracking (`discover`)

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

## 4. Auditable Suppressions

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
