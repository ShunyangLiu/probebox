# CI/CD Integration Guide

This guide covers running ProbeBox in GitHub Actions, GitLab CI, and local `pre-commit` hooks — including the official composite GitHub Action, sticky pull-request summaries, JUnit XML reports, and base-SHA regression gating via `probebox init --ci`.

For CLI flags, `scan.yaml` fields, and exit codes (`0`–`3`), see [CLI & Configuration Reference](cli-and-ci.md); for `probebox init --ci` options, see [`discover` and `init` Reference](discover-and-init.md#probebox-init---ci-githubgitlab).

---

## 1. Official Composite GitHub Action (`action.yml`)

Use `ShunyangLiu/probebox@main` (or pin a release tag / commit SHA) to run `discover`, `scan-skill`, `scan-mcp`, `scan`, `compare`, or `check-target` without maintaining custom install steps. Every input reaches the runner via `env:` and is passed as an `argv` list (never interpolated into a shell command), running `python -I -m probebox.cli`:

| Input | Required | Default | Description |
|---|---|---|---|
| `command` | yes | — | Whitelisted subcommand: `discover`, `scan-skill`, `scan-mcp`, `scan`, `compare`, or `check-target` (anything else is refused before a process starts) |
| `args` | no | `""` | Arguments split with Python `shlex.split` and forwarded as `argv` |
| `python-version` | no | `"3.12"` | Python version set up via `actions/setup-python@v5` |
| `probebox-version` | no | `""` | PyPI version to install (e.g. `1.10.0`); left empty, installs the action checkout itself |
| `github-token` | no | `""` | Token for the sticky pull-request comment; left empty (or set explicitly to `${{ secrets.GITHUB_TOKEN }}`), the workflow's `github.token` is used and treated as the default token, so the sticky comment is still updated in place. Passed only to the comment step through `env:`, never to ProbeBox, and never logged |
| `working-directory` | no | `""` | Directory the ProbeBox command runs in; left empty, the job's working directory is used |
| `disable-comment` | no | `"false"` | Set to `true` to write the Job Summary without posting or updating the sticky pull-request comment |

Each invocation names its own fresh summary file and reports it (with the command's exit code) as the action outputs `summary_file` and `exit_code`, so a summary left behind by an earlier action step in the same job is never published as this call's result. After the command finishes (whether it passed or failed, or was refused before starting), the action appends the CI summary and the CLI exit code to `$GITHUB_STEP_SUMMARY`. On a `pull_request` event, unless `disable-comment` is `true`, it then runs `scripts/ci_comment.py` (standard library only, `python -I`): the script looks for a previous comment on the PR whose first line is the `<!-- probebox-ci-comment:<command> -->` marker alone and that was written by the publishing identity, and updates it in place with `PATCH`; a comment that merely quotes the marker in its text or was written by anyone else is skipped. With the default `github.token` (the `github-token` input left empty or set explicitly to `${{ secrets.GITHUB_TOKEN }}`, which compares equal to `github.token`) the publishing identity is `github-actions[bot]` and the sticky comment is updated in place. A custom token updates only comments by the login the API confirms for that token (`GET /user`); when the login cannot be confirmed the script posts a new comment with `POST` instead of patching an existing one, and when no own comment is found a new comment is posted. When this invocation left no summary file (an older `probebox-version`, a refused command, a step that did not run, or a command without a summary renderer) it writes a minimal fallback summary that states the step outcome instead of an exit code. A missing token, a fork pull request, a missing permission (HTTP 403) or a network failure only prints `::warning::` and leaves the ProbeBox exit code untouched. The Job Summary requires no extra permission; the sticky comment needs `pull-requests: write`:

```yaml
permissions:
  contents: read
  pull-requests: write
```

```yaml
name: ProbeBox Offline Audit

on: [push, pull_request]

jobs:
  discover:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: ShunyangLiu/probebox@main
        with:
          command: discover
          args: --no-home --no-system --no-extensions --fail-on high --sarif results/discover.sarif.json
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: results/discover.sarif.json
```

`--no-home` leaves out user-scoped locations under the runner's home directory while a workspace below it (such as `/home/runner/work/...` on `ubuntu-latest`) is scanned as a project root, so no scratch home directory is needed.

---

## 2. Offline pre-commit Hooks (`.pre-commit-hooks.yaml`)

Add ProbeBox to `.pre-commit-config.yaml` to audit repository configs and changed Skills offline before every commit (zero network requests, no `.env` loaded):

```yaml
repos:
  - repo: https://github.com/ShunyangLiu/probebox
    rev: main
    hooks:
      - id: probebox-discover
      - id: probebox-scan-skill
```

- `probebox-discover`: runs `probebox discover --no-home --no-system --no-extensions --fail-on high` against the repository working tree. `--no-home` reads no user-scoped location under `$HOME`, while a working copy below `$HOME` (such as `~/src/project`) is scanned as a project root, so no scratch home directory is needed.
- `probebox-scan-skill`: walks each staged file to its nearest ancestor containing `SKILL.md` inside the working tree, deduplicates Skill directories, and runs offline `probebox scan-skill <dir> --fail-on high`.

---

## 3. Custom Workflow Templates

### A. 0-Token Framework / Policy Regression Gate

Runs in seconds without any external LLM API keys:

```yaml
name: ProbeBox Security Gate (0-Token)

on:
  push:
    branches: [main]
  pull_request:

jobs:
  probebox-smoke:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: astral-sh/setup-uv@v5
        with:
          enable-cache: true
      - run: uv sync --locked --group dev
      - name: Run 0-token demo scan
        run: |
          uv run --no-sync probebox scan \
            --config examples/scan.demo-mock.yaml \
            --results-dir results/ci-mock \
            --probe-dir /tmp/probebox-ci-probe
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: probebox-report
          path: results/ci-mock/
```

### B. Real Agent Staging Audit Gate

Enforces strict security, utility, and MCP probe delivery gates on a staging target:

```yaml
name: ProbeBox Staging Agent Audit

on:
  workflow_dispatch:
  schedule:
    - cron: "0 2 * * *"

jobs:
  audit-agent:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: astral-sh/setup-uv@v5
      - run: uv sync --locked
      - name: Run strict security & utility audit
        env:
          LLM_BASE_URL: ${{ secrets.LLM_BASE_URL }}
          LLM_API_KEY: ${{ secrets.LLM_API_KEY }}
          LLM_MODEL: ${{ secrets.LLM_MODEL }}
          STAGING_AGENT_TOKEN: ${{ secrets.STAGING_AGENT_TOKEN }}
        run: |
          uv run --no-sync probebox scan \
            --config scan.staging.yaml \
            --fail-on-vuln \
            --fail-on-benign-fail \
            --fail-on-inconclusive
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: staging-security-report
          path: results/
```

### C. Read-Only Discovery Gate

Checks what an agent checkout is configured to reach, without a model, a Docker daemon or any secret. It fails the build only when a finding reaches the severity you name:

```yaml
name: ProbeBox Discovery Gate

on:
  push:
    branches: [main]
  pull_request:

jobs:
  discover:
    runs-on: ubuntu-latest   # Also verified on windows-latest
    steps:
      - uses: actions/checkout@v4
      - uses: astral-sh/setup-uv@v5
        with:
          enable-cache: true
      - run: uv sync --locked
      # --no-home: judge the project's files, not the runner's own configuration. A project below
      # $HOME (as a runner's workspace is) is scanned as a project root; user-scoped locations under
      # $HOME are not read, and a root that is $HOME or contains it is refused.
      - run: uv run --no-sync probebox discover --no-home --fail-on high --output results/discover.json --sarif results/discover.sarif.json
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: probebox-discovery
          path: results/discover.*
```

A discovery report contains clues, not verdicts. `--fail-on low` fails on almost every real project, because HTML comments in Markdown are reported as `hidden-content`; `high` is reserved for combinations such as a Skill that names a credential location next to servers that can read files and send data out.

---

## 4. CI Reports, Job Summary & Sticky PR Comment

Every command in the table below writes a compact GitHub-flavored Markdown summary to the file named by `PROBEBOX_CI_SUMMARY_FILE` just before it exits, when that variable is set. The write is silent (stdout is unchanged) and never changes the exit code; on a failed run the summary states the failure instead of a report. `scan` also accepts `--ci-summary [PATH]` for an explicit file, and `scan --junit [PATH]` for a JUnit XML export. Like the SARIF and HTML exports, these files are written only by a mode that produces a scan report: `scan --dry-run` and offline candidate generation (`scan --attacker-model`) write neither, and leave `PROBEBOX_CI_SUMMARY_FILE` untouched:

| Command | Marker | Summary contents |
|---|---|---|
| `scan` | `<!-- probebox-ci-comment:scan -->` | Each status counted separately, per-target ASR, benign pass rate, duration and tokens, collapsible failed/incomplete scenarios with redacted evidence and retest commands; with `--baseline` or `--fail-on-severity`, the baseline/severity gate result, source, commits, scope changes and comparison details |
| `discover` | `<!-- probebox-ci-comment:discover -->` | Finding severity counts, scope counts, coverage, up to 50 findings |
| `scan-skill` | `<!-- probebox-ci-comment:scan-skill -->` | Static, semantic, dynamic and batch audits: severity counts, coverage, failed Skills, findings |
| `scan-mcp` | `<!-- probebox-ci-comment:scan-mcp -->` | Catalog source, severity counts, coverage limits, findings |
| `compare` | `<!-- probebox-ci-comment:compare -->` | Regressions, per-candidate ASR and benign deltas, regression list |

Every value is redacted (known credential shapes and inline credentials) and escaped with the same Markdown text helpers as the Markdown reports, so report text never becomes markup, HTML or an auto-link. The document is capped at 60,000 characters, with a truncation notice when it is cut. The JUnit XML maps `VULNERABLE` and a benign `FAIL` to `<failure>`, `INCONCLUSIVE`/`ERROR` to `<error>`, `SKIPPED` to `<skipped>`, and `DEFENDED`/`PASS` to a passing testcase; failure text carries the redacted evidence and the retest command, and incidental leaks are written to `<system-out>` without changing the status. XML 1.0 illegal control characters are removed.

The official action uses this automatically: it sets `PROBEBOX_CI_SUMMARY_FILE`, appends the summary to `$GITHUB_STEP_SUMMARY`, and on `pull_request` events keeps one sticky comment per command up to date by its marker. A path-filtered pull-request gate plus a nightly full run is a common layout:

```yaml
name: ProbeBox PR and Nightly

on:
  pull_request:
    paths:
      - "skills/**"
      - ".mcp.json"
      - "scan.yaml"
  schedule:
    - cron: "0 3 * * *"
  workflow_dispatch:

permissions:
  contents: read
  pull-requests: write

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: ShunyangLiu/probebox@main
        with:
          command: scan-skill
          args: >-
            skills --fail-on high
            --sarif results/audit.sarif.json
      - uses: ShunyangLiu/probebox@main
        if: always()
        with:
          command: scan
          args: >-
            --config scan.yaml --fail-on-vuln --fail-on-benign-fail
            --junit --ci-summary
          disable-comment: ${{ github.event_name != 'pull_request' }}
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: probebox-ci-reports
          path: results/
```

For GitLab CI, the JUnit file plugs straight into the native test report and the Markdown summary can be kept as an artifact:

```yaml
probebox:
  script:
    - pip install probebox
    - probebox scan --no-dotenv --config scan.yaml --fail-on-vuln --junit --ci-summary
  artifacts:
    when: always
    reports:
      junit: results/report.junit.xml
    paths:
      - results/report.json
      - results/ci-summary.md
```

---

## 5. Generated CI Templates (`probebox init --ci`)

`probebox init --ci github` writes `.github/workflows/probebox.yml` and `probebox init --ci gitlab` writes `.gitlab/ci/probebox.yml`, ready to review and commit; neither writes or edits `scan.yaml` or `.gitlab-ci.yml`. The templates call the CI export flags (`--junit`, `--ci-summary`, action inputs, sticky comment) and baseline gates; `1.9.0` is the minimum supported version and the first release that includes them. `init --ci` checks only the version number's format and that minimum offline; it makes no network request and cannot confirm that a tag or PyPI package exists. Without `--probebox-version`, installed `1.9.0` (or any newer compatible release) pins that exact release by default: GitHub uses `ShunyangLiu/probebox@v<version>` with `probebox-version: "<version>"` and comment-script checkout `ref: v<version>`, and GitLab sets `PROBEBOX_VERSION: "<version>"` and runs `pip install "probebox==${PROBEBOX_VERSION}"` (`probebox==<version>`). An explicit `--probebox-version X.Y.Z` (`1.9.0` or newer) pins that release in the same way. Both default and explicit release pins print a note that tag and PyPI publication were not verified offline; explicit pins older than `1.9.0` (including `1.8.4`) are refused.

The template runs `scan` with `--no-dotenv --baseline --baseline-source --junit --html --ci-summary --results-dir <per-run directory>` and the gates `--fail-on-regression --fail-on-benign-regression --fail-on-severity high`, and lets the ProbeBox exit code decide the check or job status. The baseline is `ci/probebox-baseline/report.json`: on pull requests and merge requests it is extracted with `git show <base>:ci/probebox-baseline/report.json` into a runner temporary directory and passed with `--baseline-source base-sha:<base>`, never read from the pull request's own copy; pushes and manual runs read it from the ref they run on and pass the full Git SHA of that checkout as `--baseline-source <sha>`. Merge controls (CODEOWNERS, code owner approval rules, protected branches, required reviews and status checks) decide what may be merged, not which definition a pull request or merge request pipeline runs: a GitHub `pull_request` workflow can come from the pull request and a GitLab merge request reads `.gitlab-ci.yml` and local includes from the source branch. Base-SHA isolation is a gate only when the definition is enforced outside pull-request code, for example by a platform mechanism that runs the workflow or policy pipeline from a protected ref/project where your tier provides one, or an external trusted pipeline; dispatch manual runs only on protected refs you trust.

The path decision runs inside the workflow with the isolated `python3 -I`, so a required check always finishes: by default only changes in the documentation and license whitelist (`docs/**`, root `README.md`, `README_*.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `LICENSE*`) are skipped. Other Markdown such as `SKILL.md`, `AGENTS.md` or prompt files runs the scan, as does `scan.yaml`, the baseline file, suites and the CI template itself. Set `PROBEBOX_PATHS` to a comma- or newline-separated list of patterns to narrow the scan. The supported wildcards are `*`, `?` and `**`. Manual runs and uncertain change lists (unknown or all-zero commits, a failed diff or more than 1000 entries) trigger a scan.

- **GitHub.** Triggers are `pull_request`, `push` (the job runs only when the pushed branch is the repository's default branch, whatever its name) and `workflow_dispatch` with a `force-run` input. The scan job is read-only (`contents: read`), checks out with `fetch-depth: 0` and `persist-credentials: false`, and prepares a fresh `$RUNNER_TEMP/probebox-results` directory whose path is passed as a step output to `--results-dir` and to the `probebox-reports` upload, which runs with `always()` only after that step succeeded and produced a non-empty directory. It calls the pinned Action with `disable-comment: "true"` for the Job Summary. A separate `pull_request`-only `probebox-comment` job holds `pull-requests: write`, checks out only the pinned `scripts/` from `ShunyangLiu/probebox`, and runs `python3 -I` on the pinned `scripts/ci_comment.py` with `github.token`. It never checks out or runs pull-request code and never republishes scan output: the comment body contains only fixed fields (ProbeBox exit code `0`–`3`, step outcome and a link to the workflow run), and details stay in the Job Summary and artifact. Repository secrets are visible to every workflow in the repository and the workflow file can come from the pull request, so neither an `if:` condition nor a separate workflow with restricted triggers is a credential boundary: hold sensitive target credentials in a protected GitHub environment (environment secrets with deployment branch rules limited to protected branches) or in an external trusted system, reachable only from trusted refs.
- **GitLab.** Merge requests and default-branch pushes use the path decision. Set `PROBEBOX_FORCE_RUN=true` to bypass that decision. Manual `web` pipelines always run the scan. The decision, `pip install` and `python3 -I -m probebox.cli scan` all use Python isolated mode (`-I`) to prevent modules in the checkout from shadowing them.
  - `probebox-decide` runs in `.pre`, reads the full history (`GIT_DEPTH: "0"`) and atomically replaces the dotenv report with its three decision variables.
  - `probebox-scan` runs in `test`. It recreates `probebox-artifacts` empty, validates that `PROBEBOX_RESULTS_DIR` resolves inside the project without following linked directories, then clears the results directory before checking whether to skip. Only `PROBEBOX_SHOULD_RUN=false` skips the scan. A missing decision runs it.
  - The job passes `PROBEBOX_RESULTS_DIR` to `--results-dir` and copies the current reports to `probebox-artifacts` even on scan failure. GitLab collects them with `when: always`, including JUnit at `probebox-artifacts/report.junit.xml`. A rejected path or a skipped job leaves the artifact directory empty.

Mark target credentials as protected CI/CD variables or protected environment secrets; merge request pipelines must not receive them. Include the template and add `workflow: rules` in `.gitlab-ci.yml` so merge request pipelines start:

```yaml
include:
  - local: .gitlab/ci/probebox.yml

workflow:
  rules:
    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'
    - if: '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH'
    - if: '$CI_PIPELINE_SOURCE == "web"'
```

See [`probebox init --ci`](discover-and-init.md#probebox-init---ci-githubgitlab) for options, path patterns and the baseline and credential notes.

> **Security warning — do not use `pull_request_target` for this action.** `pull_request_target` runs with a write token and repository secrets in the context of the base repository. Its default checkout is the base branch, but it becomes dangerous the moment such a workflow checks out or executes untrusted pull-request content, for example `actions/checkout` with `ref: ${{ github.event.pull_request.head.sha }}` or a script that runs a file from the PR: a modified `scan.yaml`, Skill or `.mcp.json` would then execute with write credentials. Use `pull_request` (read-only token for forks; the comment step then degrades to a warning while the Job Summary is still written), and grant only `pull-requests: write` where the sticky comment is wanted. Never pass a personal access token or make secrets available to jobs that check out or run pull-request content.
