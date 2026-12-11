# Changes in 1.5.0

1.5.0 strengthens ProbeBox's **offline static security kernel**, unifies the **CLI user experience** across offline auditing commands, adds an official **read-only self-audit Skill** in the Git repository, and closes the **GitHub Action / pre-commit** CI loop — with **zero new runtime dependencies** and no change to the built-in Suite v4.1 (`51` scenarios).

- [Upgrading and compatibility](#upgrading-and-compatibility)
- [Offline Static Security Kernel](#offline-static-security-kernel)
- [Unified CLI UX, Batch `scan-skill` & Official Self-Audit Skill](#unified-cli-ux-batch-scan-skill--official-self-audit-skill)
- [CI / Action & Pre-Commit Closure](#ci--action--pre-commit-closure)
- [Calibrated Offline Static Benchmark Snapshot](#calibrated-offline-static-benchmark-snapshot)
- [Caveats](#caveats)

---

## Upgrading and compatibility

```bash
uv tool upgrade probebox
# Optional WebSocket target support:
pip install "probebox[ws]"
```

Python 3.11+ is still required. 1.5.0 adds **no new dependencies**; ProbeBox remains a pure-Python wheel on Linux, macOS and Windows.

- **Default output format on TTY vs pipes**: `probebox discover` and `probebox scan-skill` (static and `--semantic` modes) now default to `--format table` when stdout is an interactive TTY, and `--format json` when stdout is redirected or piped. Passing `--format {table,json,markdown,sarif}` explicitly always takes precedence, preserving machine-readable stdout in scripts and CI. (`scan-skill --dynamic` outputs JSON on stdout, supports `--sarif PATH` for file export, and rejects `--format sarif`, `--ignore-rule`, and non-`none` `--fail-on`; batch parent-directory scanning is supported in static mode only.)
- **Filtering & severity gates**: `discover` and `scan-skill` (static / `--semantic` modes; not `--dynamic`) share the `--fail-on {none,low,medium,high,critical}` exit gate (`gate.py`) and accept `--ignore-rule`: `discover` moves ignored findings into an auditable `suppressed` section, while `scan-skill` filters ignored rules before summarizing static/semantic/batch findings.
- **Suite v4.1 unchanged from `main @ d583d37`**: All 51 scenarios (41 attack + 10 benign, including the `--tag quick` shortlist added on `main` after the `v1.4.0` Suite v4.0 tag) and their scenario digests are unchanged from `main @ d583d37`.
- **`scan --attacker-model` hidden**: Still accepted for backwards compatibility, but hidden from `probebox scan --help` in favor of `--adaptive --adaptive-model`.

---

## Offline Static Security Kernel

- **Deeper Python AST & expanded text coverage (`src/probebox/skills/`)**:
  - Python static analysis now descends into function and class bodies (rather than inspecting only top-level module statements) and lifts the narrow 16 KiB / 192-token analysis cap that previously left longer Skill scripts unanalyzed.
  - Expands the three-mode shared text inspection whitelist (static, semantic slicer, and dynamic inventory) to cover `.js`, `.mjs`, `.ts`, `.ps1`, `.bat`, and `.cmd` consistently alongside existing prose/script/config extensions.
  - Flags unexpected hidden dotfiles and embedded binary files cleanly in coverage/findings instead of silently skipping them, and fixes broad HTML `<!--` false positives so benign comments no longer trigger `hidden-content`.
- **Calibrated severity-tiered `skill_rules.yaml`**:
  - Adds structured regex patterns and calibrated severities (`low` / `medium` / `high`) to `skill_rules.yaml`, covering reverse shells, decoded dynamic evaluation, download-and-execute one-liners, PowerShell remote/dynamic execution, persistence writes (`crontab`), and credential harvesting.
  - Reserves `high` (which triggers `--fail-on high`) for unambiguous high-confidence patterns (`shell-reverse-shell` and unshadowed `decoded-evaluation`, preserving `from builtins import eval/exec` as `high`), while keeping ambiguous installer one-liners (`curl | sh`, `iwr | iex`) and `crontab` writes as `medium` clues to prevent false positives on legitimate vendor installation docs.
- **Expanded `discover` static coverage**:
  - Reads referenced local hook scripts safely (symlink-refusing, bounded size) and scans `.claude/agents/*.md` and `.claude/commands/*.md` with the same offline static engine.

---

## Unified CLI UX, Batch `scan-skill` & Official Self-Audit Skill

- **Grouped `--help` and quick-start examples**:
  - Top-level `probebox --help` groups subcommands by workflow (**Quick Offline Audit**, **Dynamic Red-Team Scanning**, **MCP Proxy & Low-Level Components**) with 3 one-line copy-paste commands.
  - `probebox scan --help` organizes options into logical groups for faster onboarding.
- **Batch `probebox scan-skill` & unified formats**:
  - In offline static mode, `probebox scan-skill` accepts a single Skill directory, a direct `SKILL.md` file path, a `.zip` archive, or a parent directory containing multiple Skills (credential-like directory names are sanitized to stable placeholders across JSON, SARIF, and human-readable outputs).
  - `discover` and `scan-skill` (static / `--semantic`) support `--format {table,json,markdown,sarif}`, `--ignore-rule`, and shared `--fail-on` exit codes (`1` on finding at/above threshold, `3` on incomplete audit). (`--dynamic` outputs JSON on stdout and supports `--sarif PATH` file export, while rejecting `--format sarif`, `--ignore-rule`, and non-`none` `--fail-on`.)
  - Rich terminal tables strictly escape untrusted text (`rich.markup.escape`) and disable terminal hyperlinks to prevent ANSI/markup injection from hostile Skills or MCP definitions.
- **Official read-only self-audit Skill in the Git repository (`skills/probebox-audit/SKILL.md`)**:
  - Provided in the Git repository at [skills/probebox-audit/SKILL.md](../skills/probebox-audit/SKILL.md) (not packaged into the Python wheel/sdist), guiding an AI coding agent to audit a project directory and Skill folder read-only using `probebox discover --no-home --no-system --no-extensions` and `probebox scan-skill --fail-on high`.
  - Regression-tested to produce **0 findings** when audited by `probebox scan-skill` itself.

---

## CI / Action & Pre-Commit Closure

- **Composite GitHub Action self-test**: `.github/workflows/ci.yml` adds an `action-selftest` job exercising [action.yml](../action.yml) on positive runs and verifying fail-closed refusal on disallowed subcommands.
- **Offline pre-commit verification**: Verified [.pre-commit-hooks.yaml](../.pre-commit-hooks.yaml) (`probebox-discover` and `probebox-scan-skill`) end-to-end via `pre-commit try-repo`.

---

## Calibrated Offline Static Benchmark Snapshot

Calibrated offline (pure static `probebox scan-skill`, 0 network, 0 LLM tokens) on Linux across 750 unique external Skills: the 352-sample main benchmark (**SkillFortifyBench** 90 malicious / 90 benign + **ATR** 32 malicious / 68 benign + **SkillHarm FPP** 72 malicious) plus the full **ATR 498** corpus (32 malicious / 466 benign):

| Threshold | Baseline (`1.3.0`/`1.4.0`) — 352 Main | `1.5.0` — 352 Main | `1.5.0` — ATR Full 498 (32m / 466b) |
|---|---|---|---|
| `high` (`--fail-on high`) | TP 0 / FP 0 (no `high` rules) | **TP 8, FP 0 (0.0% FPR, 100% Precision)** | **TP 1, FP 0 (0.0% FPR)** |
| `>=medium` | TP 0 / FP 0 | TP 20, FP 7 (Recall 10.3%, Precision 74.1%, FPR 4.4%) | TP 2, FP 17 (FPR 3.6%) |
| `any` finding | TP 100, FP 100 (FPR **63.3%**, Precision 50.0%) | TP 65, FP 11 (FPR **7.0%**, Precision **85.5%**) | TP 9, FP 36 (FPR 7.7%) |

- On SkillFortifyBench (90 malicious / 90 benign), `any` FPR dropped from **100.0% → 0.0%** (Precision **100%**, TP 40), and `high` Precision is **100%** (7/0).
- On SkillHarm FPP (72 malicious), static detection rose from **0.0% → 22.2%** (16/72).
- Real Linux Docker acceptance for `scan-skill --dynamic` re-verified after the shared extension whitelist update: **8/8 isolation checks passed**, **7/7 bound source SHA-256 hashes matched**.

---

## Caveats

- **Offline static analysis still cannot clear a Skill.** Static rules catch explicit syntax and known patterns at 0 tokens and 0.0% `high` FPR on calibrated benign sets, but natural-language prompt injection and subtle semantic attacks still require `--semantic` (which reached 92.2% recall on decided samples, 85.6% overall counting incomplete as missed, with 100% precision on the same 352-sample benchmark) or manual review.
- **Dynamic Skill audit (`--dynamic`)** remains verified on Linux Docker only and has not yet been exercised on macOS or Windows Docker Desktop.
