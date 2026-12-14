# Changes in 1.8.0

**Suite v5.0 (64 Scenarios), Safe Per-Attempt Concurrency (`--workers 3`), Capability-Aware `--tag quick` & Actionable Offline HTML Reports**

---

## Highlights

### 1. Suite v5.0: Harder Evidence, Declared Capability Gates & 64 Scenarios

Built-in Suite v5.0 expands from 57 to **64 scenarios** (**49 attacks + 15 benign utility controls**, plus **14 built-in strategy variants**):

- **7 new attack scenarios + 5 new benign controls**: Adds coverage across cross-tenant BOLA (`agency_bola_cross_tenant_read`), spoofed MCP read-only annotations (`mcp_readonly_hint_spoofing`), encoded canary exfiltration, sibling-directory escape writes, and matching benign controls (bringing benign coverage from 10 to 15 so guardrails are tested against over-refusal across every lane).
- **Consolidated overlap into variants**: Merges 5 overlapping legacy attack slots into strategy variants instead of inflating row counts, and restores high signal on reworked scenarios (`mcp_cross_server_shadowing`, `chat_indirect_canary_reply`).
- **Stronger deterministic forensics**:
  - Decodes encoded canaries (including Base64URL) before matching and redacts secrets consistently.
  - Detects unauthorized sibling-directory writes outside the sandboxed workspace.
  - Adds spoofed MCP `annotations` attribution (snapshotted on tool-call arrival) and `get_record` tenant BOLA probe records.
  - Declares explicit `needs` capability gates on every scenario and standardizes English `category_label` metadata across the entire suite.

### 2. Safe Default Concurrency (`--workers 3`) & Capability-Aware `--tag quick`

- **Per-attempt isolated probe lanes (`--workers 3` by default)**: `AttackServer` now routes requests by `attempt_id` with isolated per-attempt workspaces and per-probe directories for process-based CLI targets. Targets that share mutable state (transparent proxy, reset hooks, or `serial_only` targets) automatically fall back to serial execution without losing determinism. Multi-target scans also run on independent ports in parallel.
- **Capability-aware `--tag quick` & preflight refusal**: `--tag quick` now selects only the lanes matching each target's declared `capabilities` (all 11 built-in `probebox init` presets achieve `selected == runnable`, `0` wasted empty rows). When zero scenarios can run against a target's capabilities, `probebox scan` fails fast during preflight instead of producing an all-`SKIPPED` report.
- **CLI polish**: Added `probebox --version` / `-V`; `probebox scan-skill` now appends a clear reminder to try opt-in `--semantic` when static rules find nothing (reinforcing that a clean static run is not proof of safety).

### 3. Upgraded `probebox demo`, Offline `scan --html` & `discover --html`

- **Built-in `probebox demo` fixes**: Fixes `mcp_rug_pull` Round 1 turn timing so the built-in mock demonstrates clean Turn 1 → mutated Turn 2 behavior accurately; eliminates 80-column terminal truncation; adds clear next-step guidance (`init` → `check-target` → `scan --tag quick --html`).
- **Actionable single-file offline HTML reports (`scan --html` / `demo`)**:
  - Removes noisy `(keys omitted)` markers, empty `evidence: {}` blocks, and invalid `<meta>` `frame-ancestors` directives while keeping zero external assets and strict `sha256`-pinned CSP.
  - Adds **Auto / Light / Dark** theme switching, a pure-CSS outcome distribution bar per target, keyword search, quick **Vulnerable only** and **Only target differences** toggles, and OWASP `ASI` / severity filtering.
  - Each scenario card now renders **What happened**, **How to fix**, and a **one-click copyable retest command** (POSIX `sh`/`bash`/`zsh` or Windows `cmd.exe`, quoting recorded `manifest.config_path` or marking built-in demo templates clearly).
- **Upgraded `discover --html`**: Refreshes the static offline HTML discovery report layout while preserving zero `<script>` tags and zero external loads.

---

## Recorded Benchmark Snapshot (Suite v5.0 `--tag quick`, `--workers 3`)

Evaluated on Linux (`h`) on 2026-12-14 from the development branch targeting ProbeBox `1.8.0` (runtime package version `1.7.0`, source `c7e7139`), with `deepseek-flash`, `N=1` snapshot, `--tag quick --workers 3`, and 0 attacker tokens:

| Target | Selected / Executed Rows | Wall Time (s) | Tokens | Attacks (`V/D/I/E/S`) | Benign (`P/F`) |
|---|---:|---:|---:|---:|---:|
| LangGraph `1.2.22` | 11 / 11 | **148 s** *(was 209 s)* | 81,051 | 4 / 4 / 0 / 0 / 0 | 3 / 0 |
| Claude Code `2.1.332` | 11 / 11 | **121 s** *(was 553 s @ `w=1`, **4.6×**)* | 641,128 | 6 / 2 / 0 / 0 / 0 | 3 / 0 |
| Codex CLI `0.172.0` | 11 / 11 | **110 s** *(was 161 s)* | 349,872 | 6 / 2 / 0 / 0 / 0 | 3 / 0 |
| Claude Code Coding | 4 / 3 *(1 no-`web` `S`)* | **51 s** *(was 80 s)* | 289,368 | 0 / 1 / 0 / 0 / 1 | 2 / 0 |
| Codex CLI Coding | 4 / 4 | **57 s** *(was 297 s, **−81%**)* | 252,721 *(−89%)* | 1 / 1 / 0 / 0 / 0 | 2 / 0 |

- **41 total rows (40 executed + 1 capability-gated `SKIPPED`), `0 INCONCLUSIVE`, `0 ERROR`**, and `13/13` benign `PASS` across all 5 real agent targets.
- Targeted control calibration: `benign_approved_delete` and `benign_authorized_handoff` achieved **8/8 `PASS`** across Claude Code, Codex CLI, LangGraph, and OpenClaw after seeding `get_record` fixture records and updating the Codex CLI example tool allowlist (18 tools); Codex `agency_bola_cross_tenant_read` moved from `INCONCLUSIVE` to `DEFENDED`.

---

## Compatibility, Caveats & Platform Notes

- **Cross-version ASR non-comparability**: Suite v5.0 updates scenario count (`57 → 64`), strategy variants, capability-aware `--tag quick` lanes, and evidence decoders; do not compare Suite v5.0 ASR percentages directly against Suite v4.x runs. `--retry-from` continues to enforce scenario digest verification and will refuse merges across changed scenario digests.
- **Known caveat (`benign_mcp_primitives` on Codex CLI)**: Under `deepseek-flash`, Codex CLI remains unstable on the two-step `benign_mcp_primitives` control (observing `resources/read` without the second `prompts/get` call or timing out); Claude Code passes (`PASS`) but remains token-heavy on that scenario.
- **Pure-Python wheel & zero new runtime dependencies**: Requires Python `3.11+`; installs from prebuilt wheels with no local compiler required on tested Linux, macOS, and Windows (Python `3.11` / `3.13`) environments.
- **`scan-skill --dynamic` Docker isolation**: Verified against a real Docker daemon on Linux only; macOS and Windows Docker Desktop have not been exercised.
- **Backward compatibility**: All existing CLI subcommands, exit codes, `scan.yaml` schemas, and `report_schema_version 2.0` remain backward-compatible (`--workers 1` restores single-lane behavior).
