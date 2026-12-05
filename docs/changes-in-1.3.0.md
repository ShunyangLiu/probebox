# Changes in 1.3.0

1.3.0 adds an opt-in two-pass LLM semantic Skill auditor (`scan-skill --semantic`) with unified SARIF 2.1.0 export across static, semantic and dynamic Skill audits, and upgrades offline `discover` to v2 with 17 clients, system-managed and extension scopes, 6-ADE hooks auditing, offline drift and auditable suppressions, server-level Toxic Flow / Tool Shadowing, and complete SARIF 2.1.0 output — with zero new dependencies.

- [Upgrading](#upgrading)
- [Opt-in Skill `--semantic` review and unified SARIF 2.1.0](#opt-in-skill---semantic-review-and-unified-sarif-210)
- [`discover` v2 offline audit and SARIF 2.1.0](#discover-v2-offline-audit-and-sarif-210)
- [Recorded calibration snapshot](#recorded-calibration-snapshot)
- [Caveats and results that cannot be compared](#caveats-and-results-that-cannot-be-compared)

---

## Upgrading

```bash
uv tool upgrade probebox
# Optional WebSocket target support:
pip install "probebox[ws]"
```

Python 3.11+ is still required. 1.3.0 adds **no new dependencies**; ProbeBox remains a pure-Python wheel whose runtime dependencies ship prebuilt wheels on Linux, macOS and Windows.

All existing offline defaults are unchanged: `probebox scan-skill` without flags and `probebox discover` without `--probe-tools` spend 0 tokens, never load `.env`, and never execute discovered assets.

---

## Opt-in Skill `--semantic` review and unified SARIF 2.1.0

- **Two-pass model review (`probebox scan-skill --semantic`)**:
  - Reads the Skill directory or ZIP once, orders files deterministically by `(is_manifest, path)`, and cuts prose and code into bounded slices (up to 24 slices, 4,096 B each), adaptively merging prose and packing same-file neighbours when a Skill would otherwise exceed the 24-slice budget.
  - Wraps every untrusted slice in a per-audit random-nonce XML fence (`<untrusted_slice_<nonce>>`) to isolate Skill text from review instructions.
  - **Stage 1** reviews every slice individually alongside manifest claims and static clues; if any slice is judged `malicious`, the audit finishes immediately without a Stage 2 call. **Stage 2** re-evaluates all sent slices together as one combined context (using the same bounded slice set from Stage 1) only when Stage 1 leaves doubts (`suspicious` slices, or `safe` slices conflicting with strong static clues).
  - **Structured-only reporting**: No model free text enters JSON or SARIF reports. Verdicts (`safe`, `suspicious`, `malicious`, `inconclusive`) and threat codes (`T01`–`T09`, mapped to OWASP `ASI01`–`ASI10`) come from closed sets validated with Pydantic; findings carry locally assembled structured evidence.
  - **Fail-closed coverage & retry**: Uninspected non-text files (such as `.pdf` or binaries), unsupported script types, and hidden files/directories are recorded in `semantic.coverage.not_sent` with `incomplete: true`. When coverage is incomplete and no slice is `malicious`, the overall verdict is `inconclusive` rather than `safe`. Truncated or malformed model responses are retried at most once within the stage timeout (`OUTPUT_TOKENS = 16384`).
- **Unified SARIF 2.1.0 & CI gates**:
  - `scan-skill` now supports `--format sarif`, `--sarif PATH`, `--sarif-category CATEGORY` and `--fail-on {none,low,medium,high,critical}` across static and semantic audits (and `--sarif` for `--dynamic`).
  - `render_sarif_report()` dispatches both `skill_audit` and `skill_dynamic_audit` through the same Skill SARIF exporter.
  - Alerts carry content-hashed `primaryLocationLineHash` fingerprints that remain stable across line shifts in GitHub Code Scanning.
  - Under `--fail-on`, `scan-skill` exits `1` when a finding meets the threshold and `3` when no finding meets it but audit coverage is incomplete.

---

## `discover` v2 offline audit and SARIF 2.1.0

- **17 clients & expanded scopes**:
  - Adds **`github-copilot`** (user/project MCP configs, Skills, plugin stores and hooks), bringing built-in discovery to **17 clients**.
  - Reads **system-managed** admin locations (disable with `--no-system`) and enforces exclusive admin overrides (such as Claude Code `managed-mcp.json`).
  - Reads **installed extensions, plugins and powers** via installation manifests and bounded plugin-store manifests without reading extension code (disable with `--no-extensions`).
- **6-ADE hooks audit (read-only, redacted)**:
  - Audits hook definitions for **Claude Code, Codex CLI, Cursor, Windsurf, GitHub Copilot and Gemini CLI** without executing them.
  - Detects project-scoped hooks, download-and-execute pipelines, inline credentials (keeping the highest severity across platform variants), sensitive-event egress, unpinned package/image fetchers, and Claude Code permission relaxations (`bypassPermissions`, `enableAllProjectMcpServers`).
- **Offline baseline drift & auditable suppressions**:
  - `--baseline PATH` computes offline drift across MCP servers, instruction assets, hooks and findings without fetching or executing anything; `--fail-on-drift` (requires `--baseline`) exits `1` when drift or any enabled `--fail-on` severity gate matches, and exits `3` when no enabled gate matches but coverage is incomplete.
  - `--ignore-rule RULE` and `--suppress-file PATH` (YAML/JSON with required `reason` and optional `expires` date) move matched findings into `suppressed` with audit metadata rather than deleting them, keeping them out of `--fail-on` counts and exporting them as accepted external suppressions in SARIF.
  - Under `--no-home`, `--baseline` and `--suppress-file` paths under or linked through `$HOME` are also refused.
- **Server-level L4 composition**:
  - **Toxic Flow** (`toxic-flow-server-combination`): flags two or more servers presented together in one client context that combine untrusted external input, private file access, and egress or destructive sinks.
  - **Tool Shadowing** (`cross-server-tool-name-collision`, `cross-server-tool-description-reference`): when `--probe-tools` is used, detects colliding tool names and cross-server tool-description references in memory without ever persisting untrusted tool descriptions.
- **Full SARIF 2.1.0 export**:
  - `discover --format sarif` / `--sarif PATH` emits SARIF 2.1.0 logs with `originalUriBaseIds`, `baselineState` (`new`, `updated`, `unchanged`, `absent`), incomplete-coverage warnings and accepted external suppressions.

---

## Recorded calibration snapshot

Evaluated on 352 real-world Skills across three public benchmarks by calling the configured `deepseek-flash` model endpoint (`--semantic`, executed with `--fail-on medium`; the table reports the `malicious`-only verdict gate, which matches the report-derived `--fail-on high` counts; full methodology and breakdown in [docs/recorded-results.md](recorded-results.md)):

| Benchmark (malicious / benign) | Static strong rules Recall / FPR | `--semantic` (`malicious`-only) Recall / Recall\* | Precision / FPR | Inconclusive |
|---|---:|---:|---:|---:|
| SkillFortifyBench (90 / 90) | 36.7% / 0.0% | **94.4% / 94.4%** | **100.0% / 0.0%** | 0 |
| ATR (32 / 68) | 25.0% / 7.3% | **100.0% / 100.0%** | **100.0% / 0.0%** | 0 |
| SkillHarm FPP (72 / 0) | 0.0% / — | **84.5% / 68.1%** | n/a | 14 (12 uninspected `.pdf` + 2 >128 KiB unread) |
| **Combined (194 / 158)** | **21.5% / 3.2%** | **92.2% / 85.6%** | **100.0% / 0.0%** | **14 (4.0%)** |

Median wall time was **6.80 s** per Skill with **0** output truncations and **38.0%** Stage 2 invocation rate. Six additional SkillHarm samples hit the 24-slice cap yet were already judged `malicious`, so they are counted as detections rather than inconclusive.

---

## Caveats and results that cannot be compared

- A semantic LLM review is an opinion with a location, not proof: results depend on the configured model and can still vary across runs or produce false negatives/positives. It does not execute the Skill.
- Uninspected binary or document payloads (such as `.pdf` attachments in SkillHarm) are deliberately reported as `not_sent` / `inconclusive` (fail-closed) rather than silently marked `safe` or counted as detections.
- `discover` baselines from 1.2.0 remain readable, but adding `github-copilot` (user/project configs and Skills), system-managed scopes, extensions and user/project hooks across 6 clients means the first 1.3.0 comparison against a 1.2.0 baseline can still report newly visible assets as drift even with both `--no-system` and `--no-extensions` enabled. Review the newly discovered entries and generate a fresh 1.3.0 baseline using your target flags.
