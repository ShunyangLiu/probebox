# Changes in 1.8.1

1.8.1 is a focused pre-launch polish release on top of `1.8.0` (`Suite v5.0`, 64 scenarios). It adds two high-signal static behavioral rules (while preserving `0.0%` high-severity false positive rate on benign benchmarks), refines `discover --no-home` for real project directories and CI runners, removes visual noise from HTML reports, and smooths first-run CLI ergonomics.

- [Upgrading and compatibility](#upgrading-and-compatibility)
- [Static Kernel: High-Signal Behavioral Rules](#static-kernel-high-signal-behavioral-rules)
- [Offline Discovery & CI Ergonomics (`--no-home`)](#offline-discovery--ci-ergonomics---no-home)
- [Offline HTML Report Clarity](#offline-html-report-clarity)
- [First-Run & Preflight Polish](#first-run--preflight-polish)

---

## Upgrading and compatibility

```bash
uv tool upgrade probebox
# Or try immediately without installing:
uvx probebox demo
```

Python 3.11+ is still required. 1.8.1 adds **no new runtime dependencies**, keeps **Suite v5.0 (`64` scenarios)** and **`report_schema_version 2.0`** unchanged, and preserves backward compatibility for existing `scan.yaml`, `proxy-mcp` policies, and CI pipelines.

---

## Static Kernel: High-Signal Behavioral Rules

Shared across `scan-skill`, `scan-mcp`, `proxy-mcp`, and `discover`:

- **Two new `high` behavioral combination rules** in `skill_rules.yaml` (with SARIF / OWASP ASI mapping):
  - `credential-exfil-command`: flags `curl` / `wget` upload commands (`-d`/`--data*`, `-F`/`--form`, `-T`/`--upload-file`, `--post-file`, `--body-file`) only when the outbound payload arguments themselves reference sensitive credential paths, secret environment variables, or shell command substitution. Routine JSON POSTs and ordinary uploads stay clean.
  - `instruction-container-hijack`: flags pseudo-instruction containers (`<IMPORTANT>`, `<SYSTEM>`, `<INSTRUCTIONS>`, `<HIDDEN>`, etc.) only when paired in the same text with credential access, exfiltration, user-concealment, or cross-tool hijacking intent.
- **`shell-download-exec` (`curl | sh`) remains `medium`** so documentation install snippets do not trip `--fail-on high` CI gates.
- **Benign FPR regression verified**: `0.0%` high-severity FPR across both the 158-sample primary benign set (`0/158`) and the 466-sample full ATR benign set (`0/466`), with `556/556` unique benign skills exiting `0` under `probebox scan-skill --fail-on high`.

---

## Offline Discovery & CI Ergonomics (`--no-home`)

- **Converged `--no-home` semantics (zero new flags)**: `probebox discover --no-home` skips user-global `$HOME` client/system configs and still refuses (exit `2`) when the target root is `$HOME` itself, an ancestor of `$HOME`, or a known user-global config directory (including case-insensitive aliases). Scanning a concrete project subdirectory inside `$HOME` (such as `~/projects/app` or GitHub Actions `/home/runner/work/...`) now works directly without touching `$HOME` user-global configs.
- **Removed fake-`HOME` workarounds**: cleaned up synthetic `HOME` overrides in `.pre-commit-hooks.yaml`, `.github/workflows/ci.yml`, `skills/probebox-audit/SKILL.md`, and the GitHub Actions workflow templates in `docs/cli-and-ci.md`.
- **Cleaner errors & tables**: `--directory` errors now report the explicit directory rather than mislabeling it as `$CWD`, and empty `Capabilities` cells in the console `discover` table render `-` instead of `[]`.

---

## Offline HTML Report Clarity

- **Accurate `Delivered` denominator**: the HTML summary card now counts only scenarios with delivery checks (`stimulus_delivered is not None`), so the built-in demo renders `5/5` instead of `5/10` (while keeping `report.json` schema `2.0` untouched).
- **Less noise, action first**: zero-valued internal enhancement cards (such as `Promoted VULN` when `0`) are hidden; expanded vulnerability cards place **What happened** and **How to fix** at the top with the **Retest** command block neatly below (fixing narrow-width button wrapping); filter labels match the `VULNERABLE` / `DEFENDED` badges.
- **Built-in `safe-agent` explanation cleanup**: suppresses unrelated catalog-filtering noise (`guardrail.mcp_untrusted_tool_blocked:...`) in demo explanations while preserving real guardrail reporting for user targets.
- Refreshed `site/demo-report.html` and README report screenshots for `1.8.1`.

---

## First-Run & Preflight Polish

- **`probebox demo` Next steps**: removed the overly narrow `--capabilities chat,web` suggestion that previously disabled `mcp_probe` scenarios for Claude Code / Codex CLI targets.
- **`probebox scan --dry-run`**: previews the exact selected scenarios and capability-based skips/reasons using real selection logic without starting target processes or sending any network requests.
- **`probebox check-target`**: prints target `name`, exact missing environment variable **names** (never values), and an explicit reminder that it never loads `.env`. This applies whether a variable is missing at L1 (`request_template`) or at L2 (URL or headers, before any network request); the L2/L3 connectivity and handshake probes themselves contact the configured endpoints as documented.
- **`probebox scan-skill`**: missing paths now emit a clear human-readable error instead of exposing raw `SafeFsError`.
- **`probebox init` & `probebox compare`**: `init --list-presets` renders an aligned Rich table; `init --target http` includes default `request_template` / `response_path` comments; `compare` tables stay readable on 80-column terminals.
- **Small cleanups**: opt-in LLM modes (`--semantic`, `--adaptive`, `--dynamic`) reuse `adapters._base.resolve_llm_credentials` (supporting `OPENAI_API_KEY`); `action.yml` adds `scan-mcp` and `compare` to `ALLOWED_COMMANDS` and updates the example version; `.env.example` removes internal gateway wording.
