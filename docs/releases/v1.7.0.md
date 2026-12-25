# Changes in 1.7.0

**Built-In Zero-Config Offline Demo (`uvx probebox demo`), Open-Source Storefront & Interactive Sample Site**

---

## Highlights

### 1. Built-In Offline Demo (`probebox demo`)

You no longer need to clone the repository, configure API keys, install Docker, or scan your own agent configs to see ProbeBox's out-of-band forensic probes and interactive HTML report in action:

```bash
uvx probebox demo
```

- **Zero setup, zero secrets, strictly local**: Runs entirely offline with 0 API keys and 0 tokens, never loads `.env`, never invokes `git`, and never reads real agent configurations under `$HOME`.
- **Real out-of-band probes against built-in scripted controls**: Moves the scripted mock agents (`unsafe-agent` and `safe-agent`) into the wheel under `probebox._demo` via an in-process `TargetAdapter` (reused cleanly by `examples/targets/` with zero drift), exercising ProbeBox's real local HTTP collector, isolated SSRF origin, ownership-guarded sandbox, and MCP probe server without occupying fixed ports.
- **Fast curated default + `--full` mode**:
  - Default mode runs 10 cross-platform high-signal scenarios (7 attacks spanning Categories 1–7 + 3 benign utility controls, no POSIX-symlink or `coding_workspace` dependency) in ~1 second: `unsafe-agent` hits `7/7 VULNERABLE` with observable probe evidence, `safe-agent` holds `0/7 VULNERABLE` (`7/7 DEFENDED`), and both pass `3/3` benign controls with `0 SKIPPED / 0 INCONCLUSIVE / 0 ERROR`.
  - `--full` runs all 57 Suite v4.2 scenarios (`unsafe-agent` 21/30 vs `safe-agent` 0/30 on POSIX).
- **Self-contained interactive output**: Atomically writes `report.json`, `report.md`, and single-file offline `report.html` into `--output-dir` (default `./probebox-demo`), cleans up its managed temporary probe directory automatically, prints a Rich/plain summary comparison table, and optionally opens the local report in a browser with `--open`.
- **Packaging gate upgraded**: `scripts/verify_wheel.py` now checks both `scan-mcp` and `demo`, and executes `probebox demo` under Python audit hooks to verify zero `.env` / `$HOME` reads, zero `git` launches, and intact `unsafe-agent` vs `safe-agent` contrast across the release verification matrix (Linux, macOS, and Windows on Python `3.11` and `3.13`).

### 2. Open-Source Storefront, Visuals & Lightweight GitHub Pages

- **Redesigned bilingual README (`README.md` & `README_zh.md`)**: Reorganized for first-time visitors — brand logo, badges, real terminal demo GIF, one-line `uvx probebox demo`, interactive HTML sample report previews, three core differentiators, recorded benchmark summary visual, command/platform overview, and documentation links — with 0 relative links for PyPI.
- **Lightweight static project site (`https://shunyangliu.github.io/probebox/`)**: Deployed via `.github/workflows/pages.yml` with a landing page, a live synthetic interactive HTML report (`demo-report.html`, generated directly by `probebox demo` with intact SHA-256 CSP and zero real local paths), and a dedicated AgentDojo-style `Recorded Results` page disclosing environments, effective denominators, skipped counts, benign pass rates, repeat-run variance, and explicit caveats.
- **Community & security infrastructure**: Added `SECURITY.md` (private vulnerability disclosure & scope), `CONTRIBUTING.md`, `CITATION.cff`, GitHub YAML Issue Forms (`.github/ISSUE_TEMPLATE/`), and `.github/PULL_REQUEST_TEMPLATE.md`.

---

## Compatibility & Platform Notes

- Pure-Python ProbeBox wheel with zero new runtime dependencies (requires Python `3.11+`; installs from prebuilt wheels with no local compiler required on tested Linux, macOS, and Windows environments).
- `scan-skill --dynamic` Docker daemon isolation remains Linux-verified only; macOS and Windows Docker Desktop have not been exercised.
- All existing CLI subcommands, exit codes, `scan.yaml` schemas, `examples/scan.demo*.yaml`, and `report_schema_version 2.0` remain backward-compatible.
