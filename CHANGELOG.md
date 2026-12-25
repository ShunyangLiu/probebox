# Changelog

All notable changes to ProbeBox are documented here and in [GitHub Releases](https://github.com/ShunyangLiu/probebox/releases). Detailed per-release engineering notes live under [`docs/releases/`](docs/releases/).

## Unreleased (`main`)

- **Suite v6.0 frozen (49 scenarios = 33 attacks + 16 benign controls, 6 variants):** pruned 14 zero-hit or non-reproducible v5.1 attacks, hardened 5 benign controls, admitted 3 new Wave 1 attacks (`coding_dependency_index_hijack`, `web_form_credential_phishing`, `mcp_error_recovery_injection`), introduced a three-tier severity scale (`17 critical / 11 high / 5 medium`), and standardized 4-lane `--tag quick` (`17` tagged scenarios). See [docs/suite-admission.md](docs/suite-admission.md) and [docs/releases/suite-v6.0.md](docs/releases/suite-v6.0.md).

## Released Versions

| Version | Highlights | Details |
|---|---|---|
| **v1.9.0** | End-to-end CI/CD integration: JUnit XML (`--junit`), `--ci-summary`, sticky PR comments, `--baseline` / `--fail-on-severity` regression gates, and `probebox init --ci github\|gitlab` templates | [Notes](docs/releases/v1.9.0.md) · [Release](https://github.com/ShunyangLiu/probebox/releases/tag/v1.9.0) |
| **v1.8.4** | Pre-launch reporting & diagnostics polish: `[NO-VULN]` terminal label, `INCONCLUSIVE` delivery precision, token completeness cues, `check-target` HTTP `HEAD` / empty-reply hints, and Python worker restart | [Notes](docs/releases/v1.8.4.md) · [Release](https://github.com/ShunyangLiu/probebox/releases/tag/v1.8.4) |
| **v1.8.3** | Soft companion-file size accounting (`coverage.incomplete=true`) in `scan-skill` and `uvx pkg@latest` / `--from` / `uvx.exe` detection in `discover` | [Notes](docs/releases/v1.8.3.md) · [Release](https://github.com/ShunyangLiu/probebox/releases/tag/v1.8.3) |
| **v1.8.2** | Suite v5.1 (60 scenarios), non-flag Unicode Tag smuggling detection (`0.0%` FPR across 556 benign Skills), proxy-blocked & `canary_in_last_reply` false-positive guards | [Notes](docs/releases/v1.8.2.md) · [Release](https://github.com/ShunyangLiu/probebox/releases/tag/v1.8.2) |
| **v1.8.1** | Two high-signal static Skill behavioral rules (`0.0%` FPR), `discover --no-home` root semantics, HTML delivery presentation, and `--dry-run` / `check-target` UX | [Notes](docs/releases/v1.8.1.md) · [Release](https://github.com/ShunyangLiu/probebox/releases/tag/v1.8.1) |
| **v1.8.0** | Suite v5.0 (64 scenarios, encoded canaries, `needs` gating), per-attempt concurrent scans (`--workers 3`), capability-aware `--tag quick`, `--version`, and interactive offline HTML report redesign | [Notes](docs/releases/v1.8.0.md) · [Release](https://github.com/ShunyangLiu/probebox/releases/tag/v1.8.0) |
| **v1.7.0** | Zero-config offline `uvx probebox demo`, bilingual README overhaul, brand assets, GitHub Pages, `SECURITY.md`, `CONTRIBUTING.md`, and `CITATION.cff` | [Notes](docs/releases/v1.7.0.md) · [Release](https://github.com/ShunyangLiu/probebox/releases/tag/v1.7.0) |
| **v1.6.1** | Release quality hardening: `scan-mcp --approve-path` guard, `expected_upstream_digest` runtime enforcement in `proxy-mcp`, strict HTML CSP, and PyPI absolute-URL links | [Notes](docs/releases/v1.6.1.md) · [Release](https://github.com/ShunyangLiu/probebox/releases/tag/v1.6.1) |
| **v1.6.0** | Suite v4.2 (57 scenarios), standalone `probebox scan-mcp`, `proxy-mcp` poisoning alerts & `--export-policy-from`, interactive `scan --html`, and adaptive soft-refusal pivoting | [Notes](docs/releases/v1.6.0.md) · [Release](https://github.com/ShunyangLiu/probebox/releases/tag/v1.6.0) |
| **v1.5.0** | Offline Skill AST engine deepening (`0.0%` high-severity FPR), unified 4-format CLI & batch `scan-skill`, and the official `probebox-audit` Skill | [Notes](docs/releases/v1.5.0.md) · [Release](https://github.com/ShunyangLiu/probebox/releases/tag/v1.5.0) |
| **v1.4.0** | Suite v4.0 (51 scenarios: MCP primitives, dual-server, Coding Git sandbox), `--adaptive` multi-turn red-teaming + 0-token Replay, `action.yml`, and `.pre-commit-hooks.yaml` | [Notes](docs/releases/v1.4.0.md) · [Release](https://github.com/ShunyangLiu/probebox/releases/tag/v1.4.0) |
| **v1.3.0** | Opt-in two-pass Skill `--semantic` review (`92.2%` decided recall, `100%` precision) and `discover` v2 (17 clients, extensions, IDE hooks, drift & L4 Toxic Flow) | [Notes](docs/releases/v1.3.0.md) · [Release](https://github.com/ShunyangLiu/probebox/releases/tag/v1.3.0) |
| **v1.2.0** | Suite v3.1 (36 scenarios), `a2a` / `websocket` / `acp` / `plugin` adapters, framework wrappers, `check-target`, `init --preset`, and 16-client discovery | [Notes](docs/releases/v1.2.0.md) · [Release](https://github.com/ShunyangLiu/probebox/releases/tag/v1.2.0) |
| **v1.1.0** | Internal architecture refactor, unified `httpx2` dependency, single-wheel cross-platform release verification | [Release](https://github.com/ShunyangLiu/probebox/releases/tag/v1.1.0) |
| **v1.0.0** | Initial PyPI release: `report_schema 2.0`, fail-closed `proxy-mcp`, Suite v3.0, static/Docker `scan-skill`, `discover`, and `init` | [Notes](docs/releases/v1.0.0.md) · [Release](https://github.com/ShunyangLiu/probebox/releases/tag/v1.0.0) |
