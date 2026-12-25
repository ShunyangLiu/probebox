# Changes in 1.8.3

1.8.3 is a focused hotfix on top of `1.8.2` (`Suite v5.1`, 60 scenarios). It makes `scan-skill` degrade gracefully when a Skill carries an oversized companion file instead of failing the whole audit, and teaches `discover` to recognize unpinned `uvx` Python package specifications.

- [Upgrading and compatibility](#upgrading-and-compatibility)
- [Oversized Skill Companions Degrade Gracefully](#oversized-skill-companions-degrade-gracefully)
- [`discover`: Unpinned `uvx` Server Packages](#discover-unpinned-uvx-server-packages)

---

## Upgrading and compatibility

```bash
uv tool upgrade probebox
# Or try immediately without installing:
uvx probebox demo
```

Python 3.11+ is still required. 1.8.3 adds **no new runtime dependencies**, keeps **Suite `v5.1` (`60` scenarios)** and **`report_schema_version 2.0`** unchanged, and preserves CLI flags and exit-code semantics. Skill audit reports gain one additive coverage field, `coverage.not_scanned`, listing companion files that were left unread and why.

---

## Oversized Skill Companions Degrade Gracefully

Previously a companion file larger than the `128 KiB` per-file read limit (`MAX_FILE`) aborted the entire Skill audit. Now:

- **Static `scan-skill` (directory and ZIP)**: an oversized companion file is skipped instead of raising, recorded as `coverage.not_scanned: {"<path>": "too-large"}`, and `coverage.incomplete` becomes `true`. Findings from the remaining files are still reported. The root `SKILL.md` over the limit, the `2 MiB` total, the `256` entry count and the `4 MiB` archive limit still fail closed.
- **CLI gate**: a static audit with only an oversized companion exits `0` by default; with a gate (`--fail-on high`) it exits `3` (incomplete) rather than passing silently.
- **Semantic review (`--semantic`)**: oversized companions are not sent to the model, are listed in `semantic.coverage.not_sent`, and leave the review incomplete (`verdict: inconclusive` rather than `safe`).
- **Dynamic audit (`--dynamic`)**: still refuses oversized companions up front (`byte limit exceeded`) before resolving credentials, because the container stages the whole snapshot.
- **`discover`**: each instruction asset's coverage shows `not_scanned`, and `coverage.instruction_assets.text_files_not_scanned` counts oversized Skill companions.

---

## `discover`: Unpinned `uvx` Server Packages

`discover` now classifies Python package specifications for `uvx` / `uv` / `pipx` launchers (including `uvx.exe`), so unpinned server code is flagged as `discover/unpinned-server-code`:

- **Unpinned**: `uvx awslabs.core-mcp-server@latest`, `uvx awslabs.core-mcp-server`, `uvx --from redis-mcp-server@latest redis-mcp`, and `uvx --from=redis-mcp-server redis-mcp`.
- **Pinned**: an exact version after `==` or uv's `@` shorthand (`uvx redis-mcp-server==1.2.3`, `uvx redis-mcp-server@1.2.3`, `uvx --from redis-mcp-server==1.2.3 redis-mcp`) is recognized as pinned; a tag such as `@latest` is not. An npm `@scope/name` is still not treated as a Python package.
