# Changes in 1.6.1

1.6.1 is a focused hardening and release-quality patch on top of `1.6.0`: it closes the two known MCP boundary items documented in `1.6.0`, fixes PyPI README relative links, aligns HTML/CLI reference documentation, and corrects competitor and token-cost wording.

- [Upgrading and compatibility](#upgrading-and-compatibility)
- [MCP Security Boundary Hardening](#mcp-security-boundary-hardening)
- [Documentation & PyPI Packaging Polish](#documentation--pypi-packaging-polish)

---

## Upgrading and compatibility

```bash
uv tool upgrade probebox
# Optional WebSocket target support:
pip install "probebox[ws]"
```

Python 3.11+ is still required. 1.6.1 adds **no new runtime dependencies**, keeps **Suite v4.2 (`57` scenarios)** unchanged (all scenario digests are byte-identical to `1.6.0`), and remains backward-compatible with hand-written `proxy-mcp` policy files that omit `expected_upstream_digest`.

---

## MCP Security Boundary Hardening

- **`probebox scan-mcp --approve-path` rejects `//`-prefixed inputs**:
  - Previously, legacy SSE `--approve-path` values starting with `//` (such as `//messages/`) were parsed by URL libraries as host-bearing references whose path collapsed to `/` in the allowlist.
  - `scan-mcp` now explicitly rejects any `--approve-path` starting with `//` (raising `ValueError` / exiting `2`), accepting only same-origin single-slash paths such as `/messages`.
- **`probebox proxy-mcp --export-policy-from` runtime local-endpoint identity pinning**:
  - Adds a policy-independent local upstream identity digest (`compute_upstream_identity_digest`), covering `transport`, resolved non-secret command/arguments digest, normalized `cwd`, sanitized `url` base, and sorted `env`/`header` key names (never secret values, timeouts, or proxy `mode`; stdio commands whose arguments embed secret environment variables cannot be pinned automatically and remain `None` for manual review).
  - `proxy-mcp` records `upstream_digest` on every JSONL audit event.
  - `--export-policy-from` verifies a valid 64-character lowercase hex `upstream_digest` from the `observe` log and writes `expected_upstream_digest` as an enforced field **only** when the log uniquely resolves to a single valid upstream identity; for legacy logs, missing/malformed/unpinnable digests, or logs mixing multiple local identities under the same server name, it emits a manual-review draft with an empty `allowed_tools` list and omits `expected_upstream_digest`.
  - At runtime in `audit_readonly`, when `expected_upstream_digest` is set, calls against a different local upstream endpoint (even one announcing the same `serverInfo.name`) are refused fail-closed with `upstream_identity_mismatch`. Existing hand-written policies without `expected_upstream_digest` continue to work unchanged.

---

## Documentation & PyPI Packaging Polish

- **PyPI README links**: converts all 33 relative links in `README.md` and `README_zh.md` to absolute GitHub URLs so every documentation, example, license, and cross-language link resolves cleanly on PyPI.
- **HTML & CLI reference alignment**: updates `docs/cli-and-ci.md` and `docs/report-schema.md` to reflect that `scan --html` uses one CSP `sha256`-pinned inline script (zero external resource links/loads, while `compare --html` and `discover --html` remain zero-script static HTML), adds `probebox scan-mcp` to the CLI subcommands and exit-code tables, and documents `expected_upstream_digest` and `--export-policy-from` in `docs/proxy-policy.md`.
- **Competitor table & token wording**: updates the Promptfoo MCP row in `README.md` / `README_zh.md` to accurately reflect Promptfoo's built-in MCP red-team plugin and MCP provider, clarifies which ProbeBox modes need no model API key vs. target-only tokens vs. opt-in `--semantic`/`--adaptive` LLM modes, and keeps explicit documentation that `scan-skill --dynamic` Docker verification is Linux-only.
