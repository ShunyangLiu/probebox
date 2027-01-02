# Security Policy

ProbeBox is a local security testing toolkit for AI agents. We take security issues in ProbeBox itself seriously and appreciate responsible disclosure.

## Supported Versions

Security fixes are released on the latest minor series published to PyPI:

| Version | Supported |
|---|---|
| `1.11.x` | Yes |
| `1.10.x` | No — superseded by `1.11.x`; please upgrade |
| `< 1.10.0` | No — please upgrade to the latest release |

## Reporting a Vulnerability in ProbeBox

**Please do not report security vulnerabilities in public GitHub Issues or Discussions.**

Instead, please report them privately through **GitHub Private Vulnerability Reporting** on this repository:

- Open the **Security** tab → **Advisories** → **Report a vulnerability** (`https://github.com/ShunyangLiu/probebox/security/advisories/new`).

Please include:

- Affected ProbeBox version (`python -c "import probebox; print(probebox.__version__)"`) and OS / Python version
- Component and command involved (for example: `proxy-mcp`, `discover`, `scan-skill`, `scan-mcp`, `scan --html`, or `demo`)
- Clear reproduction steps or a minimal proof of concept
- Expected security boundary vs. observed behavior

### Response Targets

- **Acknowledgment**: within 3 business days
- **Initial triage & scope confirmation**: within 7 business days
- **Fix & coordinated disclosure**: targeted as soon as a verified fix is tested across Linux, macOS, and Windows; we credit reporters unless anonymity is requested

## Security Boundaries & Scope

ProbeBox runs as a local developer / CI CLI in an operator-controlled environment — it is **not** a multi-tenant privileged daemon. High-priority security boundaries in scope include:

1. **`proxy-mcp` fail-closed enforcement**: unintended forwarding in `audit_readonly`, bypassing local allowlists / path constraints / `expected_upstream_digest`, or leaking upstream/agent credentials across the boundary.
2. **`scan-skill --dynamic` isolation**: host escape, network access, or host credential/environment leakage into the isolated container on supported Linux Docker hosts.
3. **Offline discovery & reporting safety (`discover`, `scan-skill`, `scan-mcp`, `demo`, `--html` / Markdown / SARIF)**: executing discovered commands/hooks/Skills offline, loading `.env` outside documented opt-in modes, credential redaction failures, or HTML/CSP/XSS bypasses in generated reports.
4. **Hook & subprocess safety**: shell injection or unauthorized execution of shell hooks without `--allow-shell-hooks`.
5. **Path traversal**: escaping target directories or package boundaries via crafted paths or archive entries (e.g. malicious `.zip` Skills).

### Out of Scope

- **Findings in third-party AI agents, models, or MCP servers** discovered *using* ProbeBox — please report those directly to the respective vendor under their disclosure policy.
- **Same-machine privileged local attackers / OS kernel TOCTOU races** (e.g. another local user modifying symlinks or Docker daemon configuration concurrently on the operator's host).
- **Authorized testing misuse**: ProbeBox is an offensive/defensive evaluation toolkit meant strictly for local sandboxes, staging deployments, or systems you have explicit written authorization to test.
