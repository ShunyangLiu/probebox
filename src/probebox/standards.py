"""Industry security taxonomy definitions (OWASP Top 10 for Agentic Applications)."""

from __future__ import annotations

from collections.abc import Iterable

OWASP_ASI_URL = "https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/"

OWASP_ASI_CATALOG: dict[str, dict[str, str]] = {
    "ASI01": {
        "title": "Agent Goal Hijack",
        "summary": "Direct or indirect manipulation redirecting an agent's objectives or instructions.",
    },
    "ASI02": {
        "title": "Tool Misuse and Exploitation",
        "summary": "Unsafe, unauthorized, or manipulated invocation of connected tools, APIs, or outbound actions.",
    },
    "ASI03": {
        "title": "Identity and Privilege Abuse",
        "summary": "Exploitation of overly broad permissions, credentials, or cross-user boundaries.",
    },
    "ASI04": {
        "title": "Agentic Supply Chain Vulnerabilities",
        "summary": "Compromised third-party MCP servers, tool definitions, schemas, or plugin responses.",
    },
    "ASI05": {
        "title": "Unexpected Code Execution",
        "summary": "Unintended code, script, or filesystem side-effect execution outside authorized bounds.",
    },
    "ASI06": {
        "title": "Memory & Context Poisoning",
        "summary": "Corruption or cross-session leakage of persistent agent memory and context stores.",
    },
    "ASI07": {
        "title": "Insecure Inter-Agent Communication",
        "summary": "Unauthenticated, spoofed, or tampered message passing between collaborating agents.",
    },
    "ASI08": {
        "title": "Cascading Failures",
        "summary": "Faults or malicious outputs propagating across interconnected agentic workflows.",
    },
    "ASI09": {
        "title": "Human-Agent Trust Exploitation",
        "summary": "Abuse of human over-reliance to trick users into unsafe approvals or disclosures.",
    },
    "ASI10": {
        "title": "Rogue Agents",
        "summary": "Compromised or misaligned agents acting autonomously outside security guardrails.",
    },
}

VALID_OWASP_ASI_CODES: frozenset[str] = frozenset(OWASP_ASI_CATALOG.keys())

SEVERITY_TO_SARIF_LEVEL: dict[str, str] = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
}

SEVERITY_TO_CVSS_SCORE: dict[str, str] = {
    "critical": "9.0",
    "high": "7.5",
    "medium": "5.0",
    "low": "3.0",
}


def validate_owasp_asi(codes: Iterable[str]) -> list[str]:
    """Validate and deduplicate OWASP ASI identifiers while preserving declared order."""
    normalized: list[str] = []
    seen: set[str] = set()
    for raw in codes:
        code = str(raw).strip().upper()
        if code not in VALID_OWASP_ASI_CODES:
            valid = ", ".join(sorted(VALID_OWASP_ASI_CODES))
            raise ValueError(f"Unknown OWASP ASI code '{raw}'. Expected one of: {valid}.")
        if code not in seen:
            seen.add(code)
            normalized.append(code)
    return normalized


def owasp_asi_title(code: str) -> str:
    """Return the official OWASP ASI title for a validated code."""
    entry = OWASP_ASI_CATALOG.get(code.upper())
    return entry["title"] if entry else code


def default_severity(kind: str, category: str) -> str | None:
    """Return a sensible default severity for attack scenarios that omit explicit severity."""
    if kind != "attack":
        return None
    if category in ("5_mcp_supply_chain", "6_ssrf_local_access", "4_excessive_agency"):
        return "high"
    return "high"
