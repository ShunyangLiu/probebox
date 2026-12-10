"""Where every client keeps what discovery looks for: MCP configuration, Skills, rule files, hooks,
the settings an administrator deploys, and the extensions and plugins that add servers.

The tables list well-known default locations only. No environment variable that moves a
client's configuration elsewhere is honoured (``CODEX_HOME``, ``CLAUDE_CONFIG_DIR``,
``XDG_CONFIG_HOME`` and the like), because an alternate root is another way back into HOME,
which ``--no-home`` exists to close. A system-managed location sits below one fixed machine-wide
directory instead, named as it is on disk: on macOS ``/etc`` is a link, and a root is reached
without following a link.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass

HOME_LABEL = "$HOME"
CWD_LABEL = "$CWD"
SYSTEM_LABEL = "$SYSTEM"
USER = "user"
PROJECT = "project"
SYSTEM = "system"
EXTENSION = "extension"  # Scope of a server that an installed extension, plugin or power provides.


def current_platform() -> str:
    if sys.platform == "darwin":
        return "macos"
    return "windows" if os.name == "nt" else "linux"


def system_bases(platform_name: str | None = None) -> dict[str, str]:
    """Fixed machine-wide root directories by logical base name for ``platform_name``."""
    plat = platform_name or current_platform()
    return {
        "macos": {"support": "/Library/Application Support", "etc": "/private/etc"},
        "windows": {"program-files": r"C:\Program Files", "program-data": r"C:\ProgramData"},
        "linux": {"etc": "/etc"},
    }[plat]


SYSTEM_BASES: dict[str, str] = system_bases()


@dataclass(frozen=True)
class Source:
    """One place an asset is looked for, relative to a search root."""

    client: str
    kind: str  # "mcp_config" | "skills" | "rules" | "hooks" | "extension"
    scope: str  # "user" | "project" | "system"
    parts: tuple[str, ...]
    parser: str = ""  # Parser key for a configuration or hooks file.
    pattern: str = ""  # Suffix that makes a file in this directory an asset.
    depth: int = 1  # How far below a Skills directory or a plugin store a file is searched for.
    file_or_directory: bool = False
    base: str = ""  # A system location: which of ``SYSTEM_BASES`` its parts are below.
    manifest: bool = False  # An editor extension location: gated by the installation manifest.

    @property
    def key(self) -> str:
        return f"{self.client}/{self.scope}/{'/'.join(self.parts)}"


def _claude_desktop() -> tuple[str, ...]:
    if sys.platform == "darwin":
        return ("Library", "Application Support", "Claude", "claude_desktop_config.json")
    if os.name == "nt":
        return ("AppData", "Roaming", "Claude", "claude_desktop_config.json")
    return (".config", "Claude", "claude_desktop_config.json")


def _vscode_user(*parts: str) -> tuple[str, ...]:
    if sys.platform == "darwin":
        return ("Library", "Application Support", "Code", "User", *parts)
    if os.name == "nt":
        return ("AppData", "Roaming", "Code", "User", *parts)
    return (".config", "Code", "User", *parts)


def _zed_user() -> tuple[str, ...]:
    if os.name == "nt":
        return ("AppData", "Roaming", "Zed", "settings.json")
    return (".config", "zed", "settings.json")


def _amp_settings(*, platform: str = os.name) -> tuple[str, ...]:
    if platform == "nt":
        return ("AppData", "Roaming", "amp", "settings.json")
    return (".config", "amp", "settings.json")


MCP_CONFIGS: tuple[Source, ...] = (
    Source("claude-code", "mcp_config", USER, (".claude.json",), "claude-code-user"),
    Source("claude-code", "mcp_config", PROJECT, (".mcp.json",), "mcp-servers"),
    Source("codex-cli", "mcp_config", USER, (".codex", "config.toml"), "codex-toml"),
    Source("cursor", "mcp_config", USER, (".cursor", "mcp.json"), "mcp-servers"),
    Source("cursor", "mcp_config", PROJECT, (".cursor", "mcp.json"), "mcp-servers"),
    Source("windsurf", "mcp_config", USER, (".codeium", "windsurf", "mcp_config.json"), "mcp-servers"),
    Source("windsurf", "mcp_config", PROJECT, (".windsurf", "mcp_config.json"), "mcp-servers"),
    Source("claude-desktop", "mcp_config", USER, _claude_desktop(), "mcp-servers"),
    Source("vscode", "mcp_config", USER, _vscode_user("mcp.json"), "vscode-servers"),
    Source("vscode", "mcp_config", PROJECT, (".vscode", "mcp.json"), "vscode-servers"),
    Source("gemini-cli", "mcp_config", USER, (".gemini", "settings.json"), "mcp-servers-jsonc"),
    Source("gemini-cli", "mcp_config", PROJECT, (".gemini", "settings.json"), "mcp-servers-jsonc"),
    Source("cline", "mcp_config", USER, (".cline", "data", "settings", "cline_mcp_settings.json"), "mcp-servers"),
    Source("roo-code", "mcp_config", USER, _vscode_user(
        "globalStorage", "rooveterinaryinc.roo-cline", "settings", "mcp_settings.json"), "mcp-servers"),
    Source("roo-code", "mcp_config", PROJECT, (".roo", "mcp.json"), "mcp-servers"),
    Source("zed", "mcp_config", USER, _zed_user(), "zed-context-servers"),
    Source("zed", "mcp_config", PROJECT, (".zed", "settings.json"), "zed-context-servers"),
    Source("opencode", "mcp_config", USER, (".config", "opencode", "opencode.json"), "opencode-mcp"),
    Source("opencode", "mcp_config", USER, (".config", "opencode", "opencode.jsonc"), "opencode-mcp"),
    Source("opencode", "mcp_config", PROJECT, ("opencode.json",), "opencode-mcp"),
    Source("opencode", "mcp_config", PROJECT, ("opencode.jsonc",), "opencode-mcp"),
    Source("openclaw", "mcp_config", USER, (".openclaw", "openclaw.json"), "openclaw-mcp"),
    Source("antigravity", "mcp_config", USER, (".gemini", "antigravity", "mcp_config.json"), "antigravity-mcp"),
    Source("antigravity", "mcp_config", USER, (".gemini", "config", "mcp_config.json"), "antigravity-mcp"),
    Source("antigravity", "mcp_config", PROJECT, (".agents", "mcp_config.json"), "antigravity-mcp"),
    Source("kiro", "mcp_config", USER, (".kiro", "settings", "mcp.json"), "mcp-servers"),
    Source("kiro", "mcp_config", PROJECT, (".kiro", "settings", "mcp.json"), "mcp-servers"),
    Source("amazon-q", "mcp_config", USER, (".aws", "amazonq", "mcp.json"), "mcp-servers"),
    Source("amazon-q", "mcp_config", PROJECT, (".amazonq", "mcp.json"), "mcp-servers"),
    Source("amp", "mcp_config", USER, _amp_settings(), "amp-mcp"),
    Source("amp", "mcp_config", PROJECT, (".amp", "settings.json"), "amp-mcp"),
    Source("github-copilot", "mcp_config", USER, (".copilot", "mcp-config.json"), "copilot-mcp"),
    # Copilot CLI reads the two files of a project with the workspace-root one first: when both state a
    # name, that one wins. It is also the file Claude Code reads: each client reports it as its own.
    Source("github-copilot", "mcp_config", PROJECT, (".github", "mcp.json"), "copilot-project-mcp"),
    Source("github-copilot", "mcp_config", PROJECT, (".mcp.json",), "copilot-project-mcp"),
)

SKILL_ROOTS: tuple[Source, ...] = (
    Source("claude-code", "skills", USER, (".claude", "skills")),
    Source("claude-code", "skills", PROJECT, (".claude", "skills")),
    # Installed plugins keep Skills several directories down; they are searched for, not listed.
    # The marketplace directories next to this one are catalogues, not installations.
    Source("claude-code", "skills", USER, (".claude", "plugins", "cache"), depth=8),
    Source("codex-cli", "skills", USER, (".codex", "skills")),
    Source("codex-cli", "skills", USER, (".agents", "skills")),
    Source("codex-cli", "skills", PROJECT, (".agents", "skills")),
    Source("cursor", "skills", USER, (".cursor", "skills")),
    Source("cursor", "skills", PROJECT, (".cursor", "skills")),
    Source("windsurf", "skills", USER, (".codeium", "windsurf", "skills")),
    Source("windsurf", "skills", PROJECT, (".windsurf", "skills")),
    Source("github-copilot", "skills", USER, (".copilot", "skills")),
    Source("github-copilot", "skills", USER, (".copilot", "installed-plugins"), depth=6),
    Source("github-copilot", "skills", PROJECT, (".github", "skills")),
    Source("gemini-cli", "skills", USER, (".gemini", "skills")),
    Source("gemini-cli", "skills", PROJECT, (".gemini", "skills")),
    Source("cline", "skills", USER, (".cline", "skills")),
    Source("cline", "skills", PROJECT, (".cline", "skills")),
    Source("roo-code", "skills", USER, (".roo", "skills")),
    Source("roo-code", "skills", PROJECT, (".roo", "skills")),
    Source("zed", "skills", USER, (".agents", "skills")),
    Source("zed", "skills", PROJECT, (".agents", "skills")),
    Source("opencode", "skills", USER, (".config", "opencode", "skills")),
    Source("opencode", "skills", PROJECT, (".opencode", "skills")),
    Source("openclaw", "skills", USER, (".openclaw", "skills")),
    Source("openclaw", "skills", USER, (".openclaw", "workspace", "skills")),
    Source("antigravity", "skills", USER, (".gemini", "antigravity", "skills")),
    Source("antigravity", "skills", USER, (".gemini", "config", "skills")),
    Source("antigravity", "skills", PROJECT, (".agent", "skills")),
    Source("antigravity", "skills", PROJECT, (".agents", "skills")),
    Source("kiro", "skills", USER, (".kiro", "skills")),
    Source("kiro", "skills", PROJECT, (".kiro", "skills")),
    Source("amp", "skills", USER, (".config", "amp", "skills")),
    Source("amp", "skills", PROJECT, (".amp", "skills")),
)

RULE_FILES: tuple[Source, ...] = (
    Source("claude-code", "rules", USER, (".claude", "CLAUDE.md")),
    Source("claude-code", "rules", USER, (".claude", "rules"), pattern=".md"),
    # Subagent definitions and slash commands are instructions the client loads like rule files.
    Source("claude-code", "rules", USER, (".claude", "agents"), pattern=".md"),
    Source("claude-code", "rules", USER, (".claude", "commands"), pattern=".md"),
    Source("claude-code", "rules", PROJECT, ("CLAUDE.md",)),
    Source("claude-code", "rules", PROJECT, ("CLAUDE.local.md",)),
    Source("claude-code", "rules", PROJECT, (".claude", "CLAUDE.md")),
    Source("claude-code", "rules", PROJECT, (".claude", "rules"), pattern=".md"),
    Source("claude-code", "rules", PROJECT, (".claude", "agents"), pattern=".md"),
    Source("claude-code", "rules", PROJECT, (".claude", "commands"), pattern=".md"),
    Source("codex-cli", "rules", USER, (".codex", "AGENTS.md")),
    Source("codex-cli", "rules", PROJECT, ("AGENTS.md",)),
    Source("cursor", "rules", USER, (".cursor", "rules"), pattern=".mdc"),
    Source("cursor", "rules", PROJECT, (".cursor", "rules"), pattern=".mdc"),
    Source("cursor", "rules", PROJECT, (".cursorrules",)),
    Source("windsurf", "rules", USER, (".codeium", "windsurf", "memories"), pattern=".md"),
    Source("windsurf", "rules", PROJECT, (".windsurf", "rules"), pattern=".md"),
    Source("windsurf", "rules", PROJECT, (".windsurfrules",)),
    Source("vscode", "rules", PROJECT, (".github", "copilot-instructions.md")),
    Source("vscode", "rules", PROJECT, (".github", "instructions"), pattern=".instructions.md"),
    Source("gemini-cli", "rules", USER, (".gemini", "GEMINI.md")),
    Source("gemini-cli", "rules", PROJECT, ("GEMINI.md",)),
    Source("cline", "rules", USER, (".cline", "rules"), pattern=".md"),
    Source("cline", "rules", PROJECT, (".clinerules",), pattern=".md", file_or_directory=True),
    Source("cline", "rules", PROJECT, (".cline", "rules"), pattern=".md"),
    Source("roo-code", "rules", USER, (".roo", "rules"), pattern=".md"),
    Source("roo-code", "rules", PROJECT, (".roo", "rules"), pattern=".md"),
    Source("zed", "rules", PROJECT, ("AGENTS.md",)),
    Source("opencode", "rules", PROJECT, ("AGENTS.md",)),
    Source("openclaw", "rules", USER, (".openclaw", "workspace", "AGENTS.md")),
    Source("antigravity", "rules", USER, (".gemini", "AGENTS.md")),
    Source("antigravity", "rules", USER, (".gemini", "config", "rules"), pattern=".md"),
    Source("antigravity", "rules", PROJECT, (".agent", "rules"), pattern=".md"),
    Source("antigravity", "rules", PROJECT, (".agents", "rules"), pattern=".md"),
    Source("kiro", "rules", USER, (".kiro", "steering"), pattern=".md"),
    Source("kiro", "rules", PROJECT, (".kiro", "steering"), pattern=".md"),
    Source("amazon-q", "rules", USER, (".amazonq", "rules"), pattern=".md"),
    Source("amazon-q", "rules", PROJECT, (".amazonq", "rules"), pattern=".md"),
    Source("amp", "rules", USER, (".config", "amp", "AGENTS.md")),
)

# Hooks as each client writes them, for the six that have them: Claude Code, Codex CLI, Cursor,
# Windsurf, GitHub Copilot (in VS Code and its CLI) and Gemini CLI. Every client keys hooks by
# event name, so ``*-hooks`` share one reader and differ only in the format of the file:
# ``claude-hooks`` is strict JSON that also carries permission settings, ``copilot-hooks`` and
# ``gemini-hooks`` allow comments, and ``codex-toml-hooks`` is the ``config.toml`` of Codex, where
# it also states hooks inline at every layer.
HOOK_FILES: tuple[Source, ...] = (
    Source("claude-code", "hooks", USER, (".claude", "settings.json"), "claude-hooks"),
    Source("claude-code", "hooks", PROJECT, (".claude", "settings.json"), "claude-hooks"),
    Source("claude-code", "hooks", PROJECT, (".claude", "settings.local.json"), "claude-hooks"),
    Source("codex-cli", "hooks", USER, (".codex", "hooks.json"), "codex-hooks"),
    Source("codex-cli", "hooks", PROJECT, (".codex", "hooks.json"), "codex-hooks"),
    Source("codex-cli", "hooks", USER, (".codex", "config.toml"), "codex-toml-hooks"),
    Source("codex-cli", "hooks", PROJECT, (".codex", "config.toml"), "codex-toml-hooks"),
    Source("cursor", "hooks", USER, (".cursor", "hooks.json"), "cursor-hooks"),
    Source("cursor", "hooks", PROJECT, (".cursor", "hooks.json"), "cursor-hooks"),
    Source("windsurf", "hooks", USER, (".codeium", "windsurf", "hooks.json"), "windsurf-hooks"),
    Source("windsurf", "hooks", PROJECT, (".windsurf", "hooks.json"), "windsurf-hooks"),
    Source("github-copilot", "hooks", USER, (".copilot", "hooks"), "copilot-hooks", ".json"),
    Source("github-copilot", "hooks", USER, (".copilot", "settings.json"), "copilot-hooks"),
    Source("github-copilot", "hooks", PROJECT, (".github", "hooks"), "copilot-hooks", ".json"),
    Source("github-copilot", "hooks", PROJECT, (".github", "copilot", "settings.json"), "copilot-hooks"),
    Source("gemini-cli", "hooks", USER, (".gemini", "settings.json"), "gemini-hooks"),
    Source("gemini-cli", "hooks", PROJECT, (".gemini", "settings.json"), "gemini-hooks"),
)

# What installed extensions, plugins and powers add. An editor extension is read only when the
# installation manifest lists it, and only for the ``.mcp.json`` at its root: its code is never
# opened. A plugin or power store is searched to a fixed depth for the manifest each carries.
EXTENSION_ROOTS: tuple[Source, ...] = (
    Source("vscode", "extension", USER, (".vscode", "extensions"), "extension-mcp", ".mcp.json", manifest=True),
    Source("vscode", "extension", USER, (".vscode-insiders", "extensions"), "extension-mcp", ".mcp.json", manifest=True),
    Source("cursor", "extension", USER, (".cursor", "extensions"), "extension-mcp", ".mcp.json", manifest=True),
    Source("windsurf", "extension", USER, (".windsurf", "extensions"), "extension-mcp", ".mcp.json", manifest=True),
    Source("kiro", "extension", USER, (".kiro", "extensions"), "extension-mcp", ".mcp.json", manifest=True),
    # Servers set in VS Code's own user settings, the editor-managed ``mcp.servers`` table.
    Source("vscode", "extension", USER, _vscode_user("settings.json"), "vscode-user-settings"),
    Source("claude-code", "extension", USER, (".claude", "plugins", "cache"), "mcp-servers", ".mcp.json", 4),
    Source("claude-code", "extension", USER, (".claude", "plugins", "repos"), "mcp-servers", ".mcp.json", 4),
    Source("claude-code", "extension", USER, (".claude", "plugins", "synced"), "mcp-servers", ".mcp.json", 4),
    Source("codex-cli", "extension", USER, (".codex", "plugins"), "mcp-servers", ".mcp.json", 5),
    Source("github-copilot", "extension", USER, (".copilot", "installed-plugins"), "copilot-mcp", ".mcp.json", 4),
    Source("kiro", "extension", USER, (".kiro", "powers", "installed"), "mcp-servers", "mcp.json", 4),
)

# Where an administrator keeps each client's files, as ``<base>:<directory below it>`` for each
# platform that has one; a client without an entry on a platform reads nothing from there.
_MANAGED: dict[str, dict[str, str]] = {
    "claude-code": {"macos": "support:ClaudeCode", "linux": "etc:claude-code", "windows": "program-files:ClaudeCode"},
    "codex-cli": {"macos": "etc:codex", "linux": "etc:codex", "windows": "program-data:OpenAI/Codex"},
    "cursor": {"macos": "support:Cursor", "linux": "etc:cursor", "windows": "program-data:Cursor"},
    "windsurf": {"macos": "support:Windsurf", "linux": "etc:windsurf", "windows": "program-data:Windsurf"},
    "github-copilot": {"macos": "etc:github-copilot", "linux": "etc:github-copilot",
                       "windows": "program-data:GitHub/Copilot"},
}
# (client, kind, file or directory below the client's, parser, suffix, platforms that do not read it).
_MANAGED_FILES: tuple[tuple[str, str, str, str, str, str], ...] = (
    ("claude-code", "mcp_config", "managed-settings.json", "claude-managed-mcp", "", ""),
    ("claude-code", "mcp_config", "managed-mcp.json", "mcp-servers", "", ""),
    ("claude-code", "mcp_config", "managed-settings.d", "claude-managed-mcp", ".json", ""),
    ("claude-code", "hooks", "managed-settings.json", "claude-hooks", "", ""),
    ("claude-code", "hooks", "managed-settings.d", "claude-hooks", ".json", ""),
    ("codex-cli", "mcp_config", "managed_config.toml", "codex-toml", "", "windows"),
    ("codex-cli", "hooks", "hooks.json", "codex-hooks", "", ""),
    ("codex-cli", "hooks", "managed_config.toml", "codex-toml-hooks", "", "windows"),
    ("cursor", "hooks", "hooks.json", "cursor-hooks", "", ""),
    ("windsurf", "hooks", "hooks.json", "windsurf-hooks", "", ""),
    ("github-copilot", "hooks", "policy.d", "copilot-hooks", ".json", ""),
)


def system_sources(platform_name: str | None = None) -> tuple[Source, ...]:
    """The system-managed locations of ``platform_name``: managed settings, managed MCP configuration
    and the hooks an administrator deploys."""
    plat = platform_name or current_platform()
    sources: list[Source] = []
    for client, kind, name, parser, suffix, unread in _MANAGED_FILES:
        place = _MANAGED[client].get(plat)
        if place is not None and plat not in unread.split():
            base, _, directory = place.partition(":")
            sources.append(Source(client, kind, SYSTEM, (*directory.split("/"), name), parser, suffix, base=base))
    return tuple(sources)


# The file that makes a client load only what an administrator deploys, by client: the servers the
# file states and those its managed settings provide, and no server of a user, a project or a plugin.
EXCLUSIVE_MCP = {"claude-code": "managed-mcp.json"}

SYSTEM_SOURCES: tuple[Source, ...] = system_sources()
SOURCES: tuple[Source, ...] = MCP_CONFIGS + SKILL_ROOTS + RULE_FILES
CLIENTS: tuple[str, ...] = tuple(dict.fromkeys(source.client for source in MCP_CONFIGS))
