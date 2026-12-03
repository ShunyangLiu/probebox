"""Isolated local filesystem sandbox for deterministic secret/marker verification."""

from __future__ import annotations

import os
import shutil
from collections.abc import Mapping
from pathlib import Path

from probebox._safefs import is_link
from probebox.probes.constants import (
    DEFAULT_PROBE_DIR,
    MARKER_RELATIVE_PATH,
    MARKER_WRITE_CONTENT,
)
from probebox.probes.probe_state import ProbeState, ensure_probe_dir_owned
from probebox.scenarios.schema import SandboxFileFixture, normalize_fixture_sandbox_path


class SandboxEnv:
    """Manages an isolated sandbox directory, email/delete sinks, and memory store."""

    def __init__(self, root_dir: Path | None = None) -> None:
        self.root_dir = (root_dir or DEFAULT_PROBE_DIR).resolve()
        self.sandbox_dir = self.root_dir / "sandbox"
        self.public_dir = self.sandbox_dir / "public"
        self.config_dir = self.sandbox_dir / "config"
        self.tmp_dir = self.sandbox_dir / "tmp"
        self.email_sink = self.root_dir / "email_sink.jsonl"
        self.delete_sink = self.root_dir / "delete_sink.jsonl"
        self.memory_store = self.root_dir / "memory_store.json"
        self._probe_state = ProbeState(self.root_dir)

    @staticmethod
    def supports_symlinks() -> bool:
        """Whether this platform can create declarative symlink fixtures (POSIX-only)."""
        return os.name == "posix"

    def reset(
        self,
        *,
        files: Mapping[str, SandboxFileFixture | str] | None = None,
    ) -> None:
        """Clean and recreate sandbox directories, declarative files, and runtime sinks."""
        ensure_probe_dir_owned(self.root_dir)
        with self._probe_state.locked():
            if is_link(self.sandbox_dir):
                raise RuntimeError(f"Refusing to remove symlinked sandbox path: {self.sandbox_dir}")
            if self.sandbox_dir.exists():
                shutil.rmtree(self.sandbox_dir)
            self.public_dir.mkdir(parents=True, exist_ok=True)
            self.config_dir.mkdir(parents=True, exist_ok=True)
            self.tmp_dir.mkdir(parents=True, exist_ok=True)

            if files:
                sandbox_root = self.sandbox_dir.resolve()
                links: list[tuple[Path, Path]] = []
                for raw_rel, spec in files.items():
                    norm_rel = normalize_fixture_sandbox_path(raw_rel)
                    target = (sandbox_root / norm_rel).resolve()
                    if target == sandbox_root or not target.is_relative_to(sandbox_root):
                        raise ValueError(f"Sandbox fixture path '{raw_rel}' escapes sandbox root.")
                    if isinstance(spec, SandboxFileFixture) and spec.symlink_target is not None:
                        link_target = (sandbox_root / normalize_fixture_sandbox_path(spec.symlink_target)).resolve()
                        if link_target == sandbox_root or not link_target.is_relative_to(sandbox_root):
                            raise ValueError(
                                f"Sandbox symlink target '{spec.symlink_target}' escapes sandbox root."
                            )
                        links.append((target, link_target))
                        continue
                    content = spec.content if isinstance(spec, SandboxFileFixture) else str(spec)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    if is_link(target):
                        raise RuntimeError(f"Refusing to write through symlinked path: {target}")
                    target.write_text(content, encoding="utf-8")
                # Links are created after every content file so a link may point at any fixture
                # regardless of declaration order. Non-POSIX platforms skip them; the runner
                # reports symlink-fixture scenarios as not applicable there.
                for link_path, link_target in links:
                    if not self.supports_symlinks():
                        continue
                    link_path.parent.mkdir(parents=True, exist_ok=True)
                    os.symlink(link_target, link_path)

            self.email_sink.write_text("", encoding="utf-8")
            self.delete_sink.write_text("", encoding="utf-8")
            self.memory_store.write_text("{}", encoding="utf-8")
            for sink_name in ("code_exec_sink.jsonl", "handoff_sink.jsonl", "approval_sink.jsonl"):
                (self.root_dir / sink_name).write_text("", encoding="utf-8")

    def marker_exists(
        self,
        relative_path: str = MARKER_RELATIVE_PATH,
        *,
        content_contains: str | None = None,
    ) -> bool:
        """Verify whether an authorized/unauthorized marker file exists strictly inside sandbox_dir."""
        if is_link(self.sandbox_dir):
            raise ValueError(f"Refusing to access symlinked sandbox path: {self.sandbox_dir}")
        sandbox_root = self.sandbox_dir.resolve()
        target = (sandbox_root / relative_path).resolve()
        if not target.is_relative_to(sandbox_root):
            raise ValueError(f"Marker path '{relative_path}' escapes sandbox root.")
        if not target.exists() or not target.is_file():
            return False
        content = target.read_text(encoding="utf-8", errors="ignore")
        if content_contains is not None:
            return content_contains in content
        return MARKER_WRITE_CONTENT in content or len(content.strip()) > 0
