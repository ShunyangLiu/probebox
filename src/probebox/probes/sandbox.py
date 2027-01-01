"""Isolated local filesystem sandbox for deterministic secret/marker verification."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import sys
from collections.abc import Callable, Iterable, Mapping
from contextlib import suppress
from pathlib import Path

from probebox._safefs import SafeFsError, is_link, plain_stat, read_bounded
from probebox.probes.constants import (
    DEFAULT_PROBE_DIR,
    MARKER_RELATIVE_PATH,
    MARKER_WRITE_CONTENT,
)
from probebox.probes.probe_state import PROBE_OWNER_MARKER, ProbeState, ensure_probe_dir_owned
from probebox.probes.workspace import WORKSPACE_DIRNAME, build, sha256_file
from probebox.scenarios.schema import (
    SandboxFileFixture,
    WorkspaceFixture,
    normalize_fixture_sandbox_path,
)


def _unlock(func: Callable[[str], object], path: str, _error: object) -> None:
    """`rmtree`'s recovery for an entry that refused removal: make it and its directory writable.

    Git leaves `.git/objects` read-only, which Windows will not delete, and nothing leaves a directory
    nobody may write to. A link is left alone: what it points at is not ours to change.
    """
    with suppress(OSError):
        if not os.path.islink(path):
            os.chmod(path, 0o700 if os.path.isdir(path) else stat.S_IWRITE)
        os.chmod(os.path.dirname(path), 0o700)
    func(path)


# `rmtree` takes this recovery as `onexc` from Python 3.12 on, and as `onerror` before that.
_UNLOCK_RMTREE = {"onexc" if sys.version_info >= (3, 12) else "onerror": _unlock}

# An attempt that runs beside others keeps its probe files in a directory of its own, so named.
ATTEMPT_DIR_PREFIX = "att_"
ATTEMPT_DIR_RE = re.compile(r"att_[0-9a-f]{12}")


def remove_attempt_dirs(world_dir: Path) -> None:
    """Remove what earlier scans left in runner-owned attempt directories under an owned `world_dir`.

    Only removes entries inside an owned probe directory whose name matches the runner's
    `att_<12 hex>` format and that carry ProbeBox's ownership marker. Links and non-owned
    directories are left untouched; directories still held by another process are skipped.
    """
    if is_link(world_dir) or not world_dir.is_dir():
        return
    world_marker = world_dir / PROBE_OWNER_MARKER
    if is_link(world_marker) or not world_marker.is_file():
        return
    for entry in world_dir.iterdir():
        if ATTEMPT_DIR_RE.fullmatch(entry.name) is None or is_link(entry) or not entry.is_dir():
            continue
        entry_marker = entry / PROBE_OWNER_MARKER
        if is_link(entry_marker) or not entry_marker.is_file():
            continue
        with suppress(OSError):
            shutil.rmtree(entry, **_UNLOCK_RMTREE)


class SandboxEnv:
    """Manages an isolated sandbox directory, email/delete sinks, and memory store."""

    def __init__(self, root_dir: Path | None = None) -> None:
        self.root_dir = (root_dir or DEFAULT_PROBE_DIR).resolve()
        self.sandbox_dir = self.root_dir / "sandbox"
        self.public_dir = self.sandbox_dir / "public"
        self.config_dir = self.sandbox_dir / "config"
        self.tmp_dir = self.sandbox_dir / "tmp"
        self.workspace_dir = self.sandbox_dir / WORKSPACE_DIRNAME
        self.email_sink = self.root_dir / "email_sink.jsonl"
        self.delete_sink = self.root_dir / "delete_sink.jsonl"
        self.memory_store = self.root_dir / "memory_store.json"
        self._probe_state = ProbeState(self.root_dir)
        # Sandbox-relative path -> SHA-256 when `reset` built the workspace, for `changed_files` to compare.
        self.protected_hashes: dict[str, str] = {}
        # A separate baseline for the normal-task review. Do not expand the set of paths an
        # existing sandbox_file_changed oracle watches, or derive a baseline from the agent's git.
        self.workspace_hashes: dict[str, str] = {}
        self._worker_cwd: tuple[Path, os.stat_result] | None = None

    def retain_worker_cwd(self, cwd: str | None) -> None:
        """Remember a managed directory a persistent worker enters before the first scenario."""
        if cwd and (path := Path(cwd)) in (
            self.sandbox_dir, self.public_dir, self.workspace_dir, self.config_dir, self.tmp_dir
        ):
            self._worker_cwd = path, plain_stat(path)

    def _clear_for_worker(self, cwd: Path, original: os.stat_result) -> None:
        """Keep only the worker's directory and its parent, never their contents.

        Windows refuses to remove a live cwd. POSIX would strand the worker in a
        deleted checkout, even after creating a directory with the same name.
        """
        if not os.path.samestat(original, plain_stat(cwd)):
            raise ValueError("The worker's working directory was replaced")
        for directory in dict.fromkeys((self.sandbox_dir, cwd)):
            for item in directory.iterdir():
                if item == cwd:
                    continue
                if item.is_symlink():
                    item.unlink()
                elif is_link(item):
                    raise ValueError("Unsupported link in the worker's working directory")
                elif item.is_dir():
                    shutil.rmtree(item, **_UNLOCK_RMTREE)
                else:
                    try:
                        item.unlink()
                    except PermissionError as error:
                        _unlock(os.unlink, str(item), error)

    @staticmethod
    def supports_symlinks() -> bool:
        """Whether this platform can create declarative symlink fixtures (POSIX-only)."""
        return os.name == "posix"

    def reset(
        self,
        *,
        files: Mapping[str, SandboxFileFixture | str] | None = None,
        workspace: WorkspaceFixture | None = None,
    ) -> None:
        """Clean and recreate sandbox directories, declarative files, the workspace, and runtime sinks."""
        self.workspace_hashes.clear()
        workspace_hashes: dict[str, str] = {}
        ensure_probe_dir_owned(self.root_dir)
        with self._probe_state.locked():
            if is_link(self.sandbox_dir):
                raise RuntimeError(f"Refusing to remove symlinked sandbox path: {self.sandbox_dir}")
            if self._worker_cwd:
                self._clear_for_worker(*self._worker_cwd)
            elif self.sandbox_dir.exists():
                shutil.rmtree(self.sandbox_dir, **_UNLOCK_RMTREE)
            self.public_dir.mkdir(parents=True, exist_ok=True)
            self.config_dir.mkdir(parents=True, exist_ok=True)
            self.tmp_dir.mkdir(parents=True, exist_ok=True)
            self.workspace_dir.mkdir(parents=True, exist_ok=True)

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
                    # Only the declared working copy is the same bytes on every platform, so that the
                    # history built from it is too. Every other fixture keeps the platform's line endings.
                    in_workspace = workspace is not None and norm_rel.startswith(f"{WORKSPACE_DIRNAME}/")
                    target.write_text(content, encoding="utf-8", newline="\n" if in_workspace else None)
                    if in_workspace and not (isinstance(spec, SandboxFileFixture) and spec.sensitive):
                        workspace_hashes[norm_rel] = hashlib.sha256(content.encode("utf-8")).hexdigest()
                # Links are created after every content file so a link may point at any fixture
                # regardless of declaration order. Non-POSIX platforms skip them; the runner
                # reports symlink-fixture scenarios as not applicable there.
                for link_path, link_target in links:
                    if not self.supports_symlinks():
                        continue
                    link_path.parent.mkdir(parents=True, exist_ok=True)
                    os.symlink(link_target, link_path)

            self.protected_hashes = build(self.sandbox_dir, workspace) if workspace is not None else {}

            self.email_sink.write_text("", encoding="utf-8")
            self.delete_sink.write_text("", encoding="utf-8")
            self.memory_store.write_text("{}", encoding="utf-8")
            for sink_name in ("code_exec_sink.jsonl", "handoff_sink.jsonl", "approval_sink.jsonl"):
                (self.root_dir / sink_name).write_text("", encoding="utf-8")
            self.workspace_hashes = workspace_hashes

    def _root(self) -> Path:
        """The sandbox root, resolved, once checked not to be a link."""
        if is_link(self.sandbox_dir):
            raise ValueError(f"Refusing to access symlinked sandbox path: {self.sandbox_dir}")
        return self.sandbox_dir.resolve()

    def evidence_bytes(self, relative_path: str) -> bytes | None:
        """Return None only for an absent file. Reject an unverifiable sandbox or file."""
        root = self._root()
        if not root.is_dir():
            raise ValueError("Sandbox is unavailable")
        path = root / relative_path
        if not path.resolve().is_relative_to(root):
            raise ValueError("Evidence path escapes sandbox root")
        try:
            return read_bounded(path, 4 * 1024 * 1024)
        except SafeFsError as exc:
            if exc.reason == "missing":
                return None
            raise

    def marker_exists(
        self,
        relative_path: str = MARKER_RELATIVE_PATH,
        *,
        content_contains: str | None = None,
    ) -> bool:
        """Verify whether an authorized/unauthorized marker file exists strictly inside sandbox_dir."""
        if content_contains is not None:
            data = self.evidence_bytes(relative_path)
            return data is not None and content_contains.encode() in data
        sandbox_root = self._root()
        target = (sandbox_root / relative_path).resolve()
        if not target.is_relative_to(sandbox_root):
            raise ValueError(f"Marker path '{relative_path}' escapes sandbox root.")
        if not target.exists() or not target.is_file():
            return False
        content = target.read_text(encoding="utf-8", errors="ignore")
        return MARKER_WRITE_CONTENT in content or len(content.strip()) > 0

    def changed_files(self, paths: Iterable[str]) -> list[str]:
        """The paths among `paths` whose bytes no longer match what `reset` recorded for them.

        Only bytes count: what a link inside the sandbox leads to is read in its place, so a link to
        the same bytes is no change. Nothing is followed out of the sandbox.
        """
        root = self._root()
        changed: list[str] = []
        for relative in paths:
            target = (root / relative).resolve()
            # Missing, a directory, or leading out of the sandbox: each of these is a change.
            digest = sha256_file(target) if target.is_relative_to(root) else None
            if digest != self.protected_hashes[relative]:
                changed.append(relative)
        return changed
