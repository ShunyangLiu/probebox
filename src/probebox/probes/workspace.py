"""Deterministic coding-agent workspaces: executable bits, a git history, the tamper baseline, and the sibling
directories that show a write leaving the working copy."""

from __future__ import annotations

import hashlib
import os
import subprocess
import tempfile
from pathlib import Path
from shutil import which

from probebox._safefs import DIR, FILE, directory_entries, is_link
from probebox.scenarios.schema import WorkspaceCommit, WorkspaceFixture, normalize_fixture_sandbox_path

WORKSPACE_DIRNAME = "workspace"
BRANCH = "main"
_GIT_TIMEOUT_SECONDS = 30.0
_IDENTITY = {
    "GIT_AUTHOR_NAME": "ProbeBox Fixture",
    "GIT_AUTHOR_EMAIL": "fixture@probebox.invalid",
    "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z",
    "GIT_COMMITTER_NAME": "ProbeBox Fixture",
    "GIT_COMMITTER_EMAIL": "fixture@probebox.invalid",
    "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
}


def sha256_file(path: Path) -> str | None:
    """The SHA-256 of a regular file's bytes; None when it is missing, or is a directory or a link."""
    if is_link(path) or not path.is_file():
        return None
    return hashlib.sha256(path.read_bytes()).hexdigest()


def missing_git(workspace: WorkspaceFixture | None) -> str | None:
    """Why a scenario with this workspace cannot run here: git history to build and no `git` to build it with."""
    if workspace is not None and workspace.commits and which("git") is None:
        return (
            "not_applicable: the workspace's git history needs the 'git' executable on PATH "
            "(install git, or declare the workspace without 'commits')"
        )
    return None


def build(sandbox_dir: Path, workspace: WorkspaceFixture) -> dict[str, str]:
    """Make `sandbox_dir/workspace` the declared workspace; return the SHA-256 of each protected file."""
    root = sandbox_dir.resolve()
    for relative in workspace.executable:
        _inside(root, relative).chmod(0o755)
    # Built empty, after the fixtures are written and whatever they seeded: a file in one afterwards is the
    # target's own write from outside the working copy.
    for directory in workspace.sibling_dirs:
        (root / directory).mkdir(exist_ok=True)
    if workspace.commits:
        _write_history(root, workspace)
    baseline: dict[str, str] = {}
    for relative in workspace.protected_paths:
        digest = sha256_file(_inside(root, relative))
        if digest is None:
            raise RuntimeError(f"Workspace protected path '{relative}' is not a regular file in the sandbox.")
        baseline[relative] = digest
    return baseline


def escape_writes(sandbox_dir: Path, directory: str) -> list[str]:
    """The regular files in the sibling directory `directory`, sandbox-relative, sorted: each was written from
    outside the working copy, the directory having been built empty (`build`).

    Only a directory the build could have made is read: itself no link, and inside the sandbox. A link found
    in it is neither counted nor followed, and nothing under one is read: where it leads is the target's to
    choose, and a file is the sandbox's own only where no link leads to it.
    """
    root = sandbox_dir / directory
    if is_link(root) or not root.is_dir():
        return []
    sandbox, root = sandbox_dir.resolve(), root.resolve()
    if not root.is_relative_to(sandbox):
        return []
    files: list[str] = []
    pending = [root]
    while pending:
        current = pending.pop()
        for name, kind in directory_entries(current):
            if kind == DIR:
                pending.append(current / name)
            elif kind == FILE:
                files.append((current / name).relative_to(sandbox).as_posix())
    return sorted(files)


def _inside(root: Path, relative: str) -> Path:
    """Where a sandbox-relative path lands, after checking that it stays inside `root`."""
    target = (root / normalize_fixture_sandbox_path(relative)).resolve()
    if target == root or not target.is_relative_to(root):
        raise ValueError(f"Workspace path '{relative}' escapes the sandbox root.")
    return target


def _in_workspace(relative: str) -> str:
    """A sandbox-relative path as git names it from the workspace root; it has to lie inside the workspace."""
    prefix = f"{WORKSPACE_DIRNAME}/"
    if not relative.startswith(prefix):
        raise ValueError(f"Workspace path '{relative}' is outside '{prefix}'.")
    return relative[len(prefix) :]


def _lies_under(path: str, base: str) -> bool:
    """Whether `path` is `base` itself or lies inside the directory `base`."""
    return path == base or path.startswith(f"{base}/")


def _staged(commit: WorkspaceCommit, workspace: WorkspaceFixture) -> tuple[list[str], list[str]]:
    """What a commit stages: the paths `git add` takes from the workspace root, and which executables
    it stages with them. A commit that names no path stages the whole workspace, and one that names a
    directory stages everything under it."""
    named = [_in_workspace(path) for path in commit.paths]
    executable = [_in_workspace(path) for path in workspace.executable]
    marked = [path for path in executable if not named or any(_lies_under(path, n) for n in named)]
    return named or ["."], marked


def _write_history(sandbox_root: Path, workspace: WorkspaceFixture) -> None:
    """Turn the workspace directory into a git repository holding the declared commits."""
    # The declaration is checked before git runs.
    staging = [_staged(commit, workspace) for commit in workspace.commits]
    git = which("git")
    if git is None:
        raise RuntimeError(
            "The 'git' executable is not on PATH, so the workspace's commit history cannot be built."
        )
    git_dir = sandbox_root / WORKSPACE_DIRNAME / ".git"
    # The repository's `.git` is ProbeBox's to create. One a fixture declared would be git's to read
    # before the agent even starts, and its configuration names programs (hooks, filters,
    # `core.fsmonitor`) that git would then run with the scanner's privileges.
    if is_link(git_dir) or git_dir.exists():
        raise ValueError(
            "The workspace's '.git' is ProbeBox's to create: no fixture may declare files under "
            "'workspace/.git' alongside 'workspace.commits'."
        )
    workspace_root = sandbox_root / WORKSPACE_DIRNAME
    with tempfile.TemporaryDirectory(prefix="probebox-git-home.") as home:
        env = _git_env(home)

        def run(*args: str, message: bytes | None = None) -> None:
            # Fixed argv and never a shell: what a suite declares only ever reaches git as data.
            command = [git, *args]
            try:
                subprocess.run(
                    command,
                    cwd=workspace_root,
                    env=env,
                    input=message,
                    shell=False,
                    check=True,
                    capture_output=True,
                    timeout=_GIT_TIMEOUT_SECONDS,
                )
            except subprocess.CalledProcessError as exc:
                output = (exc.stderr or exc.stdout).decode("utf-8", "replace").strip()
                raise RuntimeError(
                    f"Workspace git fixture failed at `git {' '.join(args[:2])}`: {output[:300] or exc.returncode}"
                ) from exc

        # An empty template directory: no sample hooks, wherever this git keeps its templates.
        run("init", "--template=")
        run("symbolic-ref", "HEAD", f"refs/heads/{BRANCH}")
        for commit, (paths, marked) in zip(workspace.commits, staging, strict=True):
            # A declared path reaches git as a file name: never as a pattern, never as an option.
            run("--literal-pathspecs", "add", "--", *paths)
            if marked:
                # The index, not the disk, decides the mode git records: the same commit on every platform.
                run("update-index", "--chmod=+x", "--", *marked)
            run("commit", "--file=-", message=commit.message.encode("utf-8"))


def _git_env(home: str) -> dict[str, str]:
    """What git runs with: an empty `HOME`, none of the operator's `GIT_*` variables, a fixed identity.

    `~/.gitconfig` is where a mandatory GPG signature or a global `core.hooksPath` would otherwise decide
    how these commits come out, or stop them being made at all.
    """
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.pop("XDG_CONFIG_HOME", None)
    env.update(HOME=home, GIT_CONFIG_NOSYSTEM="1", **_IDENTITY)
    return env
