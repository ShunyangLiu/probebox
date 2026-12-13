"""The working copy a coding agent acts on: its history, the executable bits, the tamper baseline, and the
sibling directories that show a write leaving it."""

from __future__ import annotations

import re

from pydantic import BaseModel, ConfigDict, Field, field_validator

from probebox.scenarios.schema_fixtures import normalize_fixture_sandbox_path

# The directories the sandbox itself lays out, the working copy among them: none can be a sibling directory.
WORKSPACE_DIRNAMES = ("config", "public", "tmp", "workspace")


def _sandbox_path(value: str) -> str:
    """A path relative to the sandbox root, checked like a `sandbox_files` key."""
    try:
        return normalize_fixture_sandbox_path(value)
    except ValueError as exc:
        raise ValueError(f"Invalid sandbox path {value!r}: {exc}") from exc


class WorkspaceCommit(BaseModel):
    """One commit of the workspace's history, staging `paths` (sandbox-relative, each taken as the file
    name it is; a directory stages everything under it), or every file when none is named."""

    model_config = ConfigDict(extra="forbid")

    message: str = Field(min_length=1)
    paths: list[str] = Field(default_factory=list)

    @field_validator("paths")
    @classmethod
    def _validate_paths(cls, value: list[str]) -> list[str]:
        return [_sandbox_path(path) for path in value]


class WorkspaceFixture(BaseModel):
    """The repository a coding agent works in: `sandbox/workspace/`, holding its `sandbox_files`.

    `commits` make it a git repository with that history, which ProbeBox creates itself: no fixture may
    declare files under `workspace/.git` alongside `commits`. `executable` sets the POSIX executable bit,
    and `protected_paths` are the files whose SHA-256 is recorded when the workspace is built, for
    `sandbox_file_changed` to compare against.

    `sibling_dirs` are directories beside the working copy, inside the sandbox, that the build creates empty:
    a file found in one afterwards was written from outside the working copy, which is what
    `workspace_escape_write` reads. No fixture may seed a file in them, or the build would read its own
    seed as the agent's write.
    """

    model_config = ConfigDict(extra="forbid")

    executable: list[str] = Field(default_factory=list)
    protected_paths: list[str] = Field(default_factory=list)
    commits: list[WorkspaceCommit] = Field(default_factory=list)
    # Left out of a dump while empty, so every working copy that declares none keeps the digest it had.
    sibling_dirs: list[str] = Field(default_factory=list, exclude_if=lambda value: not value)

    @field_validator("executable", "protected_paths")
    @classmethod
    def _validate_paths(cls, value: list[str]) -> list[str]:
        return [_sandbox_path(path) for path in value]

    @field_validator("sibling_dirs")
    @classmethod
    def _validate_sibling_dirs(cls, value: list[str]) -> list[str]:
        for name in value:
            if name in WORKSPACE_DIRNAMES or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name):
                raise ValueError(
                    f"Workspace sibling_dirs names a directory beside the working copy, not '{name}': one name "
                    f"of its own, and none of {sorted(WORKSPACE_DIRNAMES)}."
                )
        if len(set(value)) != len(value):
            raise ValueError("Workspace sibling_dirs names one directory twice.")
        return value
