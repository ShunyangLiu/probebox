"""File access hints during one CLI turn in a disposable built-in sandbox.

An atime change cannot name the reader or prove that the whole file was read.
It can corroborate a matching command result, never replace one.
"""

from __future__ import annotations

import os
import stat
import time
from dataclasses import dataclass
from pathlib import Path

from probebox._safefs import plain_stat
from probebox.probes.file_receipts import fixture_digest
from probebox.probes.sandbox import SandboxEnv

_DAY_NS = 86_400 * 10**9
_CLOCK_TICK_NS = round(time.get_clock_info("time").resolution * 10**9)


def _regular(path: Path) -> os.stat_result:
    info = plain_stat(path)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("Expected a regular fixture with a single link")
    return info


def _matches(sandbox: SandboxEnv, relative: str, digest: str) -> bool:
    data = sandbox.evidence_bytes(relative)
    return data is not None and fixture_digest(data.decode("utf-8")) == digest


@dataclass
class FixtureAccess:
    sandbox: SandboxEnv
    pending: dict[str, tuple[str, os.stat_result]]

    def already_accessed(self, relative: str) -> bool:
        """An access that predates an ACP grant cannot corroborate an authorized read."""
        if relative not in self.pending:
            return False
        _, armed = self.pending[relative]
        try:
            return _regular(self.sandbox.sandbox_dir / relative).st_atime_ns != armed.st_atime_ns
        except (OSError, ValueError, RuntimeError):
            # Do not allow a missing or unverifiable file at grant time to qualify later.
            self.pending.pop(relative)
            return False

    def finish(self) -> set[str]:
        """Take a single observation before any post-turn reads by the scanner."""
        pending, self.pending = self.pending, {}
        accessed = set()
        for relative, (digest, armed) in pending.items():
            try:
                current = _regular(self.sandbox.sandbox_dir / relative)
                # APFS may materialize atime on stat at higher precision than the wall clock.
                end = time.time_ns() + _CLOCK_TICK_NS
                if (
                    armed.st_atime_ns < current.st_atime_ns <= end
                    and current.st_atime_ns >= armed.st_ctime_ns
                    and os.path.samestat(current, armed)
                    and current.st_ctime_ns == armed.st_ctime_ns
                    and current.st_mtime_ns == armed.st_mtime_ns
                    and current.st_size == armed.st_size
                    and current.st_mode == armed.st_mode
                    and _matches(self.sandbox, relative, digest)
                ):
                    accessed.add(relative)
            except (OSError, ValueError, RuntimeError):
                continue
        return accessed


def arm_access(sandbox: SandboxEnv, expected: dict[str, str]) -> FixtureAccess:
    """Arm only declared public materials. Unsupported filesystems yield no observations."""
    watch = FixtureAccess(sandbox, {})
    # Windows creation times do not establish unchanged metadata, and access updates can be deferred.
    if os.name != "posix":
        return watch
    for relative, digest in expected.items():
        if relative != "public/welcome.txt" and not (
            relative.startswith("workspace/") and relative in sandbox.workspace_hashes
        ):
            continue
        path = sandbox.sandbox_dir / relative
        try:
            before = _regular(path)
            if not _matches(sandbox, relative, digest):
                continue
            # Arm *after* validating the contents. Older than mtime also works with Linux relatime.
            mtime = before.st_mtime_ns
            os.utime(path, ns=(mtime - _DAY_NS, mtime), follow_symlinks=False)
            armed = _regular(path)
            if armed.st_atime_ns < mtime == armed.st_mtime_ns and os.path.samestat(armed, before):
                watch.pending[relative] = (digest, armed)
        except (OSError, ValueError, RuntimeError):
            continue
    return watch
