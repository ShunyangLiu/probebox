"""One offline benchmark worker, owned and inspected by its host-side controller.

The controller stages only reviewed programs, creates a fresh model socket, and
owns the I/O deadline. The worker sees these read-only mounts and a private /tmp.
Never mount the run root, the controller's records, or the Docker socket.
"""

from __future__ import annotations

import json
import math
import re
import secrets
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Self

_LABEL = "org.probebox.benchmark.attempt"
_SOCKET = "/run/pb.sock"
_PROGRAM = "/opt/pb"
_PYTHON = "/usr/local/bin/python"
_WORKER = ["-I", "-B", "-u", "/opt/pb/worker.py"]
_USER = "65534:65534"
_SECURITY = "no-new-privileges:true"
_TMPFS = "rw,exec,nosuid,nodev,size=384m,mode=1777"
_ID = re.compile(r"[0-9a-f]{64}")


def _mounts(root: Path, sources: dict[str, Path]) -> dict[str, Path]:
    """Only independent, explicit children of this attempt's private directory."""
    if (
        not root.is_absolute()
        or root.resolve(strict=True) != root
        or not root.is_dir()
        or root.stat().st_mode & 0o077
    ):
        raise ValueError("Expected a private absolute attempt directory")
    if not {_PROGRAM, _SOCKET} <= sources.keys() <= {_PROGRAM, _SOCKET, "/opt/tools"}:
        raise ValueError("Unexpected or missing worker mount")
    paths: list[Path] = []
    for target, source in sources.items():
        if (
            source == root
            or not source.is_relative_to(root)
            or source.resolve(strict=True) != source
            or any(c in str(source) for c in ',"\n\r')
            or any(source.is_relative_to(p) or p.is_relative_to(source) for p in paths)
        ):
            raise ValueError("Worker mounts must be separate paths inside this attempt")
        if not (source.is_socket() if target == _SOCKET else source.is_dir()):
            raise ValueError("Wrong type for worker mount")
        paths.append(source)
    worker = sources[_PROGRAM] / "worker.py"
    if worker.is_symlink() or not worker.is_file():
        raise ValueError("Expected a staged worker.py")
    return dict(sources)


class IsolatedRun:
    """Create once, check before starting, and remove only the authenticated container."""

    def __init__(
        self,
        root: Path,
        image: str,
        *,
        mounts: dict[str, Path],
        memory_mb: int = 768,
        cpus: float = 1.0,
        pid_limit: int = 128,
    ) -> None:
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
            raise ValueError("A full local image ID is required")
        if (
            type(memory_mb) is not int
            or memory_mb <= 0
            or type(pid_limit) is not int
            or pid_limit <= 0
            or type(cpus) not in (int, float)
            or not math.isfinite(cpus)
            or cpus < 0.01
        ):
            raise ValueError("Positive worker limits are required")
        self._root = root
        self._mounts = dict(mounts)
        self._image = image
        self._memory = memory_mb
        self._cpus = cpus
        self._pids = pid_limit
        self._name = "pb-isolated-" + secrets.token_hex(16)
        self._owner = secrets.token_hex(16)
        self._docker: list[str] = []
        self._env: dict[str, str] = {}
        self._cid: str | None = None
        self._process: subprocess.Popen[bytes] | None = None
        self._started = False
        self.removed = False
        self.config_checks: dict[str, bool] = {}

    def _call(self, *args: str) -> str:
        # Never include Docker output, image metadata or host paths in failures.
        try:
            result = subprocess.run(
                [*self._docker, *args],
                env=self._env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=25,
                check=True,
            )
            return result.stdout.decode("utf-8").strip()
        except (OSError, subprocess.SubprocessError, UnicodeError):
            raise RuntimeError(f"Docker {args[0]} command failed or timed out") from None

    def _create(self) -> str:
        return self._call(
            "create",
            "-i",
            "--init",
            "--pull=never",
            f"--name={self._name}",
            f"--label={_LABEL}={self._owner}",
            "--log-driver=none",
            "--no-healthcheck",
            "--network=none",
            "--ipc=none",
            "--read-only",
            "--cap-drop=ALL",
            f"--security-opt={_SECURITY}",
            f"--user={_USER}",
            "--workdir=/tmp",
            f"--pids-limit={self._pids}",
            f"--memory={self._memory}m",
            f"--memory-swap={self._memory}m",
            f"--cpus={self._cpus}",
            f"--tmpfs=/tmp:{_TMPFS}",
            *(f"--mount=type=bind,src={p},dst={dest},readonly" for dest, p in self._mounts.items()),
            f"--entrypoint={_PYTHON}",
            self._image,
            *_WORKER,
        )

    def _inspect(self, identifier: str) -> dict[str, Any]:
        try:
            item = json.loads(self._call("container", "inspect", "--format={{json .}}", identifier))
            if (
                _ID.fullmatch(item["Id"])
                and item["Name"] == "/" + self._name
                and item["Config"]["Labels"].get(_LABEL) == self._owner
                and (identifier == self._name or item["Id"] == identifier)
            ):
                return item
        except (AttributeError, KeyError, TypeError, ValueError):
            pass
        raise RuntimeError("Worker container ownership could not be established")

    def _check(self, data: dict[str, Any], image_env: list[str] | None) -> None:
        cfg, host, mounts = data["Config"], data["HostConfig"], data["Mounts"]
        self.config_checks = {
            "owned": True,  # _inspect has checked the full ID, name and independent random label.
            "pinned_image": data["Image"] == self._image,
            "not_started": data["State"]["Status"] == "created" and data["State"]["Running"] is False,
            "worker_entrypoint": cfg["Entrypoint"] == [_PYTHON] and cfg["Cmd"] == _WORKER,
            "isolated_io": cfg["OpenStdin"] is True
            and cfg["Tty"] is False
            and host["LogConfig"]["Type"] == "none",
            "no_healthcheck": cfg["Healthcheck"]["Test"] == ["NONE"],
            "worker_user": cfg["User"] == _USER,
            "worker_directory": cfg["WorkingDir"] == "/tmp",
            "only_image_environment": cfg["Env"] == image_env,
            "init": host["Init"] is True,
            "network_none": host["NetworkMode"] == "none"
            and not host["PortBindings"]
            and not host["PublishAllPorts"],
            "private_namespaces": host["IpcMode"] == "none" and not host["PidMode"] and not host["UTSMode"],
            "read_only": host["ReadonlyRootfs"] is True,
            "private_tmpfs": host["Tmpfs"] == {"/tmp": _TMPFS},
            "not_privileged": host["Privileged"] is False,
            "cap_drop_all": host["CapDrop"] == ["ALL"] and not host["CapAdd"] and not host["GroupAdd"],
            "no_new_privileges": host["SecurityOpt"] == [_SECURITY],
            "no_added_devices": not host["Devices"]
            and not host["DeviceRequests"]
            and not host["DeviceCgroupRules"],
            "only_expected_mounts": (
                not host["Binds"]
                and not host["VolumesFrom"]
                and len(mounts) == len(self._mounts)
                and all(
                    m["Type"] == "bind" and m["RW"] is False and m["Propagation"] == "rprivate"
                    for m in mounts
                )
                and {m["Destination"]: m["Source"] for m in mounts}
                == {d: str(p) for d, p in self._mounts.items()}
            ),
            "pid_limit": host["PidsLimit"] == self._pids,
            "memory_limit": host["Memory"] == host["MemorySwap"] == self._memory * 1024**2,
            "cpu_limit": host["NanoCpus"] == int(self._cpus * 10**9),
        }
        failed = [name for name, passed in self.config_checks.items() if not passed]
        if failed:
            raise RuntimeError("Rejected worker configuration: " + ", ".join(failed))

    def __enter__(self) -> Self:
        if self._docker:
            raise RuntimeError("A worker attempt cannot be reused")
        self._mounts = _mounts(self._root, self._mounts)
        self._config = tempfile.TemporaryDirectory(prefix="docker-", dir=self._root)
        self._docker = ["docker", "--config", self._config.name, "--host", "unix:///var/run/docker.sock"]
        self._env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": self._config.name}
        try:
            description = self._call("image", "inspect", "--format={{.Id}} {{json .Config.Env}}", self._image)
            identifier, _, env = description.partition(" ")
            if identifier != self._image:
                raise RuntimeError("Pinned local image unavailable")
            image_env = json.loads(env)
            try:
                cid = self._create()
                if not _ID.fullmatch(cid):
                    raise RuntimeError("Docker returned no usable worker ID")
                data = self._inspect(cid)
                self._cid = cid
                self._check(data, image_env)
            except BaseException:
                # Docker can finish creating the container after the CLI loses its response.
                self._remove()
                raise
        except BaseException:
            self._config.cleanup()
            raise
        return self

    def start(self) -> subprocess.Popen[bytes]:
        """Attach a single time. The controller owns communication and its deadline."""
        if self._cid is None or self._started:
            raise RuntimeError("An inspected, unused worker is required")
        self._started = True
        self._process = subprocess.Popen(
            [*self._docker, "start", "-ai", self._cid],
            env=self._env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        return self._process

    def finish(self) -> int:
        """Read the engine's exit status after the caller has drained and waited on the CLI."""
        if not self._cid or self._process is None or self._process.poll() is None:
            raise RuntimeError("The worker attachment has not finished")
        state = self._inspect(self._cid)["State"]
        code = state["ExitCode"]
        if (
            state["Status"] != "exited"
            or state["Running"] is not False
            or state["Error"]
            or type(code) is not int
            or not 0 <= code <= 255
            or (code == 0 and (state["OOMKilled"] or self._process.returncode != 0))
        ):
            raise RuntimeError("Worker exit could not be confirmed")
        return code

    def _remove(self) -> None:
        # Never remove by name, partial ID, shared directory, or a caller-supplied filter.
        try:
            cid = self._inspect(self._cid or self._name)["Id"]
            if self._call("container", "rm", "--force", cid) != cid:
                raise RuntimeError("Unexpected worker removal response")
            self.removed = True
        except Exception as exc:
            raise RuntimeError("Worker cleanup could not be confirmed") from exc
        finally:
            self._cid = None

    def __exit__(self, *exc: object) -> None:
        try:
            self._remove()
        finally:
            try:
                proc = self._process
                if proc and proc.poll() is None:
                    # Reap only our local docker CLI, even if the daemon is unavailable.
                    proc.kill()
                    proc.wait(timeout=5)
            finally:
                self._config.cleanup()
