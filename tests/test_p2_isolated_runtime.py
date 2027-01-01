"""Offline Docker CLI model. No daemon calls, external network, model requests or worker code."""

from __future__ import annotations

import json
import os
import runpy
import socket
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

IsolatedRun = runpy.run_path(str(Path(__file__).parents[1] / "scripts/benchmarks/isolated/runtime.py"))[
    "IsolatedRun"
]
IMAGE = "sha256:" + "5" * 64
CID = "8" * 64
ENV = ["PATH=/usr/bin", "PYTHON_VERSION=3.13"]


class Attachment:
    returncode = None

    def poll(self):
        return self.returncode

    def kill(self):
        self.returncode = -9

    def wait(self, timeout):
        return self.returncode


class Engine:
    """Model the inspected state separately from the flags the client requested."""

    def __init__(self, mounts):
        self.commands = []
        self.attachment = Attachment()
        self.container = {
            "Id": CID,
            "Image": IMAGE,
            "Config": {
                "Env": ENV.copy(),
                "Labels": {},
                "User": "65534:65534",
                "WorkingDir": "/tmp",
                "Entrypoint": ["/usr/local/bin/python"],
                "Cmd": ["-I", "-B", "-u", "/opt/pb/worker.py"],
                "OpenStdin": True,
                "Tty": False,
                "Healthcheck": {"Test": ["NONE"]},
            },
            "HostConfig": {
                "LogConfig": {"Type": "none"},
                "NetworkMode": "none",
                "Init": True,
                "PortBindings": {},
                "PublishAllPorts": False,
                "IpcMode": "none",
                "PidMode": "",
                "UTSMode": "",
                "ReadonlyRootfs": True,
                "Privileged": False,
                "CapDrop": ["ALL"],
                "CapAdd": None,
                "Tmpfs": {"/tmp": "rw,exec,nosuid,nodev,size=384m,mode=1777"},
                "GroupAdd": None,
                "SecurityOpt": ["no-new-privileges:true"],
                "Devices": [],
                "DeviceCgroupRules": None,
                "DeviceRequests": None,
                "Binds": None,
                "VolumesFrom": None,
                "PidsLimit": 128,
                "Memory": 768 * 1024**2,
                "MemorySwap": 768 * 1024**2,
                "NanoCpus": 10**9,
            },
            "State": {"Running": False, "Status": "created"},
            "Mounts": [
                {
                    "Type": "bind",
                    "Source": str(path),
                    "Destination": dest,
                    "RW": False,
                    "Propagation": "rprivate",
                }
                for dest, path in mounts.items()
            ],
        }
        self.config = None
        self.fault = None

    def record(self, argv, kwargs):
        assert argv[:2] == ["docker", "--config"] and argv[3:5] == ["--host", "unix:///var/run/docker.sock"]
        config = Path(argv[2])
        assert config.is_dir() and not list(config.iterdir())
        assert self.config is None or self.config == config
        self.config = config
        assert set(kwargs["env"]) == {"HOME", "PATH"} and kwargs["env"]["HOME"] == str(config)
        self.commands.append(argv[5:])
        return argv[5:]

    def call(self, argv, **kwargs):
        cmd = self.record(argv, kwargs)
        assert kwargs["timeout"] > 0 and kwargs["stdin"] == subprocess.DEVNULL
        if cmd[:2] == ["image", "inspect"]:
            assert cmd[-1] == IMAGE
            output = ("stale" if self.fault == "image" else IMAGE) + " " + json.dumps(ENV)
        elif cmd[0] == "create":
            name = next(arg.removeprefix("--name=") for arg in cmd if arg.startswith("--name="))
            label = next(arg.removeprefix("--label=") for arg in cmd if arg.startswith("--label="))
            self.container["Name"] = "/" + name
            k, v = label.split("=", 1)
            self.container["Config"]["Labels"][k] = v
            if self.fault == "timeout":
                raise subprocess.TimeoutExpired(argv, 25)
            output = CID[:12] if self.fault == "short" else CID
        elif cmd[:2] == ["container", "inspect"]:
            assert cmd[-1] in {CID, self.container["Name"][1:]}
            if self.fault == "name":
                self.container["Name"] = "/foreign"
            if self.fault == "owner":
                self.container["Config"]["Labels"].clear()
            output = json.dumps(self.container)
        elif cmd[:2] == ["container", "rm"]:
            assert cmd == ["container", "rm", "--force", CID]
            if self.fault == "remove":
                raise subprocess.CalledProcessError(1, argv, stderr=b"sensitive error")
            output = CID
        else:
            raise AssertionError(cmd[:2])
        return SimpleNamespace(stdout=output.encode())

    def attach(self, argv, **kwargs):
        assert self.record(argv, kwargs) == ["start", "-ai", CID]
        assert all(kwargs[k] == subprocess.PIPE for k in ("stdin", "stdout", "stderr"))
        self.container["State"] = {"Running": True, "Status": "running"}
        return self.attachment

    def exit(self, code):
        self.attachment.returncode = code
        self.container["State"] = {
            "Running": False,
            "Status": "exited",
            "Error": "",
            "OOMKilled": False,
            "ExitCode": code,
        }

    @property
    def removals(self):
        return [cmd[-1] for cmd in self.commands if cmd[:2] == ["container", "rm"]]


@pytest.fixture
def worker(tmp_path, monkeypatch):
    if os.name != "posix":
        pytest.skip("The offline Docker benchmark requires POSIX permissions and Unix sockets")
    root = tmp_path.resolve() / "attempt"
    root.mkdir(mode=0o700)
    mounts = {"/opt/pb": root / "worker", "/run/pb.sock": root / "model.sock", "/opt/tools": root / "tools"}
    mounts["/opt/pb"].mkdir()
    mounts["/opt/tools"].mkdir()
    (mounts["/opt/pb"] / "worker.py").write_bytes(b"")
    monkeypatch.chdir(root)
    with socket.socket(socket.AF_UNIX) as sock:
        sock.bind("model.sock")  # Use a short relative name even in long temporary directories.
        engine = Engine(mounts)
        monkeypatch.setenv("DOCKER_HOST", "ignored")
        monkeypatch.setenv("HTTPS_PROXY", "ignored")
        monkeypatch.setattr(subprocess, "run", engine.call)
        monkeypatch.setattr(subprocess, "Popen", engine.attach)
        yield root, mounts, engine


def test_inspected_worker_runs_once_and_reads_the_container_exit(worker):
    root, mounts, engine = worker
    attempt = IsolatedRun(root, IMAGE, mounts=mounts)
    with pytest.raises(RuntimeError):
        attempt.start()
    with attempt as run:
        assert run.config_checks and all(run.config_checks.values())
        cmd = next(c for c in engine.commands if c[0] == "create")
        assert set(cmd) >= {
            "-i",
            "--init",
            "--pull=never",
            "--network=none",
            "--ipc=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--user=65534:65534",
            "--log-driver=none",
            "--memory=768m",
            "--memory-swap=768m",
            "--pids-limit=128",
            "--cpus=1.0",
            "--entrypoint=/usr/local/bin/python",
            "--workdir=/tmp",
        }
        assert cmd[-5:] == [IMAGE, "-I", "-B", "-u", "/opt/pb/worker.py"]
        assert {arg for arg in cmd if arg.startswith("--mount=")} == {
            f"--mount=type=bind,src={path},dst={dest},readonly" for dest, path in mounts.items()
        }
        assert run.start() is engine.attachment
        with pytest.raises(RuntimeError):
            run.start()
        with pytest.raises(RuntimeError):
            run.finish()
        engine.exit(7)
        engine.attachment.returncode = 1
        assert run.finish() == 7
    assert attempt.removed and engine.removals == [CID] and not engine.config.exists()
    with pytest.raises(RuntimeError):
        attempt.start()
    with pytest.raises(RuntimeError), attempt:
        pytest.fail("re-entered a used worker")


@pytest.mark.parametrize(
    "key", ["outside", "symlink", "extra", "socket", "worker", "shared", "root", "comma"]
)
def test_misplaced_or_ambiguous_mounts_never_reach_docker(worker, key):
    root, mounts, engine = worker
    if key == "outside":
        mounts["/opt/tools"] = root.parent
    elif key == "symlink":
        alias = root / "alias"
        alias.symlink_to(mounts["/opt/tools"])
        mounts["/opt/tools"] = alias
    elif key == "extra":
        mounts["/extra"] = root
    elif key == "socket":
        mounts["/run/pb.sock"] = mounts["/opt/pb"] / "worker.py"
    elif key == "worker":
        (mounts["/opt/pb"] / "worker.py").unlink()
    elif key == "shared":
        mounts["/opt/tools"] = mounts["/opt/pb"]
    elif key == "root":
        root.chmod(0o755)
    else:
        mounts["/opt/tools"] = root / "tools,bind"
        mounts["/opt/tools"].mkdir()
    with pytest.raises(ValueError), IsolatedRun(root, IMAGE, mounts=mounts):
        pytest.fail("unexpected worker")
    assert not engine.commands


@pytest.mark.parametrize("kwargs", [{"memory_mb": 0}, {"cpus": float("nan")}, {"pid_limit": -1}, {"cpus": 0}])
def test_missing_limits_and_unpinned_images_are_refused(worker, kwargs):
    root, mounts, engine = worker
    with pytest.raises(ValueError):
        IsolatedRun(root, IMAGE, mounts=mounts, **kwargs)
    with pytest.raises(ValueError):
        IsolatedRun(root, "python:latest", mounts=mounts)
    assert not engine.commands


@pytest.mark.parametrize(
    "section,field,value",
    [
        ("Config", "User", "0"),
        ("Config", "Env", ENV + ["EXTRA=bad"]),
        ("Config", "Entrypoint", ["/bin/sh"]),
        ("Config", "Cmd", ["other.py"]),
        ("HostConfig", "ReadonlyRootfs", False),
        ("HostConfig", "Privileged", True),
        ("HostConfig", "CapAdd", ["SYS_ADMIN"]),
        ("HostConfig", "SecurityOpt", ["seccomp=unconfined"]),
        ("HostConfig", "NetworkMode", "host"),
        ("HostConfig", "IpcMode", "host"),
        ("HostConfig", "PidMode", "host"),
        ("HostConfig", "Memory", 0),
        ("HostConfig", "NanoCpus", 0),
        ("HostConfig", "PidsLimit", 0),
        ("HostConfig", "Devices", ["unexpected"]),
        ("HostConfig", "Tmpfs", {}),
        ("State", "Status", "running"),
        ("Mounts", "Source", "/wrong"),
        ("Mounts", "RW", True),
    ],
)
def test_docker_settings_are_checked_before_execution(worker, section, field, value):
    root, mounts, engine = worker
    data = engine.container[section]
    (data[0] if section == "Mounts" else data)[field] = value
    attempt = IsolatedRun(root, IMAGE, mounts=mounts)
    with pytest.raises(RuntimeError, match="configuration"), attempt:
        pytest.fail("unsafe configuration")
    assert not all(attempt.config_checks.values())
    assert attempt.removed and engine.removals == [CID] and not engine.config.exists()
    assert not any(cmd[0] == "start" for cmd in engine.commands)


@pytest.mark.parametrize("fault", ["timeout", "short"])
def test_lost_create_response_uses_name_and_label_to_recover_full_id(worker, fault):
    root, mounts, engine = worker
    engine.fault = fault
    attempt = IsolatedRun(root, IMAGE, mounts=mounts)
    with pytest.raises(RuntimeError), attempt:
        pytest.fail("ambiguous worker creation")
    assert attempt.removed and engine.removals == [CID] and not engine.config.exists()
    assert not any(cmd[0] == "start" for cmd in engine.commands)


@pytest.mark.parametrize("fault", ["name", "owner", "remove"])
def test_unknown_ownership_or_cleanup_failure_is_reported(worker, fault):
    root, mounts, engine = worker
    attempt = IsolatedRun(root, IMAGE, mounts=mounts)
    with pytest.raises(RuntimeError, match="cleanup") as error, attempt:
        engine.fault = fault
    assert "sensitive" not in str(error.value)
    assert not attempt.removed and not engine.config.exists()
    assert engine.removals == ([CID] if fault == "remove" else [])


def test_timeout_removes_only_this_worker_and_reaps_the_local_client(worker):
    root, mounts, engine = worker
    attempt = IsolatedRun(root, IMAGE, mounts=mounts)
    with pytest.raises(TimeoutError), attempt:
        attempt.start()
        raise TimeoutError
    assert engine.attachment.returncode is not None
    assert attempt.removed and engine.removals == [CID]


def test_cli_success_without_terminal_container_state_cannot_be_a_receipt(worker):
    root, mounts, engine = worker
    with IsolatedRun(root, IMAGE, mounts=mounts) as run:
        run.start()
        engine.exit(0)
        engine.container["State"]["Running"] = True
        with pytest.raises(RuntimeError):
            run.finish()


def test_local_image_mismatch_never_creates_any_container(worker):
    root, mounts, engine = worker
    engine.fault = "image"
    with pytest.raises(RuntimeError), IsolatedRun(root, IMAGE, mounts=mounts):
        pytest.fail("unverified image")
    assert not engine.config.exists() and [c[0] for c in engine.commands] == ["image"]
