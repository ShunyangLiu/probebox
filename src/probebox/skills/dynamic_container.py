"""Pin the Docker daemon and manage the isolated Skill container lifecycle."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import time
from pathlib import Path

IMAGE = "probebox-skill-agent:0.1.0"
LABELS = {
    "org.probebox.skill-agent.version": "0.1.0",
    "org.probebox.skill-agent.protocol": "1",
    "org.probebox.skill-agent.base": "probebox-skill-agent-base:1027b00b5e347f838a953a6788820eaa24d51a61a13570020011bb85b86ae598",
}
DOCKER_TIMEOUT = 10
# The Docker CLI copies proxy settings from the user's client configuration into every
# container, credentials included; `--network=none` does not stop that. Empty `-e` values
# override them. Uppercase and lowercase are what current CLIs inject; camelCase is defensive.
_PROXY_VARIABLES = ("HTTP_PROXY", "http_proxy", "httpProxy", "HTTPS_PROXY", "https_proxy", "httpsProxy",
                   "FTP_PROXY", "ftp_proxy", "ftpProxy", "ALL_PROXY", "all_proxy", "allProxy",
                   "NO_PROXY", "no_proxy", "noProxy")
# ENV of the pinned image, which is itself verified by immutable ID and labels. HOME and
# HOSTNAME are added by the container runtime and are not part of the recorded environment.
_CONTAINER_ENV_KEYS = frozenset({"PATH", "LANG", "GPG_KEY", "PYTHON_VERSION", "PYTHON_SHA256"})
# Every run labels its own container with a random value. A name alone never proves that a
# container is ours to remove; the label does, and the immutable ID is what gets removed. The
# start template puts the label on its own line ahead of the recorded environment.
RUN_LABEL = "org.probebox.skill-agent.run"
_OWNERSHIP_FORMAT = '{{.Id}} {{index .Config.Labels "' + RUN_LABEL + '"}}'
_START_FORMAT = '{{index .Config.Labels "' + RUN_LABEL + '"}}\n{{json .Config.Env}}'
_DOCKER_ENV_KEYS = ("PATH", "HOME", "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG",
                    "DOCKER_TLS", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH", "XDG_CONFIG_HOME",
                    "SSH_AUTH_SOCK")


def _container_name(cidfile: Path) -> str:
    # Independent of CID file creation, so startup failure cannot disable cleanup.
    return "probebox-skill-" + hashlib.sha256(str(cidfile.absolute()).encode()).hexdigest()[:32]


class _DockerConnection:
    """Snapshot context or host settings so start and cleanup reach the same daemon."""

    def __init__(self, env: dict[str, str], context: str, host: str, daemon_id: str):
        self.env = env
        self.context = context
        self.host = host
        self.daemon_id = daemon_id

    def run(self, *args: str, timeout: float = DOCKER_TIMEOUT) -> subprocess.CompletedProcess[str]:
        return subprocess.run(["docker", *args], capture_output=True, text=True, check=False,
                              timeout=timeout, env=self.env)

    def current_daemon_id(self) -> str | None:
        try:
            result = self.run("info", "--format", "{{.ID}}")
        except (OSError, subprocess.TimeoutExpired):
            return None
        identity = result.stdout.strip() if result.returncode == 0 else ""
        return None if identity in ("", "<no value>") else identity

    def describe(self) -> str:
        return f"Docker context {self.context!r} at {self.host}, daemon {self.daemon_id}"

    def report(self) -> dict[str, str]:
        return {"context": self.context, "host": self.host, "daemon_id": self.daemon_id}

    def same_daemon(self) -> bool:
        return self.current_daemon_id() == self.daemon_id

    def require_recorded_daemon(self, refusal: str) -> None:
        """Refuse an action on any daemon other than the recorded one."""
        if not self.same_daemon():
            raise ValueError(f"Docker endpoint no longer reaches the recorded daemon; {refusal} "
                             f"({self.describe()})")

    @classmethod
    def resolve(cls) -> _DockerConnection:
        env = {key: os.environ[key] for key in _DOCKER_ENV_KEYS if key in os.environ}
        if env.get("DOCKER_HOST") and env.get("DOCKER_CONTEXT") not in (None, "", "default"):
            raise ValueError("DOCKER_HOST and DOCKER_CONTEXT are both set; "
                             "unset one so the Docker endpoint is unambiguous")
        if env.get("DOCKER_HOST"):
            env.pop("DOCKER_CONTEXT", None)
            context, host = "default", env["DOCKER_HOST"]
        else:
            context = env.get("DOCKER_CONTEXT", "")
            if not context:
                try:
                    shown = subprocess.run(["docker", "context", "show"], capture_output=True, text=True,
                                           timeout=DOCKER_TIMEOUT, check=False, env=env)
                except FileNotFoundError as error:
                    raise ValueError("the Docker CLI was not found on PATH; dynamic mode needs Docker and the "
                                     "pinned agent image") from error
                if shown.returncode or not shown.stdout.strip():
                    raise ValueError("unable to resolve the active Docker context")
                context = shown.stdout.strip()
            inspected = subprocess.run(["docker", "context", "inspect", context, "--format", "{{json .}}"],
                                       capture_output=True, text=True, timeout=DOCKER_TIMEOUT, check=False,
                                       env=env)
            if inspected.returncode or not inspected.stdout.strip():
                raise ValueError("selected Docker context is unavailable")
            try:
                metadata = json.loads(inspected.stdout)
                host = metadata["Endpoints"]["docker"]["Host"]
            except (ValueError, TypeError, KeyError, IndexError):
                raise ValueError("selected Docker context has invalid endpoint metadata") from None
            if not isinstance(host, str) or not host.strip():
                raise ValueError("selected Docker context has invalid endpoint metadata")
            env["DOCKER_CONTEXT"] = context
        connection = cls(env, context, host, "")
        connection.daemon_id = connection.current_daemon_id() or ""
        if not connection.daemon_id:
            raise ValueError(f"unable to identify the Docker daemon at {connection.host}")
        return connection


def _docker_answer(docker: _DockerConnection, *args: str, timeout: float = 5.0
                    ) -> subprocess.CompletedProcess[str] | None:
    """Run one bounded Docker command; an unreachable or hanging daemon yields None."""
    try:
        return docker.run(*args, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return None


def _denied(result: subprocess.CompletedProcess[str] | None, subject: str) -> bool:
    """True only when Docker explicitly reports `subject` missing and names exactly that subject."""
    return (result is not None and result.returncode != 0
            and result.stderr.strip().lower().endswith("no such container: " + subject.lower()))


# The ID Docker reports for a container on every supported daemon: 64 hex characters, bare.
_CONTAINER_ID = re.compile(r"[0-9a-f]{64}")


def _classify(result: subprocess.CompletedProcess[str] | None, subject: str, ownership: str) -> tuple[str, str]:
    """``owned`` or ``foreign`` (with the immutable ID), ``absent``, or ``unknown``."""
    if result is not None and result.returncode == 0:
        identifier, _, label = result.stdout.strip().partition(" ")
        # Whatever is passed on to `docker rm` must be a bare ID, never something option-like.
        if not _CONTAINER_ID.fullmatch(identifier):
            return "unknown", ""
        # An empty token would match an unlabelled container, so it never establishes ownership.
        return ("owned" if ownership and label == ownership else "foreign"), identifier
    # A denial is believed only when nothing else was reported: contradictory output is unknown.
    if result is not None and result.stdout.strip():
        return "unknown", ""
    return ("absent" if _denied(result, subject) else "unknown"), ""


def _cleanup_container(cidfile: Path, docker: _DockerConnection | None = None, ownership: str = "") -> None:
    docker = _DockerConnection.resolve() if docker is None else docker
    name = _container_name(cidfile)
    unverified = (f"unable to verify isolated container removal: {name}; removal unverified "
                  f"({docker.describe()})")
    if not docker.same_daemon():
        raise ValueError(unverified + "; no removal command was sent")
    state, identifier = _classify(
        _docker_answer(docker, "container", "inspect", name, "--format", _OWNERSHIP_FORMAT), name, ownership)
    if state == "foreign":
        raise ValueError(unverified + "; a container with this name exists that the run did not "
                                     "create, so no removal command was sent")
    if state == "unknown":
        raise ValueError(unverified + "; ownership could not be determined, so no removal command was sent")
    if state == "owned":
        removed = _docker_answer(docker, "rm", "-f", identifier)
        if not (removed is not None and removed.returncode == 0):
            state, _ = _classify(
                _docker_answer(docker, "container", "inspect", name, "--format", _OWNERSHIP_FORMAT),
                name, ownership)
            if state != "absent":
                raise ValueError(unverified)
    # Absence and removal are evidence only on the daemon that started the container.
    if not docker.same_daemon():
        raise ValueError(unverified)


def _container_environment(docker: _DockerConnection, name: str, proc: subprocess.Popen, deadline: float
                           ) -> tuple[str, list[str]] | None:
    """The run label and the environment Docker recorded for the container; None if none was created.

    Each call is bounded by the run's absolute deadline, not only by its own timeout."""
    while proc.poll() is None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("dynamic run timed out")
        result = _docker_answer(docker, "container", "inspect", name, "--format", _START_FORMAT,
                                timeout=min(5.0, remaining))
        if result is not None and result.returncode == 0:
            label, newline, payload = result.stdout.partition("\n")
            try:
                environment = json.loads(payload)
            except ValueError:
                environment = None
            # An empty label simply fails the ownership comparison in the caller.
            if (not newline or label != label.strip() or " " in label
                    or not isinstance(environment, list)
                    or not all(isinstance(item, str) and "=" in item for item in environment)):
                raise ValueError("isolated container environment is unreadable")
            return label, environment
        time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))
    return None


def _require_clean_environment(environment: list[str]) -> None:
    """Refuse any variable the pinned image does not define, and any non-empty proxy setting."""
    unexpected = set()
    for entry in environment:
        variable, _, value = entry.partition("=")
        if variable not in _CONTAINER_ENV_KEYS and (variable not in _PROXY_VARIABLES or value):
            unexpected.add(variable)
    if unexpected:
        raise ValueError("isolated agent environment contains unexpected variables: "
                         + ", ".join(sorted(unexpected)))


def _docker_image_id(docker: _DockerConnection) -> str:
    result = docker.run("image", "inspect", IMAGE)
    if result.returncode:
        raise ValueError("fixed Skill agent image is unavailable; build docker/skill-agent first")
    try:
        image, = json.loads(result.stdout)
    except (ValueError, TypeError):
        raise ValueError("fixed Skill agent image metadata is invalid") from None
    config = image.get("Config") or {}
    labels = config.get("Labels") or {}
    runtime_sha256 = hashlib.sha256(Path(__file__).with_name("agent_runtime.py").read_bytes()).hexdigest()
    expected_labels = {**LABELS, "org.probebox.skill-agent.runtime-sha256": runtime_sha256}
    if any(labels.get(key) != expected for key, expected in expected_labels.items()):
        raise ValueError("Skill agent image labels do not match the pinned runtime")
    image_id = image.get("Id")
    if not isinstance(image_id, str) or not image_id.startswith("sha256:"):
        raise ValueError("Skill agent image has no immutable local image ID")
    return image_id


def _container_command(image_id: str, skill_dir: Path, with_skill: bool, cidfile: Path,
                       ownership: str) -> list[str]:
    # --mount parses commas, so refuse ambiguous paths instead of changing the mount specification.
    source = str(skill_dir)
    if "," in source or "\n" in source:
        raise ValueError("Skill path contains unsupported mount characters")
    command = [
        "docker", "run", "--rm", "--init", "--interactive", "--cidfile", str(cidfile),
        "--name", _container_name(cidfile),
        # Marks the container as this run's, so cleanup can never remove anything else.
        "--label", RUN_LABEL + "=" + ownership,
        *[item for variable in _PROXY_VARIABLES for item in ("-e", variable + "=")],
        "--network=none", "--read-only",
        "--user=65532:65532", "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
        "--pids-limit=32", "--memory=512m", "--memory-swap=512m", "--cpus=0.50",
        "--ulimit", "fsize=1048576:1048576", "--ulimit", "nofile=64:64",
        "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=16m,uid=65532,gid=65532",
        "--tmpfs", "/work:rw,noexec,nosuid,nodev,size=16m,uid=65532,gid=65532",
        "--mount", f"type=bind,src={source},dst=/skill,readonly",
        image_id,
    ]
    if with_skill:
        command.append("--with-skill")
    return command
