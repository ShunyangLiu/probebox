"""Sanitize launch metadata and expose the value sanitizers used by discovery."""

from __future__ import annotations

import re
from typing import Any

from probebox.discover.sanitize_values import (
    _REFERENCE,
    _SECRET_OPTION,
    MAX_CONFIG_BYTES,
    MAX_TEXT_BYTES,
    REDACTED,
    component,
    failure_class,
    home_of,
    host_class,
    label_path,
    raw_references,
    references,
    resolve_references,
    sanitize_url,
    secret_like,
    value_class,
    variable_name,
)

__all__ = [
    "FETCHERS", "MAX_CONFIG_BYTES", "MAX_TEXT_BYTES", "REDACTED", "SHELLS", "WINDOWS_SHELLS",
    "component", "failure_class", "home_of", "host_class", "label_path", "raw_references", "references",
    "resolve_references", "sanitize_launch", "sanitize_token", "sanitize_url", "secret_like", "value_class",
    "variable_name",
]

_PROGRAM = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,63}\Z")
_FLAG = re.compile(r"-{1,2}[A-Za-z](?:[A-Za-z0-9_-]{0,38})\Z")
_WORD = re.compile(r"[A-Za-z][A-Za-z0-9._-]{0,31}\Z")
_PACKAGE = re.compile(
    r"(@[A-Za-z0-9][A-Za-z0-9._-]*/)?([A-Za-z0-9][A-Za-z0-9._-]*)(?:(@|==)([\^~*<>=|0-9A-Za-z][0-9A-Za-z._+*^~|-]*))?\Z")
_IMAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/:-]*\Z")
_IMAGE_TAG = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,127}\Z")
_IMAGE_DIGEST = re.compile(r"(?:sha256:[0-9a-f]{64}|sha512:[0-9a-f]{128})\Z")
_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://\S+\Z")
_DRIVE_ROOT = re.compile(r"[A-Za-z]:[\\/]?\Z")
_NPM_EXACT = re.compile(r"\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?\Z")
_PYTHON_EXACT = re.compile(r"\d+(\.\d+)*\Z")
# A name that says the thing it stands for is a credential.
_CREDENTIAL_LOCATION = re.compile(
    r"(^|[._-])(ssh|aws|gcloud|azure|kube|kubectl|docker|gnupg|netrc|npmrc|pypirc|env)([._-]|$)|"
    r"id_(rsa|ecdsa|ed25519)|credential|secret|token|\.pem$|\.key$|\.pfx$", re.I)


def _path_token(text: str, home: str | None) -> dict[str, Any]:
    """Where a local path is, never where exactly: its breadth is the security-relevant part."""
    unified = text.replace("\\", "/")
    token: dict[str, Any] = {"kind": "path", "shape": "relative"}
    if unified in ("~", "~/"):
        token["shape"] = "home"
    elif unified == "/" or _DRIVE_ROOT.fullmatch(text):
        token["shape"] = "filesystem-root"
    elif unified.startswith("~/"):
        token["shape"] = "under-home"
    elif unified.startswith("/") or re.match(r"[A-Za-z]:/", unified):
        token["shape"] = "absolute"
        if home:
            normalized = home.replace("\\", "/").rstrip("/").lower() + "/"
            if unified.lower().startswith(normalized):
                token["shape"] = "under-home"
    leaf = unified.rstrip("/").rsplit("/", 1)[-1]
    if re.fullmatch(r"[A-Za-z0-9._-]{1,48}", leaf) and not secret_like(leaf):
        token["leaf"] = leaf
        token["credential_location"] = bool(_CREDENTIAL_LOCATION.search(leaf))
    components = [part for part in unified.split("/") if part]
    if token["shape"] == "relative" and 0 < len(components) <= 3 and all(
            re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,47}", part) for part in components):
        token["relative"] = "/".join(components)  # A short plain relative path names no one.
    return token


def _package_token(text: str) -> dict[str, Any] | None:
    """A package specification: ``@scope/name``, ``name@1.2.3`` (npm) or ``name==1.2.3`` (Python)."""
    match = _PACKAGE.fullmatch(text)
    if not match or len(text) > 160 or not re.search(r"[A-Za-z]", match.group(2)):
        return None
    scope, name, separator, version = match.groups()
    if separator == "==":
        return {"kind": "package", "ecosystem": "python", "name": name.lower(), "version": version,
                "pinned": bool(version and _PYTHON_EXACT.fullmatch(version))}
    return {"kind": "package", "ecosystem": "npm", "name": (scope or "") + name, "version": version,
            "pinned": bool(version and _NPM_EXACT.fullmatch(version))}


def _python_package(text: str) -> dict[str, Any] | None:
    """A Python package specification as ``uvx`` and friends read it: ``name``, ``name==1.2.3``,
    ``name@1.2.3`` or ``name@latest``. Only an exact version, after ``==`` or uv's ``@`` shorthand,
    fixes what runs; a bare name or a tag such as ``@latest`` is unpinned, and an npm
    ``@scope/name`` is not a Python package."""
    match = _PACKAGE.fullmatch(text)
    if not match or len(text) > 160 or not re.search(r"[A-Za-z]", match.group(2)):
        return None
    scope, name, separator, version = match.groups()
    if scope:
        return None
    exact = bool(version and _PYTHON_EXACT.fullmatch(version))
    return {"kind": "package", "ecosystem": "python", "name": name.lower(), "version": version,
            "pinned": exact and separator in ("==", "@")}


def _image_token(text: str) -> dict[str, Any] | None:
    """A container image reference such as ``registry/owner/image:tag``, ``image:tag@sha256:...``
    or ``image@sha256:...``.

    Told apart from a file path by a registry-looking first component, or by a tag or digest.
    Only a digest fixes what runs. A tag is a name its publisher can move, so a tag, whether or
    not it looks like a version, leaves the image unpinned. The digest is not written; the
    algorithm it uses is.
    """
    name, at, digest = text.partition("@")
    if at and not _IMAGE_DIGEST.fullmatch(digest):
        return None  # Not an image digest: a package specification, or something else.
    # A tag follows the last colon that comes after the last slash; an earlier colon is a port.
    head, slash, last = name.rpartition("/")
    repository_last, colon, tag = last.rpartition(":")
    repository = head + slash + (repository_last if colon else last)
    if len(text) > 256 or not _IMAGE.fullmatch(repository) or secret_like(name):
        return None  # The digest is not judged: a digest is a long run of hex by definition.
    if colon and not _IMAGE_TAG.fullmatch(tag):
        return None
    first = repository.partition("/")[0]
    if not (("." in first or first == "localhost") or colon or at):
        return None
    return {"kind": "image", "repository": repository.lower(), "tag": tag if colon else None,
            "digest": digest.partition(":")[0] if at else None, "pinned": bool(at)}


def sanitize_token(text: Any, home: str | None) -> dict[str, Any]:
    """One command-line argument reduced to what can safely be said about it."""
    if not isinstance(text, str) or not text.strip() or len(text) > 4096:
        return {"kind": "opaque"}
    value = text.strip()
    if _URL.fullmatch(value):
        return sanitize_url(value)
    if "@" in value[1:]:
        # An image by digest is told before the digest inside it is taken for a secret of its own.
        image = _image_token(value)
        if image:
            return image
    if _REFERENCE.search(value):
        return {"kind": "placeholder", "references": references(value)}
    if secret_like(value):
        return {"kind": "secret"}
    if value.startswith("@") or "@" in value[1:] or "==" in value:
        return _package_token(value) or {"kind": "opaque"}
    pathlike = not any(character.isspace() for character in value)
    if pathlike and (value.startswith((".", "~", "/")) or "\\" in value or re.match(r"[A-Za-z]:", value)):
        return _path_token(value, home)
    image = _image_token(value)
    if image:
        return image
    if pathlike and "/" in value:
        return _path_token(value, home)
    if value.isdecimal():
        return {"kind": "number"}
    mixed = any(character.isupper() for character in value) and any(
        character.isdigit() for character in value) and any(character.islower() for character in value)
    return {"kind": "word", "value": value} if _WORD.fullmatch(value) and not mixed else {"kind": "opaque"}


SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "cmd", "cmd.exe", "powershell", "powershell.exe",
                    "pwsh", "pwsh.exe"})
WINDOWS_SHELLS = frozenset({"cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe"})
_SHELL_COMMAND_FLAGS = {"-c", "/c", "/k", "-command", "-encodedcommand", "-enc"}
# Windows shells write their options with a slash, which elsewhere would name a path.
_SLASH_OPTION = re.compile(r"/[A-Za-z][A-Za-z0-9_]{0,20}\Z")
# Programs that fetch a package or an image and run it, what kind of thing they run, and the words
# that name their own subcommands rather than the thing that runs.
FETCHERS: dict[str, tuple[str, tuple[str, ...]]] = {
    "npx": ("npm", ()), "npx.cmd": ("npm", ()), "bunx": ("npm", ()), "bun": ("npm", ("x", "run")),
    "pnpm": ("npm", ("dlx",)), "pnpm.cmd": ("npm", ("dlx",)), "uvx": ("python", ()),
    "uvx.exe": ("python", ()), "uv": ("python", ("tool", "run", "x")), "pipx": ("python", ("run",)),
    "pipx.exe": ("python", ("run",)),
    "docker": ("image", ("run", "compose")), "docker.exe": ("image", ("run", "compose")),
    "podman": ("image", ("run",)), "podman.exe": ("image", ("run",)),
}


# Container runner options that consume the following argument as their own value rather than the
# image name (e.g. ``docker run -e FOO=bar --name box ubuntu``).
_CONTAINER_VALUE_FLAGS = frozenset({
    "-e", "--env", "--env-file", "-v", "--volume", "--mount", "-p", "--publish", "--name",
    "-w", "--workdir", "-u", "--user", "--network", "--net", "--entrypoint", "-l", "--label",
    "--platform", "--pull", "--restart", "-m", "--memory", "--cpus", "-h", "--hostname",
    "--add-host", "--cap-add", "--cap-drop", "--device", "--dns", "--log-driver", "--security-opt",
    "--label-file", "--cidfile", "--expose", "--ipc", "--pid", "--uts", "--shm-size", "--tmpfs",
    "--ulimit", "--userns", "--volumes-from", "--gpus", "--log-opt", "--runtime", "--stop-signal",
})
# Known boolean (no-argument) flags on ``docker run`` / ``podman run``; unknown flags leave the
# image position ambiguous rather than guessing that the next token is the image.
_CONTAINER_BOOL_FLAGS = frozenset({
    "-i", "-t", "-d", "-P", "--interactive", "--tty", "--detach", "--rm", "--init", "--privileged",
    "--read-only", "--publish-all", "--sig-proxy", "--no-healthcheck", "--oom-kill-disable",
})
_CONTAINER_SHORT_BOOL_CHARS = frozenset("itdP")
_CONTAINER_SHORT_VALUE_CHARS = frozenset("evpwhulm")  # The one-letter forms of the value flags above.


def _container_option(raw: str) -> str:
    """How ``docker run`` reads one option: ``"value"`` when the argument after it belongs to it,
    ``"bool"`` when it stands alone, and ``""`` when it is not one this code knows, which leaves
    where the image is uncertain.

    Short options keep their case, as the runner reads them: ``-P`` publishes every port and takes
    no value, ``-p`` publishes one and takes the next argument.
    """
    if raw in _CONTAINER_VALUE_FLAGS:
        return "value"
    if raw in _CONTAINER_BOOL_FLAGS:
        return "bool"
    letters = raw[1:]
    if not letters or not raw.startswith("-") or letters.startswith("-"):
        return ""
    if letters[-1] in _CONTAINER_SHORT_VALUE_CHARS and all(
            ch in _CONTAINER_SHORT_BOOL_CHARS for ch in letters[:-1]):
        return "value"  # A group of short options that ends in one taking a value: ``-itp 8080:80``.
    return "bool" if all(ch in _CONTAINER_SHORT_BOOL_CHARS for ch in letters) else ""


def sanitize_launch(command: list[Any], home: str | None) -> dict[str, Any]:
    """A command line as a launch description: a program and a list of classified arguments.

    An argument is written as what it is known to be: an option, a number, a package, an image,
    a path by its shape, a URL by its origin. A bare word is known to be a name only when the
    program is one that fetches and runs packages or container images, and only for the first
    positional such word; every other bare word is left out, since nothing tells a plain word
    from a credential that looks like one.
    """
    if not command or not isinstance(command[0], str) or not command[0].strip():
        return {"program": REDACTED, "from": "unknown", "shell": False, "argv": []}
    program = command[0].strip()
    basename = re.split(r"[\\/]", program)[-1]
    launcher = basename.lower()
    fetcher, subcommands = FETCHERS.get(launcher, (None, ()))
    launch: dict[str, Any] = {
        "program": basename if _PROGRAM.fullmatch(basename) and not secret_like(basename) else REDACTED,
        "from": "absolute" if re.search(r"[\\/]", program) or program.startswith("~") else "PATH",
        "shell": False,
        "argv": [],
    }
    secret_option = False
    flag_takes_value = False
    package_option = False  # The next argument is the package a Python launcher's ``--from`` names.
    image_ambiguous = False
    named = False  # Whether the package or image the launcher runs has gone by.
    for raw in command[1:]:
        from_option, package_option = package_option, False
        if not isinstance(raw, str):
            launch["argv"].append({"kind": "opaque"})
            secret_option = False
            flag_takes_value = False
            continue
        if raw == "--" and not flag_takes_value and not secret_option:
            # The end of the options. For a container runner what follows is the image and then
            # the container's own command line, so an option before it that is not known no
            # longer leaves the position of the image uncertain.
            launch["argv"].append({"kind": "flag", "name": raw})
            if fetcher == "image" and not named:
                image_ambiguous = False
            continue
        name, separator, inline = raw.partition("=")
        if _FLAG.fullmatch(raw) or (launcher in WINDOWS_SHELLS and _SLASH_OPTION.fullmatch(raw)):
            # The option is a name of its own, unless a credential is stuck into that name; a
            # value attached to it is classified like any other.
            launch["argv"].append({"kind": "secret"} if secret_like(raw.lstrip("-/")) else {"kind": "flag", "name": raw})
            secret_option = bool(_SECRET_OPTION.search(raw))
            package_option = fetcher == "python" and not named and raw == "--from"
            if fetcher == "image" and not named:
                option = _container_option(raw)
                flag_takes_value = option == "value"
                image_ambiguous = image_ambiguous or not option
            else:
                flag_takes_value = False
            continue
        if separator and _FLAG.fullmatch(name):
            launch["argv"].append({"kind": "secret"} if secret_like(name.lstrip("-")) else {"kind": "flag", "name": name})
            inline_token = (
                {"kind": "secret"} if secret_like(inline) or _SECRET_OPTION.search(name)
                else sanitize_token(inline, home)
            )
            if fetcher == "python" and not named and name == "--from" and inline_token.get("kind") in ("package", "word", "image"):
                inline_token = _python_package(inline.strip()) or {"kind": "opaque"}
                named = inline_token.get("kind") == "package"
            if fetcher == "image" and not named and inline_token.get("kind") == "image":
                inline_token = {"kind": "opaque"}
            launch["argv"].append(inline_token)
            secret_option = False
            flag_takes_value = False
            continue
        # The value that follows an option named like a credential is one, whatever it looks like.
        if secret_option:
            launch["argv"].append({"kind": "secret"})
            secret_option = False
            flag_takes_value = False
            continue
        token = sanitize_token(raw, home)
        kind = token["kind"]
        if from_option:
            token = _python_package(raw.strip()) if kind in ("package", "word", "image") else token
            if token is None:
                token = {"kind": "opaque"}
            named = named or token["kind"] == "package"
            launch["argv"].append(token)
            continue
        if fetcher == "python" and kind in ("package", "image") and not named:
            token = _python_package(raw.strip()) or token
        if flag_takes_value:
            flag_takes_value = False
            opt_token = {"kind": "opaque"} if kind in ("word", "image") else token
            launch["argv"].append(opt_token)
            continue
        if kind == "word":
            if not named and str(token["value"]).lower() in subcommands:
                token = {"kind": "subcommand", "name": str(token["value"]).lower()}
            elif fetcher in ("npm", "python") and not named:
                token = {"kind": "package", "ecosystem": fetcher, "name": str(token["value"]).lower(),
                         "version": None, "pinned": False}
                named = True
            elif fetcher == "image" and not named and not image_ambiguous:
                token = {"kind": "image", "repository": str(token["value"]).lower(),
                         "tag": None, "digest": None, "pinned": False}
                named = True
            else:
                token = {"kind": "opaque"}
        elif fetcher == "image" and not named:
            if image_ambiguous:
                if kind == "image":
                    token = {"kind": "opaque"}
            elif kind == "image":
                named = True
            elif kind == "path" and token.get("relative") and not raw.strip().startswith(".") and _IMAGE.fullmatch(
                    str(token["relative"]).lower()):
                # ``docker run owner/image`` names an image with neither a registry nor a tag.
                token = {"kind": "image", "repository": str(token["relative"]).lower(),
                         "tag": None, "digest": None, "pinned": False}
                named = True
            else:
                image_ambiguous = True
        elif kind in ("package", "image"):
            named = True
        launch["argv"].append(token)
    if launcher in SHELLS and any(
        token.get("name", "").lower() in _SHELL_COMMAND_FLAGS for token in launch["argv"]):
        launch["shell"] = True
    return launch
