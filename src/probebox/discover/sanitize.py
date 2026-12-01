"""The sanitized asset model: what may be written about a discovered asset, and what never is.

Discovery reads configuration that holds credentials, local paths, private hostnames and free
text. A report keeps structure only: program names, package names, option names, the *names* of
variables and headers, and the scheme, host and port of a URL. No value of an environment
variable or header is ever written, a command-line argument is reduced to one of the classes
below or dropped, and a path becomes a label relative to a search root.

The rule for everything that is not one of those known shapes is to leave it out. A word that
could be a package name could just as well be a credential, and a file name can hold anything a
file can.
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit

REDACTED = "<redacted>"
MAX_CONFIG_BYTES = 8 * 1024 * 1024
MAX_TEXT_BYTES = 128 * 1024

_PROGRAM = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,63}\Z")
_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}\Z")
_FLAG = re.compile(r"-{1,2}[A-Za-z](?:[A-Za-z0-9_-]{0,38})\Z")
_WORD = re.compile(r"[A-Za-z][A-Za-z0-9._-]{0,31}\Z")
_PACKAGE = re.compile(
    r"(@[A-Za-z0-9][A-Za-z0-9._-]*/)?([A-Za-z0-9][A-Za-z0-9._-]*)(?:(@|==)([\^~*<>=|0-9A-Za-z][0-9A-Za-z._+*^~|-]*))?\Z")
_IMAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/:-]*\Z")
_IMAGE_TAG = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,127}\Z")
_IMAGE_DIGEST = re.compile(r"(?:sha256:[0-9a-f]{64}|sha512:[0-9a-f]{128})\Z")
_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://\S+\Z")
_DRIVE_ROOT = re.compile(r"[A-Za-z]:[\\/]?\Z")
# A path component made of letters, digits and a few ordinary separators.
_PLAIN_COMPONENT = re.compile(r"[\w. +@()\-]{1,64}\Z", re.UNICODE)
_SECRET_OPTION = re.compile(r"key|token|secret|passw|pwd|credential|\bpat\b|private", re.I)
# Match known credential prefixes at the start of a string or after any non-alphanumeric separator
# so values such as "my-ghp_..." or "prefix_sk-live123456" are also caught.
_SECRET_PREFIXES = re.compile(
    r"(?:^(?:sk[-_]|pk[-_]|rk[-_]|hf_|r8_)"
    r"|(?:^|(?<=[^A-Za-z0-9]))(?:(?:sk|pk|rk)[-_][A-Za-z0-9]{6,}|(?:hf|r8)_[A-Za-z0-9]{6,}"
    r"|gh[pousr]_|github_pat_|glpat-|xox[a-z]-|AKIA|ASIA|AIza|ya29\.|npm_|"
    r"shpat_|shpca_|sppi_|dop_v1_|sbp_|vercel_|figd_))", re.I)
_SIGNED_TOKEN = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
_PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
_HEX_BLOB = re.compile(r"\b[0-9a-fA-F]{32,}\b")
_NPM_EXACT = re.compile(r"\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?\Z")
_PYTHON_EXACT = re.compile(r"\d+(\.\d+)*\Z")
# A name that says the thing it stands for is a credential.
_CREDENTIAL_LOCATION = re.compile(
    r"(^|[._-])(ssh|aws|gcloud|azure|kube|kubectl|docker|gnupg|netrc|npmrc|pypirc|env)([._-]|$)|"
    r"id_(rsa|ecdsa|ed25519)|credential|secret|token|\.pem$|\.key$|\.pfx$", re.I)
_VARIABLE = r"[A-Za-z_][A-Za-z0-9_]*"
_VARIABLE_NAME = re.compile(_VARIABLE + r"\Z")
# A reference to a variable or a prompted input rather than a value. Each form has a group of its
# own that holds exactly the variable's name, so that nothing else written in the template, such
# as the default after ``:-``, is ever taken for a name: ``${env.VAR}``, ``${input:name}``,
# ``${VAR}`` and ``${VAR:-default}``, ``$VAR``, ``%VAR%``, ``{{env.VAR}}``, ``<NAME>``, and the
# "YOUR_API_KEY" convention of documentation, which names no variable.
_REFERENCE = re.compile(
    rf"(?:\$\{{env[.:](?P<envdot>{_VARIABLE})\}}"
    rf"|\$\{{input:(?P<input>[A-Za-z_][A-Za-z0-9_.-]{{0,64}})\}}"
    rf"|\$\{{(?P<braced>{_VARIABLE})(?::[-\w]{{1,256}})?\}}"
    rf"|\$(?P<plain>{_VARIABLE})"
    rf"|%(?P<percent>{_VARIABLE})%"
    rf"|\{{\{{(?:env\.)?(?P<template>[A-Za-z_][A-Za-z0-9_.-]{{0,64}})\}}\}}"
    rf"|<(?P<angle>[A-Za-z_][A-Za-z0-9_. -]{{0,40}})>"
    rf"|\bYOUR[_ -][A-Z0-9_ -]{{3,40}}\b)")
# The forms that name something the environment cannot supply.
_PROMPTED = ("input",)


def _encoded_secret(component: str) -> bool:
    """One run of characters that mixes cases and digits the way an encoded secret does.

    Judged per component, because a long package name or path is long only by joining plain
    words, while a secret is long inside one word.
    """
    compact = re.sub(r"[-_.]", "", component)
    has_digit = any(character.isdigit() for character in compact)
    if len(compact) >= 24 and has_digit and any(c.isupper() for c in compact) and any(c.islower() for c in compact):
        return True
    return len(compact) >= 40 and has_digit


def secret_like(value: str) -> bool:
    """Whether a value should be treated as a credential. Biased towards yes: a false positive
    only hides something, a false negative would publish it."""
    text = value.strip()
    if not text:
        return False
    if _SECRET_PREFIXES.search(text) or _SIGNED_TOKEN.search(text) or _PRIVATE_KEY.search(text):
        return True
    if _HEX_BLOB.search(text):
        return True
    return any(_encoded_secret(part) for part in re.split(r"[/@\\]", text))


def _named(match: re.Match[str]) -> tuple[str, str] | None:
    """The form of a reference and the one name it holds, or None when it names nothing."""
    kind = match.lastgroup
    if kind is None:
        return None  # A documentation placeholder such as YOUR_API_KEY.
    name = match.group(kind)
    if kind == "angle" and not _VARIABLE_NAME.fullmatch(name):
        return None  # Prose in angle brackets, not the name of anything.
    return kind, name


def raw_references(value: str) -> list[str]:
    """Raw matched variable and input names for internal hashing (approval binding). Never written
    directly to a report; includes 1-character names to match ``resolve_references``."""
    names: list[str] = []
    for match in _REFERENCE.finditer(value):
        named = _named(match)
        if named and named[1] not in names:
            names.append(named[1])
    return names


def references(value: str) -> list[str]:
    """Sanitized names of the variables and prompted inputs a configuration value refers to."""
    names: list[str] = []
    for raw in raw_references(value):
        shown = variable_name(raw)
        if shown not in names:
            names.append(shown)
    return names


def value_class(value: Any) -> str:
    """What an environment or header *value* is, which is all a report says about it."""
    if value is None:
        return "empty"
    if not isinstance(value, str):
        return "literal"
    text = value.strip()
    if not text:
        return "empty"
    if secret_like(text):
        return "secret"
    # A template counts as a reference only when nothing but the reference gives it substance.
    if _REFERENCE.search(text) and len(_REFERENCE.sub("", text).strip(" :/=@")) <= 16:
        return "placeholder"
    return "literal"


def variable_name(name: Any) -> str:
    """A variable, header or tool name; a fixed marker when it is not a plain name, or when it
    is shaped like a credential. A key can carry a secret as well as a value can."""
    if not isinstance(name, str) or not _IDENTIFIER.fullmatch(name) or secret_like(name):
        return REDACTED
    return name


def component(name: Any) -> str:
    """A name taken from the file system as a report shows it.

    The name itself when it is a plain one. Otherwise a stand-in that is always the same for the
    same name, so that a report can still be compared with the one before it, and that tells
    nothing: a name may carry a credential, markup, control characters or a private word.
    """
    if isinstance(name, str) and _PLAIN_COMPONENT.fullmatch(name) and not secret_like(name):
        return name
    digest = hashlib.sha256(str(name).encode("utf-8", "surrogatepass")).hexdigest()[:12]
    return f"<name-{digest}>"


_HOST = re.compile(r"[a-z0-9._:\[\]-]+\Z")


_RAW_HOST = re.compile(r"^(?:\[([^\]]*)\]|([^:/?#]*))", re.I)


def _raw_host(netloc: str) -> str:
    """The host as written. ``urlsplit`` lowercases the host it reports, which would hide the
    mixed case that is half of what an encoded token looks like."""
    hostinfo = netloc.rpartition("@")[2]
    match = _RAW_HOST.match(hostinfo)
    return (match.group(1) or match.group(2) or "") if match else ""


def _host_label(host: str, raw: str) -> str:
    """A host name, unless it is not one, or it or one of its labels could be a credential."""
    if not _HOST.fullmatch(host) or any(secret_like(label) for label in raw.split(".")):
        return REDACTED
    return host


def host_class(host: str) -> str:
    """Where a network host is: on this machine, on a private network, or elsewhere."""
    if not host:
        return "unknown"
    if host == "localhost" or host.endswith(".localhost") or host in ("0.0.0.0", "::"):
        return "loopback"
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        if address.is_loopback:
            return "loopback"
        return "private" if address.is_private else "public"
    if "." not in host or host.endswith((".local", ".internal", ".lan", ".home", ".corp", ".intranet")):
        return "private"
    return "public"


def _plain_segment(segment: str) -> bool:
    """A path segment that is an ordinary word. Tokens ride in paths as mixtures of cases and
    digits, so any such mixture, or anything long, is not shown."""
    if not re.fullmatch(r"[a-z0-9._~-]{1,32}", segment) or secret_like(segment):
        return False
    if any(character.isdigit() for character in segment) and any(character.isalpha() for character in segment):
        return re.fullmatch(r"v\d+", segment) is not None
    return True


_KNOWN_SCHEMES = frozenset({"http", "https", "ws", "wss", "sse", "stdio", "ftp", "file", "ssh", "unix", "mcp"})


def _safe_scheme(scheme: str) -> str:
    lowered = scheme.lower()
    return lowered if lowered in _KNOWN_SCHEMES else REDACTED


def sanitize_url(raw: str) -> dict[str, Any]:
    """Scheme, host, port and shape of a URL. Userinfo, query and fragment are never written."""
    result: dict[str, Any] = {"kind": "url", "scheme": "", "host": REDACTED, "port": None, "host_class": "unknown",
                              "has_userinfo": False, "has_query": False, "has_fragment": False, "path": REDACTED}
    if not isinstance(raw, str) or len(raw) > 4096 or any(character.isspace() for character in raw.strip()):
        result["invalid"] = True
        return result
    try:
        parts = urlsplit(raw.strip())
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        result["invalid"] = True
        return result
    # The scheme is judged as written: ``urlsplit`` lowercases it, which would hide a variable.
    if _REFERENCE.search(host) or _REFERENCE.search(raw.strip().partition("://")[0]):
        # A templated endpoint: name the variables, not the unfinished address.
        return {"kind": "url", "scheme": _safe_scheme(parts.scheme) if parts.scheme else REDACTED, "host": REDACTED,
                "port": None, "host_class": "unknown", "has_userinfo": False, "has_query": bool(parts.query),
                "has_fragment": bool(parts.fragment), "path": REDACTED, "references": references(raw)}
    segments = [segment for segment in parts.path.split("/") if segment]
    result.update({
        "scheme": _safe_scheme(parts.scheme) if parts.scheme else "",
        "host": _host_label(host, _raw_host(parts.netloc)) if host else REDACTED,
        "port": port,
        "host_class": host_class(host),
        "has_userinfo": parts.username is not None or parts.password is not None,
        "has_query": bool(parts.query),
        "has_fragment": bool(parts.fragment),
        "path": "/" + "/".join(segments) if 0 < len(segments) <= 4 and all(_plain_segment(s) for s in segments)
        else REDACTED,
    })
    return result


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
    "uv": ("python", ("tool", "run", "x")), "pipx": ("python", ("run",)), "pipx.exe": ("python", ("run",)),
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
    if not raw.startswith("-") or letters.startswith("-"):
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
    image_ambiguous = False
    named = False  # Whether the package or image the launcher runs has gone by.
    for raw in command[1:]:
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


def resolve_references(value: Any, environment: Mapping[str, str]) -> tuple[str | None, list[str]]:
    """A configuration value with its variable references filled from ``environment``.

    Returns the resolved value and no missing names, or None and the names that are not set. A
    prompted input and a documentation placeholder are not variables and are never filled: a value
    that relies on either cannot be resolved at all.
    """
    if not isinstance(value, str):
        return None, []
    missing: list[str] = []

    def replace(match: re.Match[str]) -> str:
        named = _named(match)
        if named is None or named[0] in _PROMPTED or named[1] not in environment:
            if named is not None:
                missing.append(named[1])
            return match.group(0)
        return environment[named[1]]

    resolved = _REFERENCE.sub(replace, value)
    if _REFERENCE.search(resolved) and not missing:
        missing.append("<placeholder>")  # A documentation placeholder: there is no name to report.
    return (None if missing else resolved), sorted(set(missing))


def label_path(root_label: str, *parts: str) -> str:
    """A path as the report shows it: relative to a named root, with forward slashes."""
    pieces = [piece for part in parts for piece in part.replace("\\", "/").strip("/").split("/") if piece]
    joined = "/".join(component(piece) for piece in pieces)
    return f"{root_label}/{joined}" if joined else root_label


def failure_class(error: BaseException) -> str:
    """What went wrong, as a fixed word. The message is never repeated: it may hold a path or content."""
    if isinstance(error, PermissionError):
        return "permission-denied"
    if isinstance(error, FileNotFoundError):
        return "not-found"
    if isinstance(error, UnicodeDecodeError):
        return "not-utf8"
    if type(error).__name__ in {"SafeFsError", "JSONDecodeError", "TOMLDecodeError", "YAMLError", "ValueError"}:
        return "unsafe-or-invalid"
    return "io-error"


def home_of() -> str:
    """The user's home directory as an absolute path, taken from the environment and never
    resolved: the one root that ``--no-home`` withholds. That it is where it says is checked when
    it is opened, as for every other root, by walking to it without following a link."""
    return os.path.abspath(os.path.expanduser("~"))
